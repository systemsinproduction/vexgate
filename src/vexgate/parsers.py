"""Multi-scanner parsers and `vg2_` finding identity.

Supported native formats (zero external dependencies):
  - SARIF 2.1.0 (Trivy, Grype, OSV-Scanner, Semgrep, Gitleaks, CodeQL, Checkov, Bandit)
  - Trivy JSON, Grype JSON, OSV-Scanner JSON, npm audit JSON (v2 / npm 7+), pip-audit JSON

Identity is what makes a remembered decision safe, so each category has its own rule:

  vulnerability  CVE + artifact (repo path or image name) + location + package + major version
  code (SAST)    rule + file + the whole enclosing function + the flagged text + occurrence number
  secret         rule + file + the secret's value (HMAC when VEXGATE_SECRET_KEY is set)
  misconfig      rule + file + resource + the offending block + occurrence number

If two findings could share a fingerprint, one approval would silence both. When something needed
to tell them apart is missing from a scan file, parsing fails and says how to supply it.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
from typing import Any
from urllib.parse import unquote

from vexgate.context import SourceIndex
from vexgate.models import Coverage, Finding, FindingCategory, Severity

FINGERPRINT_PREFIX = "vg2_"
# Name of an environment variable, not a credential.
SECRET_KEY_ENV = "VEXGATE_SECRET_KEY"  # nosec B105
MAX_SCAN_BYTES = 100 * 1024 * 1024  # 100 MB safety cap against malformed/oversized inputs

_OS_PKG_DB_PATHS = (
    "lib/apk/db/installed",
    "usr/lib/apk/db/installed",
    "var/lib/dpkg/status",
    "var/lib/rpm/",
    "usr/lib/sysimage/rpm/",
)
_OS_PKG_TYPES = {"apk", "deb", "rpm", "alpm", "portage", "dpkg"}
_TRIVY_OS_TARGET_RE = re.compile(r"^.+?\s+\(([a-z0-9._-]+)(?:\s+([0-9][0-9.]*))?\)$", re.IGNORECASE)
_KNOWN_OS_DISTROS = {
    "debian", "ubuntu", "alpine", "redhat", "rhel", "centos", "rocky", "alma",
    "fedora", "amazon", "amzn", "oracle", "suse", "opensuse", "sles",
    "mariner", "azurelinux", "wolfi", "chainguard", "photon", "arch",
    "kali", "distroless", "cbl-mariner",
}
_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
_PYPI_LOCKFILES = ("requirements", "pyproject.toml", "poetry.lock", "pipfile.lock", "uv.lock", "setup.py", "setup.cfg")
# Gitleaks fills partialFingerprints with commit metadata, which says nothing about which secret it is.
_GIT_META_FP_KEYS = {"commitsha", "commit", "commitmessage", "email", "date", "author", "committer"}
_VULN_ID_RE = re.compile(r"^(CVE-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3}|(PYSEC|RUSTSEC|GO|OSV|MAL)-\d{4}-\d+)$", re.IGNORECASE)
# Only these report credentials. A Semgrep rule about secrets still matches code, so it is treated as code.
_PACKAGE_SCANNERS = {"trivy", "grype", "osv-scanner"}  # their SARIF "rules" are the CVEs they found
_SECRET_SCANNERS = {"gitleaks", "trufflehog", "detect-secrets"}
_SCANNER_PRIORITY = {
    "trivy": 0,
    "grype": 1,
    "osv-scanner": 2,
    "pip-audit": 3,
    "npm-audit": 4,
    "semgrep": 5,
    "codeql": 6,
    "gitleaks": 7,
}


@dataclass
class _ScanContext:
    """Everything a parser needs besides the scan file's own content."""
    source_path: Path
    root: Path | None = None        # repository root; None when called without one
    label: str = ""                 # explicit `scan.json::TARGET`
    strip: tuple[str, ...] = ()
    warnings: list[str] = field(default_factory=list)
    unstripped: dict[str, set[tuple[str, str]]] = field(default_factory=dict)  # target -> {(origin, original path)}
    _sources: SourceIndex | None = None

    def strip_prefixes(self, rel: str) -> str:
        """Apply `strip_path_prefixes`, refusing to turn two different files into one."""
        out = _norm_path(rel, strip_prefixes=self.strip)
        if self.strip:
            plain = _norm_path(rel)
            origin = f"a mount in {self.source_path}" if _is_absolute(rel) else "the repository"
            self.unstripped.setdefault(out, set()).add((origin, plain))
            if plain != out and not _is_absolute(rel) and self.root is not None:
                if (self.root / plain).is_file() and (self.root / out).is_file():
                    self.unstripped[out].add((origin, out))
        return out

    @property
    def sources(self) -> SourceIndex | None:
        if self._sources is None and self.root is not None:
            self._sources = SourceIndex(self.root)
        return self._sources

    def need_label(self, why: str, example: str) -> ValueError:
        return ValueError(f"{self.source_path}: {why} Say what was scanned: `{self.source_path}::{example}`.")


def _is_absolute(path: str) -> bool:
    return path.startswith("/") or bool(re.match(r"^[A-Za-z]:/", path))


def _norm_path(raw: str | None, *, strip_prefixes: Iterable[str] = (), uri: bool = False) -> str:
    """Normalize to a relative POSIX path. A leading `../` is kept: `../lib/x` and `lib/x` are different files."""
    if not raw or not isinstance(raw, str):
        return "unknown"
    p = unquote(raw.strip()) if uri else raw.strip()
    p = re.sub(r"^file://(?:localhost(?=/))?", "", p.replace("\\", "/"))
    p = posixpath.normpath(p).lstrip("/") if p else ""
    p = "" if p == "." else p
    for pref in strip_prefixes:
        cp = pref.strip().replace("\\", "/").lstrip("/")
        if cp and not cp.endswith("/"):
            cp += "/"
        if cp and p.startswith(cp):
            p = p[len(cp):]
            break
    return p or "unknown"


def _repo_relative(raw: str, base: str, ctx: _ScanContext, *, uri: bool = False) -> str:
    """Path of `raw` relative to the repository root, before prefix stripping.

    Scanners disagree: OSV-Scanner prints absolute paths, `trivy fs web` prints paths relative to
    `web`. Absolute paths differ between a laptop and CI, so they are made relative to the root.
    """
    p = unquote(raw.strip()) if uri else raw.strip()
    p = re.sub(r"^file://(?:localhost(?=/))?", "", p.replace("\\", "/"))
    p = re.sub(r"^/(?=[A-Za-z]:/)", "", p)
    b = base.strip().replace("\\", "/")
    if not _is_absolute(p) and b not in ("", "."):
        # A scan of one file reports it by name only; the base is then already the full path.
        p = b if posixpath.basename(b.rstrip("/")) == p else posixpath.join(b, p)
    p = posixpath.normpath(p) if p else ""
    if ctx.root is not None and _is_absolute(p):
        for root in dict.fromkeys((os.path.abspath(ctx.root), os.path.realpath(ctx.root))):
            for cand in dict.fromkeys((p, os.path.realpath(p).replace("\\", "/"))):
                r = root.replace("\\", "/").rstrip("/")
                if cand == r:
                    return ""
                if cand.startswith(r + "/"):
                    return cand[len(r) + 1:]
    return "" if p == "." else p


def _repo_path(raw: str, base: str, ctx: _ScanContext) -> str:
    return ctx.strip_prefixes(_repo_relative(raw, base, ctx))


def _check_stripping(contexts: Iterable[_ScanContext]) -> None:
    merged: dict[str, set[tuple[str, str]]] = {}
    for ctx in contexts:
        for target, origins in ctx.unstripped.items():
            merged.setdefault(target, set()).update(origins)
    for target, origins in sorted(merged.items()):
        for origin in {o for o, _ in origins}:
            paths = sorted(path for o, path in origins if o == origin)
            if len(paths) > 1:
                raise ValueError(
                    f"strip_path_prefixes turns {paths[0]} and {paths[1]} into the same path ({target}), so one decision "
                    "would cover both. Only strip prefixes that scanners add, such as a container mount."
                )


def _scan_prefix(base: str, ctx: _ScanContext) -> str:
    """The directory a scan covered, or "" for the whole repository."""
    if not base:
        return ""
    probe = _norm_path(_repo_relative("__probe__", base, ctx), strip_prefixes=ctx.strip)  # goes through the same prefix stripping as real targets
    prefix = probe.removesuffix("__probe__").rstrip("/")
    # If stripping cuts deeper than the scanned folder, targets no longer show which folder they are in.
    return "" if any(sp.lstrip("/").startswith(prefix + "/") for sp in ctx.strip) else prefix


def _image_name(raw: str) -> str:
    """Stable image name: no tag, digest or Docker Hub boilerplate. "" when only an image ID is known."""
    name = (raw or "").strip().replace("\\", "/")
    if re.search(r"\.(tar|tar\.gz|tgz)$", name, re.IGNORECASE) or name.startswith(("/", "./", "../")):
        return posixpath.basename(name.rstrip("/"))
    name = name.split("@", 1)[0].lower()
    head, slash, last = name.rpartition("/")
    name = f"{head}{slash}{last.split(':', 1)[0]}"
    name = re.sub(r"^(index\.|registry-1\.)?docker\.io/", "", name)
    name = name.removeprefix("library/")
    return "" if name == "sha256" or re.fullmatch(r"[0-9a-f]{12}|[0-9a-f]{64}", name) else name


def _versionless(path: str, version: str) -> str:
    """Drop version numbers from an install path, so `requests-2.31.0.dist-info` survives a patch bump."""
    if len(version) >= 3 and "." in version:
        path = re.sub(rf"(?<![\d.]){re.escape(version)}(?!\d)", "*", path)
    return re.sub(r"-\d[\w.+]*(?:-[\w.+]+)*(?=\.(?:jar|war|ear)\b)", "-*", path)


def _canonical_os_distro(name: str, version: str = "") -> str:
    """Produce identical `os:<distro>-<track>` target strings for Trivy & Grype container scans."""
    fam = re.sub(r"[^a-z0-9._-]+", "", (name or "linux").strip().lower())
    ver = (version or "").strip()
    if not ver:
        return f"os:{fam}"
    parts = [p for p in ver.split(".") if p]
    if fam in ("alpine", "ubuntu") and len(parts) >= 2:
        track = f"{parts[0]}.{parts[1]}"
    else:
        track = parts[0]
    return f"os:{fam}-{track}"


def _os_target(raw_target: str, res_type: str = "") -> str:
    """`local/app:<git-sha> (debian 12.8)` -> `os:debian-12`."""
    m = _TRIVY_OS_TARGET_RE.match(raw_target)
    if m:
        return _canonical_os_distro(m.group(1), m.group(2) or "")
    return _canonical_os_distro(res_type or "linux", "")


def _safe_http_uri(raw: Any) -> str:
    """Allow only http:// or https:// reference links from untrusted scan files."""
    val = str(raw or "").strip()
    if val.startswith(("https://", "http://")):
        return val[:500]
    return ""


def _extract_ecosystem(purl: str = "", target: str = "") -> str:
    if purl and purl.lower().startswith("pkg:"):
        rest = purl.split(":", 1)[1]
        return rest.split("/", 1)[0].strip().lower()
    t = (target or "").lower()
    if any(k in t for k in _PYPI_LOCKFILES) or ".dist-info" in t or ".egg-info" in t or "site-packages/" in t:
        return "pypi"
    if "node_modules/" in t or "package-lock.json" in t or "yarn.lock" in t or "pnpm-lock.yaml" in t or "package.json" in t:
        return "npm"
    if "go.mod" in t or "go.sum" in t:
        return "golang"
    if "pom.xml" in t or "gradle" in t:
        return "maven"
    return ""


def _canonical_pkg_name(package: str = "", purl: str = "", target: str = "") -> str:
    """Extract a scanner-agnostic, ecosystem-canonical package name.

    - PyPI: PEP 503 normalization (`Pillow` == `pillow`, `python_multipart` == `python-multipart`)
    - npm: preserves `@scope/name` lowercase
    - Maven: prefers `pkg:maven/group/artifact` -> `group:artifact` lowercase so Grype & Trivy match
    - Go / OS / others: lowercase canonical name
    """
    eco = _extract_ecosystem(purl, target)
    name = (package or "").strip()

    purl_name = ""
    if purl:
        base = unquote(purl.split("?", 1)[0])
        if "@" in base:
            prefix, _, _ = base.rpartition("@")
            if "/" in prefix:
                base = prefix
        if base.startswith("pkg:"):
            base = base.split(":", 1)[1]
        parts = [seg for seg in base.split("/") if seg]
        if eco == "npm" and len(parts) >= 3 and parts[1].startswith("@"):
            purl_name = f"{parts[1]}/{parts[2]}"
        elif eco == "golang" and len(parts) >= 2:
            purl_name = "/".join(parts[1:])
        elif eco == "maven" and len(parts) >= 3:
            purl_name = f"{parts[1]}:{parts[2]}"
        elif parts:
            purl_name = parts[-1]

    if eco == "maven" and purl_name and ":" in purl_name:
        name = purl_name
    elif not name:
        name = purl_name

    if not name:
        return ""
    low = name.lower()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", low)
    if eco == "maven" and "/" in low and ":" not in low:
        return low.replace("/", ":", 1)
    return low


def _major_version_track(version: str = "") -> str:
    """Extract major version track (`v2` from `2.31.0` or `2.31.1`) to prevent multi-version lockfile collisions."""
    v = re.sub(r"^\d+:", "", (version or "").strip())  # Debian and RPM epoch: 1:9.18.28-1
    m = re.match(r"^v?(\d+)(?:\.|-|~|\+|$)", v, re.IGNORECASE)
    return f"v{m.group(1)}" if m else ""


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]


def _hash_snippet(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    return _hash_text(cleaned) if cleaned else ""


def _hash_secret(value: str) -> str:
    """Hash a secret for its fingerprint. With VEXGATE_SECRET_KEY set, guesses cannot be tested offline."""
    raw = value.encode("utf-8", errors="surrogatepass")
    key = os.environ.get(SECRET_KEY_ENV, "")
    if key:
        return hmac.new(key.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:24]
    return hashlib.sha256(raw).hexdigest()[:24]


def _is_masked(value: str) -> bool:
    """True if a scanner redacted the secret (`REDACTED`, `*****`, or gitleaks' `AKIA...`)."""
    v = value.strip()
    return not v or v.upper() == "REDACTED" or "***" in v or v.endswith("...")


def _digest(*parts: Any) -> str:
    """Hash structured parts. JSON encoding means a `|` in a file name cannot shift fields around."""
    raw = json.dumps([str(x) for x in parts], ensure_ascii=True, separators=(",", ":"))
    return FINGERPRINT_PREFIX + hashlib.sha256(raw.encode("ascii")).hexdigest()[:16]


def make_fingerprint(
    rule_id: str,
    target: str,
    package: str = "",
    purl: str = "",
    *,
    artifact: str = "",
    installed_version: str = "",
) -> str:
    """Fingerprint of a package vulnerability: CVE + artifact + location + package + major version.

    Stable across patch releases and image tags. OS packages belong to the image as a whole, so the
    distro is not part of the identity (SARIF output does not even mention it).
    """
    rid = (rule_id or "UNKNOWN").strip().upper()
    loc = "os" if str(target).startswith("os:") else _norm_path(target)
    return _digest(
        "pkg", rid, artifact, loc, _canonical_pkg_name(package, purl, target), _major_version_track(installed_version)
    )


def _vuln_finding(
    ids: Iterable[str],
    *,
    scanner: str,
    target: str,
    artifact: str = "",
    package: str = "",
    version: str = "",
    fixed: str = "",
    purl: str = "",
    severity: Severity = Severity.UNKNOWN,
    title: str = "",
    message: str = "",
    help_uri: str = "",
    line: int | None = None,
) -> Finding:
    """Build a package vulnerability. The first ID is the scanner's own.

    A database ID is replaced by the CVE it stands for. An advisory covering several CVEs keeps its own
    ID: naming it after one of them would let a decision about that CVE cover the others.
    """
    known = list(dict.fromkeys(x.strip() for x in ids if x and x.strip())) or ["UNKNOWN"]
    cves = {x.upper() for x in known if re.fullmatch(r"CVE-\d{4}-\d+", x, re.IGNORECASE)}
    rule_id = next(iter(cves)) if len(cves) == 1 else known[0]
    aliases = tuple(sorted({
        x for x in known if _VULN_ID_RE.match(x) and x.upper() not in cves and x.upper() != rule_id.upper()
    }))
    pkg = _canonical_pkg_name(package, purl, target)

    def fp(rid: str) -> str:
        return make_fingerprint(rid, target, pkg, purl, artifact=artifact, installed_version=version)

    return Finding(
        fingerprint=fp(rule_id),
        rule_id=rule_id[:120],
        title=(title or (f"{rule_id} in {pkg}" if pkg else rule_id)).strip()[:140],
        severity=severity,
        scanner=scanner,
        target=target[:240],
        category=FindingCategory.VULN,
        package=pkg[:120],
        installed_version=version[:80],
        fixed_version=fixed[:80],
        purl=purl[:240],
        line=line,
        message=message.strip()[:400],
        help_uri=help_uri,
        artifact=artifact,
        aliases=aliases,
        alt_fingerprints=tuple(fp(a) for a in aliases),
        identity="package",
    )


@dataclass
class _Located:
    """A finding known only by where it is. Fingerprints are assigned once the whole file is parsed."""
    finding: Finding
    strict: tuple[str, ...]          # what an approval applies to
    track: tuple[str, ...] | None    # recognises the finding after an edit; None if nothing names it
    pos: tuple[int, ...] | None
    numbered: bool = True


def _assign_fingerprints(items: list[_Located]) -> list[Finding]:
    """Number findings that look identical, so approving one never covers a second copy."""
    # A result without a position can never be proven to be a duplicate, so it gets its own slot.
    positions = [it.pos if it.pos is not None else (1 << 60, i) for i, it in enumerate(items)]
    groups: dict[tuple[str, ...], set[tuple[int, ...]]] = {}
    for it, pos in zip(items, positions):
        groups.setdefault(it.strict, set()).add(pos)
    rank = {key: {pos: n for n, pos in enumerate(sorted(seen), 1)} for key, seen in groups.items()}
    return [
        replace(
            it.finding,
            fingerprint=_digest(*it.strict, rank[it.strict][pos] if it.numbered else 1),
            track_id=_digest("track", *it.track) if it.track else "",
        )
        for it, pos in zip(items, positions)
    ]


def _block_text(code: str) -> str:
    """A misconfigured block without its image tag, which changes on every deployment."""
    return re.sub(
        r"""(?m)^(\s*-?\s*["']?image["']?\s*[:=]\s*["']?[^\s"'#@]*?)(?::[\w][\w.-]*)?(?:@sha256:[0-9a-f]+)?(["']?\s*(?:#.*)?)$""", r"\1\2", code
    )


def _unmasked(rows: str | None, shown: str) -> str:
    """The source text behind a redacted secret, if `rows` really is what the scanner showed."""
    if not rows or not rows.strip():
        return ""
    if shown.strip().upper() == "REDACTED":
        return rows.strip()
    if shown.strip().endswith("..."):
        return rows.strip() if shown.strip()[:-3] in rows else ""
    pattern = "".join(f".{{{len(part)}}}" if part.startswith("***") else re.escape(part) for part in re.split(r"(\*{3,})", shown.strip()))
    return rows.strip() if "***" in shown and re.search(pattern, rows, re.DOTALL) else ""


def _severity_from_cvss(score: Any) -> Severity | None:
    try:
        val = float(score)
    except (TypeError, ValueError):
        return None
    if val >= 9.0:
        return Severity.CRITICAL
    if val >= 7.0:
        return Severity.HIGH
    if val >= 4.0:
        return Severity.MEDIUM
    if val > 0.0:
        return Severity.LOW
    return None  # 0.0 / negative -> fall through to rule properties or SARIF level


def _classify_sarif_category(scanner: str, rule_id: str, package: str, tags: Any = ()) -> FindingCategory:
    sc = scanner.lower()
    rid = rule_id.upper()
    if sc in _SECRET_SCANNERS:
        return FindingCategory.SECRET
    if sc == "trivy" and isinstance(tags, list):
        if "secret" in tags:
            return FindingCategory.SECRET
        if "misconfiguration" in tags:
            return FindingCategory.MISCONFIG
    if package or rid.startswith(("CVE-", "GHSA-", "OSV-", "PYSEC-", "RUSTSEC-")):
        return FindingCategory.VULN
    if sc in ("checkov", "tfsec", "kics", "hadolint") or re.match(r"^(AVD-)?(DS|KSV|GCP|AWS|AZU|CKV)[-_]", rid):
        return FindingCategory.MISCONFIG
    return FindingCategory.SAST


def _canonical_scanner(raw: str) -> str:
    name = (raw or "sarif").strip().lower()[:40] or "sarif"
    # Semgrep reports itself as "Semgrep OSS" or "Semgrep PRO" depending on login.
    return "semgrep" if name.startswith("semgrep") else name


def _sarif_package(scanner: str, rule_id: str, message: str, props: dict[str, Any]) -> dict[str, str]:
    """Recover package details that Trivy, Grype and OSV-Scanner only put in the SARIF message text.

    Restricted to those tools: other scanners quote source code in messages, which is untrusted.
    """
    out = {
        "package": str(props.get("package") or props.get("pkgName") or "").strip(),
        "version": str(props.get("installedVersion") or "").strip(),
        "fixed": str(props.get("fixedVersion") or "").strip(),
        "purl": str(props.get("purl") or "").strip(),
        "ids": rule_id,
        "image": "",
        "path": "",
        "severity": "",
    }
    if scanner == "trivy":
        for key, label in (("package", "Package"), ("version", "Installed Version"), ("fixed", "Fixed Version"), ("severity", "Severity")):
            m = re.search(rf"^{label}:[ \t]*([^\n\r]+)", message, re.MULTILINE)
            if m and not out[key]:
                out[key] = m.group(1).strip()
    elif scanner == "grype":
        m = re.match(
            r"An? (\S+) vulnerability in \S+ package: (.+?), version (.+?) was found(?: in image (.+?))? at: (.+)$",
            message,
        )
        if m:
            out.update(severity=m.group(1), package=m.group(2), version=m.group(3), image=m.group(4) or "", path=m.group(5))
            out["ids"] = rule_id.removesuffix("-" + m.group(2))  # Grype appends the package name to the ID
    elif scanner == "osv-scanner":
        m = re.match(r"Package '(.+)@([^@']*)' is vulnerable to '([^']+)'(.*)$", message, re.DOTALL)
        if m:
            also = re.findall(r"'([^']+)'", m.group(4)) if "also known as" in m.group(4) else []
            out.update(package=m.group(1), version=m.group(2), ids="\n".join([rule_id, m.group(3), *also]))
    return out


def _parse_sarif(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    vulns: list[Finding] = []
    located: list[_Located] = []
    coverage: list[Coverage] = []
    missing_source: set[str] = set()

    for run in data.get("runs", []) or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        scanner = _canonical_scanner(driver.get("name"))
        extensions = (run.get("tool") or {}).get("extensions") or []
        if any((inv or {}).get("executionSuccessful") is False for inv in run.get("invocations") or []):
            raise ValueError(f"{ctx.source_path}: {scanner} reports that it did not finish successfully, so missing findings prove nothing.")
        rules_by_id: dict[str, dict[str, Any]] = {}
        for component in [driver, *extensions]:
            for r in component.get("rules", []) or []:
                if r.get("id"):
                    rules_by_id.setdefault(str(r["id"]), r)

        run_props = run.get("properties") or {}
        image_raw = str(run_props.get("imageName") or "")
        results = run.get("results", []) or []
        if not image_raw and scanner == "grype" and results:
            image_raw = _sarif_package(scanner, "", str((results[0].get("message") or {}).get("text") or ""), {})["image"]
        artifact = ""
        if image_raw:
            artifact = _image_name(ctx.label or image_raw)
            if not artifact:
                raise ctx.need_label("the scanned image has no name, only an ID.", "my-image")
        if scanner == "grype" and not results and not ctx.label:
            raise ctx.need_label("an empty Grype SARIF report does not say what was scanned.", "path/or/image-name")
        base_ids = run.get("originalUriBaseIds") or {}
        reported_rules: set[str] = set()
        categories: set[str] = set()

        for res in results:
            # Skip non-failure SARIF results (e.g. kind: pass / notApplicable / informational)
            kind = str(res.get("kind") or "fail").strip().lower()
            if kind in ("pass", "notapplicable", "informational"):
                continue

            rule_ref = res.get("rule") or {}
            index = res.get("ruleIndex") if isinstance(res.get("ruleIndex"), int) else rule_ref.get("index")
            owner = (rule_ref.get("toolComponent") or {}).get("index")
            listed_rules = (extensions[owner] if isinstance(owner, int) and 0 <= owner < len(extensions) else driver).get("rules") or []
            indexed = listed_rules[index] if isinstance(index, int) and 0 <= index < len(listed_rules) else {}
            rule_id = str(res.get("ruleId") or rule_ref.get("id") or indexed.get("id") or "UNKNOWN").strip()
            reported_rules.add(rule_id)
            rule_meta = rules_by_id.get(rule_id) or indexed
            rule_props = rule_meta.get("properties") or {}
            res_props = res.get("properties") or {}
            msg_obj = res.get("message") or {}
            message = str(msg_obj.get("text") or msg_obj.get("markdown") or "").strip()
            pkg = _sarif_package(scanner, rule_id, message, res_props)

            explicit = res_props.get("severity") or rule_props.get("severity") or pkg["severity"]
            sev = Severity.parse(str(explicit)) if explicit else Severity.UNKNOWN
            if sev == Severity.UNKNOWN:
                sev = (
                    _severity_from_cvss(res_props.get("security-severity"))
                    or _severity_from_cvss(rule_props.get("security-severity"))
                    or Severity.UNKNOWN
                )
            if sev == Severity.UNKNOWN and scanner in _SECRET_SCANNERS:
                sev = Severity.HIGH
            if sev == Severity.UNKNOWN:
                # SARIF 2.1.0 section 3.27.10: a failing result without any level means "warning".
                level = res.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level") or "warning"
                sev = Severity.LOW if str(level).lower() == "none" else Severity.parse(level)

            loc = ((res.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}
            art_loc = loc.get("artifactLocation") or {}
            uri = str(art_loc.get("uri") or "")
            region = loc.get("region") or {}
            line, col, end_line, end_col = (
                region.get(k) if isinstance(region.get(k), int) else None
                for k in ("startLine", "startColumn", "endLine", "endColumn")
            )
            snippet = str((region.get("snippet") or {}).get("text") or "").strip("\r\n")
            if snippet.strip().lower() == "requires login":
                snippet = ""  # Semgrep's placeholder for fields hidden from logged-out users

            repo_file = ""  # path as it exists in the checkout, before prefix stripping
            if artifact:
                raw_path = _norm_path(pkg["path"] or uri, uri=not pkg["path"])
                is_os = _image_name(raw_path) == artifact or raw_path.lower().startswith(_OS_PKG_DB_PATHS)
                target = "os:linux" if is_os else _versionless(raw_path, pkg["version"])
            else:
                base_uri = str((base_ids.get(str(art_loc.get("uriBaseId") or "")) or {}).get("uri") or "")
                if scanner == "grype" and ctx.label:
                    base_uri, uri = ctx.label, uri.lstrip("/")
                elif scanner == "grype":
                    uri = uri.lstrip("/")
                base = unquote(re.sub(r"^file://(?:localhost(?=/))?", "", base_uri))
                repo_file = _repo_relative(uri, base, ctx, uri=True) if uri else ""
                target = _versionless(ctx.strip_prefixes(repo_file), pkg["version"])

            title = str((rule_meta.get("shortDescription") or {}).get("text") or rule_meta.get("name") or rule_id).strip()
            help_uri = _safe_http_uri(rule_meta.get("helpUri"))
            category = _classify_sarif_category(
                scanner, rule_id, _canonical_pkg_name(pkg["package"], pkg["purl"], target), rule_props.get("tags")
            )

            categories.add(category.value)
            if category == FindingCategory.VULN and pkg["package"]:
                vulns.append(_vuln_finding(
                    pkg["ids"].split("\n"), scanner=scanner, target=target, artifact=artifact, package=pkg["package"],
                    version=pkg["version"], fixed=pkg["fixed"], purl=pkg["purl"], severity=sev, title=title,
                    message=message, help_uri=help_uri, line=line,
                ))
                continue

            finding = Finding(
                fingerprint="", rule_id=rule_id[:120], title=title[:140], severity=sev, scanner=scanner,
                target=target[:240], category=category, line=line, message=message[:400], help_uri=help_uri,
                artifact=artifact,
            )
            pos = None if line is None else (line, col or 0, end_line or line, end_col or 0)
            where = (rule_id.upper(), artifact, target)

            # A tool-provided content fingerprint, ignoring commit metadata and placeholders.
            partial = ""
            for key, val in sorted(
                (res.get("partialFingerprints") or {}).items(),
                key=lambda kv: (kv[0] not in ("secretFingerprint", "primaryLocationLineHash"), kv[0]),
            ):
                if str(key).strip().lower() not in _GIT_META_FP_KEYS and str(val or "").strip():
                    partial = str(val).strip()
                    break

            if category == FindingCategory.SECRET:
                fps = res.get("partialFingerprints") or {}
                value = snippet.strip() or str(fps.get("secretFingerprint") or "")
                # Findings from Git history carry a commit; the current file says nothing about them.
                if _is_masked(value) and value and not fps.get("commitSha") and repo_file and line and ctx.sources:
                    value = _unmasked(ctx.sources.lines(repo_file, line, max(line, end_line or line)), value)
                if not _is_masked(value):
                    key_parts = ("sec", *where, _hash_secret(value))
                    located.append(_Located(replace(finding, identity="value"), key_parts, key_parts, pos, numbered=False))
                else:
                    located.append(_Located(
                        replace(finding, identity="line"),
                        ("sec-line", *where, f"{line}:{col}", _hash_snippet(message)),
                        ("sec-line", *where),
                        pos,
                    ))
                continue

            text = snippet
            context: tuple[str, str] | None = None
            if repo_file and line is not None and ctx.sources is not None:
                actual = ctx.sources.lines(repo_file, line, max(line, end_line or line))
                # The file may have changed since the scan. Then its context describes other code.
                fresh = actual is not None and " ".join(snippet.split()) in " ".join(actual.split())
                if fresh:
                    text = actual or snippet
                    if category != FindingCategory.MISCONFIG:
                        context = ctx.sources.context_id(repo_file, line)
                elif category != FindingCategory.MISCONFIG:
                    missing_source.add(repo_file)
            elif category == FindingCategory.SAST and ctx.root is not None:
                missing_source.add(repo_file or target)

            content = _hash_snippet(text) or partial or _hash_snippet(message) or f"{line}:{col}"
            if category == FindingCategory.MISCONFIG:
                block = _hash_snippet(_block_text(text)) or content
                opening = text.strip().split("\n", 1)  # `resource "aws_s3_bucket" "one" {` names the resource
                located.append(_Located(
                    replace(finding, identity="block"), ("cfg", *where, "", block),
                    ("cfg", *where, _hash_snippet(opening[0])) if len(opening) > 1 else None, pos,
                ))
            elif category == FindingCategory.VULN:
                # A CVE without package details: the message is the only thing telling two packages apart.
                located.append(_Located(
                    replace(finding, identity="text"), ("vuln-text", *where, _hash_snippet(message), content),
                    None, pos,
                ))
            elif context is not None:
                located.append(_Located(
                    replace(finding, identity="context"), ("sast", *where, context[0], content),
                    ("sast", *where, context[1], content), pos,
                ))
            else:
                located.append(_Located(
                    replace(finding, identity="text"), ("sast-text", *where, content, partial), None, pos
                ))

        # Semgrep, CodeQL and Gitleaks list every rule they ran, others only those that matched. When the
        # list is complete, a finding of a rule that did not run must not be recorded as fixed.
        listed = {r.upper() for r in rules_by_id}
        complete = scanner not in _PACKAGE_SCANNERS and bool(listed - {r.upper() for r in reported_rules})
        scanned = ctx.label
        if scanner == "trivy" and not scanned:
            scanned = unquote(re.sub(r"^file://", "", str((base_ids.get("ROOTPATH") or {}).get("uri") or "")))
        cover = Coverage(
            scanner=scanner,
            artifact=artifact,
            path_prefix="" if artifact or not scanned else _scan_prefix(scanned, ctx),
            # Trivy lists only rules that matched, so its SARIF proves nothing about other kinds of findings.
            categories=tuple(sorted(categories)) if scanner == "trivy" and results else None,
            rules=tuple(sorted(listed)) if complete else None,
        )
        coverage.append(cover)
        if scanner == "grype" and not results:
            coverage.append(replace(cover, artifact=_image_name(ctx.label), path_prefix=""))  # the label may be an image

    if missing_source:
        shown = ", ".join(sorted(missing_source)[:3]) + (" ..." if len(missing_source) > 3 else "")
        ctx.warnings.append(
            f"{ctx.source_path}: source not found or changed since the scan for {len(missing_source)} file(s) ({shown}). "
            "Those code findings are matched on the flagged line only; run vexgate from the scanned checkout (or pass --root)."
        )
    return [*vulns, *_assign_fingerprints(located)], coverage


def _trivy_scope(data: dict[str, Any], ctx: _ScanContext) -> tuple[str, str]:
    """Return `(artifact, base directory)`. Exactly one of them is meaningful."""
    name = str(data.get("ArtifactName") or "").strip()
    kind = str(data.get("ArtifactType") or "").strip().lower()
    meta = data.get("Metadata") or {}
    is_image = kind in ("container_image", "image") or (not kind and (
        bool(meta.get("ImageID") or meta.get("RepoTags"))
        or any(name and str(r.get("Target") or "").startswith(f"{name} (") for r in data.get("Results") or [])
    ))
    if is_image:
        for cand in (ctx.label, name, *(meta.get("RepoTags") or [])):
            image = _image_name(str(cand or ""))
            if image:
                return image, ""
        raise ctx.need_label("the scanned image has no name, only an ID.", "my-image")
    if kind in ("", "filesystem", "repository"):
        if ctx.label:
            return "", ctx.label
        if "://" in name:
            return "repo:" + re.sub(r"^\w+://(?:[^@/]*@)?|\.git$", "", name), ""
        return "", name
    # SBOMs, VM images, cloud accounts: named by whatever was scanned.
    return f"{kind}:{ctx.label or _repo_path(name, '', ctx)}", ""


def _parse_trivy_json(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    artifact, base = _trivy_scope(data, ctx)
    vulns: list[Finding] = []
    located: list[_Located] = []
    categories: set[str] = set()

    def place(raw: str, version: str = "") -> str:
        path = _norm_path(raw) if artifact else _repo_path(raw, base, ctx)
        return _versionless(path, version)

    results = data.get("Results") or []
    for res in results:
        res_class = str(res.get("Class") or "").strip().lower()
        raw_target = str(res.get("Target") or data.get("ArtifactName") or "unknown")
        m_os = _TRIVY_OS_TARGET_RE.match(raw_target)
        is_os = res_class == "os-pkgs" or (
            not res_class and m_os is not None and m_os.group(1).lower() in _KNOWN_OS_DISTROS
        )
        if res_class in ("os-pkgs", "lang-pkgs") or res.get("Vulnerabilities"):
            categories.add(FindingCategory.VULN.value)
        if res_class == "config" or res.get("Misconfigurations"):
            categories.add(FindingCategory.MISCONFIG.value)
        if res_class == "secret" or res.get("Secrets"):
            categories.add(FindingCategory.SECRET.value)

        for v in res.get("Vulnerabilities", []) or []:
            version = str(v.get("InstalledVersion") or "").strip()
            # Images report "Python" as the target; PkgPath says which install it is.
            target = (
                _os_target(raw_target, str(res.get("Type") or "").lower())
                if is_os
                else place(str(v.get("PkgPath") or raw_target), version)
            )
            vulns.append(_vuln_finding(
                [str(v.get("VulnerabilityID") or ""), *(str(x) for x in v.get("VendorIDs") or [])],
                scanner="trivy", target=target, artifact=artifact, package=str(v.get("PkgName") or ""),
                version=version, fixed=str(v.get("FixedVersion") or "").strip(),
                purl=str((v.get("PkgIdentifier") or {}).get("PURL") or "").strip(),
                severity=Severity.parse(v.get("Severity")), title=str(v.get("Title") or ""),
                message=str(v.get("Description") or ""), help_uri=_safe_http_uri(v.get("PrimaryURL")),
            ))

        for m in res.get("Misconfigurations", []) or []:
            if str(m.get("Status") or "FAIL").upper() == "PASS":
                continue
            mid = str(m.get("ID") or m.get("AVDID") or "MISCONFIG").strip()
            cause = m.get("CauseMetadata") or {}
            line = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
            end = cause.get("EndLine") if isinstance(cause.get("EndLine"), int) else line
            resource = str(cause.get("Resource") or "").strip()
            code_lines = [ln for ln in ((cause.get("Code") or {}).get("Lines")) or [] if isinstance(ln, dict)]
            code = "\n".join(str(ln.get("Content") or "") for ln in code_lines)
            target = place(raw_target)
            if any(ln.get("Truncated") for ln in code_lines) and line is not None:
                rows = None
                if not artifact and ctx.sources is not None:
                    rows = ctx.sources.lines(_repo_relative(raw_target, base, ctx), line, end or line)
                fresh = rows is not None and rows.split("\n")[0].strip() == str(code_lines[0].get("Content") or "").strip()
                code = rows if fresh and rows else f"{code}\n+{(end or line) - line}"
            message = str(m.get("Message") or m.get("Description") or "").strip()
            # Kubernetes findings name the container and workload only in the message.
            named = resource or (message if str(res.get("Type") or "").lower() in ("kubernetes", "helm") else "")
            where = (mid.upper(), artifact, target)
            located.append(_Located(
                Finding(
                    fingerprint="", rule_id=mid[:120], title=str(m.get("Title") or mid).strip()[:140],
                    severity=Severity.parse(m.get("Severity")), scanner="trivy", target=target[:240],
                    category=FindingCategory.MISCONFIG, line=line,
                    message=message[:400],
                    help_uri=_safe_http_uri(m.get("PrimaryURL")), artifact=artifact, identity="block",
                ),
                ("cfg", *where, resource, _hash_snippet(_block_text(code)) or _hash_snippet(message)),
                ("cfg", *where, _hash_snippet(named)) if named else None,
                None if line is None else (line, end or line),
            ))

        for sec in res.get("Secrets", []) or []:
            sid = str(sec.get("RuleID") or "SECRET").strip()
            line = sec.get("StartLine") if isinstance(sec.get("StartLine"), int) else None
            end = sec.get("EndLine") if isinstance(sec.get("EndLine"), int) else line
            match = str(sec.get("Match") or "").strip()
            target = place(raw_target)
            where = (sid.upper(), artifact, target)
            finding = Finding(
                fingerprint="", rule_id=sid[:120], title=str(sec.get("Title") or sid).strip()[:140],
                severity=Severity.parse(sec.get("Severity")), scanner="trivy", target=target[:240],
                category=FindingCategory.SECRET, line=line,
                message=str(sec.get("Category") or "Hardcoded secret detected")[:400], artifact=artifact,
            )
            value = match
            if _is_masked(match) and match and line is not None and not artifact and ctx.sources is not None:
                # Trivy masks values, but the checkout still has them. Only a hash of it is kept.
                value = _unmasked(ctx.sources.lines(_repo_relative(raw_target, base, ctx), line, end or line), match)
            if not _is_masked(value):
                key_parts = ("sec", *where, _hash_secret(value))
                located.append(_Located(replace(finding, identity="value"), key_parts, key_parts, None, numbered=False))
            else:
                # Without the value, the line number has to stand in for the secret's identity.
                located.append(_Located(
                    replace(finding, identity="line"),
                    ("sec-line", *where, str(line), _hash_snippet(match)),
                    ("sec-line", *where),
                    None if line is None else (line, end or line, sec.get("Offset") if isinstance(sec.get("Offset"), int) else 0),
                ))

    cover = Coverage(
        scanner="trivy",
        artifact=artifact,
        path_prefix="" if artifact else _scan_prefix(base, ctx),
        # `trivy config` must not mark CVEs as fixed. A report without any Results does not say what
        # it looked for, so it counts as a clean scan of everything.
        categories=tuple(sorted(categories)) if results else None,
    )
    return [*vulns, *_assign_fingerprints(located)], [cover]


def _parse_grype_json(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    findings: list[Finding] = []
    distro = data.get("distro") or {}
    distro_name = str(distro.get("name") or "").strip()
    distro_ver = str(distro.get("version") or "").strip()
    source = data.get("source") or {}
    raw_source = source.get("target")
    artifact = base = ""
    if source.get("type") == "image" or isinstance(raw_source, dict):
        info = raw_source if isinstance(raw_source, dict) else {"userInput": raw_source}
        for cand in (ctx.label, info.get("userInput"), *(info.get("tags") or [])):
            artifact = _image_name(str(cand or ""))
            if artifact:
                break
        if not artifact:
            raise ctx.need_label("the scanned image has no name, only an ID.", "my-image")
    elif ctx.label or isinstance(raw_source, str) and raw_source.strip():
        base = ctx.label or str(raw_source)
    else:
        raise ctx.need_label("the report does not say what was scanned.", "path/or/image-name")

    for m in data.get("matches", []) or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        version = str(art.get("version") or "").strip()
        locs = [x.get("path") for x in art.get("locations") or [] if isinstance(x, dict) and x.get("path")]
        path = str(locs[0]).lstrip("/") if locs else ""  # always relative to the scanned directory
        if str(art.get("type") or "").lower() in _OS_PKG_TYPES or path.lower().startswith(_OS_PKG_DB_PATHS):
            target = _canonical_os_distro(distro_name or "linux", distro_ver)
        elif artifact:
            target = _versionless(_norm_path(path), version)
        else:
            target = _versionless(_repo_path(path or ".", base, ctx), version)
        fix_vers = (vuln.get("fix") or {}).get("versions") or []
        findings.append(_vuln_finding(
            [str(vuln.get("id") or ""), *(str((rv or {}).get("id") or "") for rv in m.get("relatedVulnerabilities") or [])],
            scanner="grype", target=target, artifact=artifact, package=str(art.get("name") or ""), version=version,
            fixed=", ".join(str(x) for x in fix_vers[:3]), purl=str(art.get("purl") or "").strip(),
            severity=Severity.parse(vuln.get("severity")), message=str(vuln.get("description") or ""),
            help_uri=_safe_http_uri(vuln.get("dataSource")),
        ))
    return findings, [Coverage(
        scanner="grype",
        artifact=artifact,
        path_prefix="" if artifact else _scan_prefix(base, ctx),
        categories=(FindingCategory.VULN.value,),
    )]


def _parse_osv_scanner_json(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    """Parse Google OSV-Scanner JSON output natively."""
    findings: list[Finding] = []
    artifact = ""
    if data.get("image_metadata"):
        artifact = _image_name(ctx.label)
        if not artifact:
            raise ctx.need_label("OSV-Scanner image reports do not include the image name.", "my-image")
    for res in data.get("results", []) or []:
        src = res.get("source") or {}
        raw_path = str(src.get("path") or "osv-target")
        for entry in res.get("packages", []) or []:
            pkg = entry.get("package") or {}
            version = str(pkg.get("version") or "").strip()
            name = str(pkg.get("name") or "").strip() or (f"git:{pkg['commit']}" if pkg.get("commit") else "")
            eco = str(pkg.get("ecosystem") or "").strip().lower()
            purl_eco = {"go": "golang", "crates.io": "cargo", "rubygems": "gem", "packagist": "composer"}.get(eco, eco)
            purl = str(pkg.get("purl") or "").strip() or (
                f"pkg:{purl_eco}/{name}@{version}" if re.fullmatch(r"[a-z]+", purl_eco) and name and version else ""
            )
            if artifact:
                path = _norm_path(raw_path)
                is_os = src.get("type") == "os" or path.lower().startswith(_OS_PKG_DB_PATHS)
                target = "os:linux" if is_os else _versionless(path, version)
            else:
                target = _versionless(_repo_path(raw_path, "", ctx), version)

            # OSV lists the same flaw once per database (PYSEC + GHSA); `groups` ties them together.
            related: dict[str, set[str]] = {}
            group_sev: dict[str, Severity] = {}
            for grp in entry.get("groups", []) or []:
                ids = {str(x) for x in [*(grp.get("ids") or []), *(grp.get("aliases") or [])] if x}
                g_sev = _severity_from_cvss(grp.get("max_severity"))
                for gid in ids:
                    related.setdefault(gid, set()).update(ids)
                    if g_sev is not None:
                        group_sev[gid] = g_sev

            for v in entry.get("vulnerabilities", []) or []:
                vid = str(v.get("id") or "UNKNOWN").strip()
                sev = Severity.parse((v.get("database_specific") or {}).get("severity"))
                if sev == Severity.UNKNOWN:
                    sev = group_sev.get(vid, Severity.UNKNOWN)
                for s_obj in v.get("severity") or []:
                    if sev != Severity.UNKNOWN:
                        break
                    sev = _severity_from_cvss(s_obj.get("score")) or Severity.UNKNOWN
                fixes = [
                    str(ev["fixed"])
                    for aff in v.get("affected") or []
                    for rng in aff.get("ranges") or []
                    for ev in rng.get("events") or []
                    if ev.get("fixed")
                ]
                refs = v.get("references") or []
                findings.append(_vuln_finding(
                    [vid, *(str(a) for a in v.get("aliases") or []), *sorted(related.get(vid, set()))],
                    scanner="osv-scanner", target=target, artifact=artifact, package=name, version=version,
                    fixed=", ".join(dict.fromkeys(fixes)), purl=purl, severity=sev, title=str(v.get("summary") or ""),
                    message=str(v.get("details") or ""),
                    help_uri=_safe_http_uri(refs[0].get("url") if refs and isinstance(refs[0], dict) else ""),
                ))
    return findings, [Coverage(
        scanner="osv-scanner",
        artifact=artifact,
        path_prefix="" if artifact or not ctx.label else _scan_prefix(ctx.label, ctx),
        categories=(FindingCategory.VULN.value,),
    )]


def _find_manifest(ctx: _ScanContext, names: tuple[str, ...], tool: str) -> tuple[Path | None, str]:
    """`npm audit` and `pip-audit` reports never say which project they are about.

    Two projects in one repo would look identical, so the manifest must be known: either named with
    `report.json::web/package-lock.json`, or sitting next to the report. Returns (file, target).
    """
    if ctx.label:
        rel = _repo_relative(ctx.label, "", ctx)
        if not posixpath.splitext(posixpath.basename(rel))[1]:
            rel = posixpath.join(rel, names[0])
        on_disk = (ctx.root / rel) if ctx.root is not None else None
        return (on_disk if on_disk is not None and on_disk.is_file() else None), ctx.strip_prefixes(rel)
    for name in names:
        sibling = ctx.source_path.parent / name
        if sibling.is_file():
            rel = _repo_relative(str(sibling.absolute()), "", ctx) if ctx.root is not None else name
            return sibling, ctx.strip_prefixes(rel)
    raise ctx.need_label(f"{tool} reports do not name the project they belong to.", names[0])


def _resolve_npm_lock_versions(lock_path: Path | None) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Read the project's lockfile to map node paths and package names to exact installed versions."""
    by_node: dict[str, str] = {}
    by_pkg: dict[str, list[str]] = {}
    if lock_path is None:
        return by_node, by_pkg
    try:
        if lock_path.stat().st_size > MAX_SCAN_BYTES:
            return by_node, by_pkg
        lock_raw = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return by_node, by_pkg
    if not isinstance(lock_raw, dict):
        return by_node, by_pkg

    packages = lock_raw.get("packages")
    if isinstance(packages, dict):
        for node_path, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            np = str(node_path).strip().lstrip("/")
            if np:
                by_node[np] = ver if _EXACT_SEMVER_RE.match(ver) else ""
            if not np or not by_node[np]:
                continue
            if "node_modules/" in np:
                pkg_key = np.rsplit("node_modules/", 1)[1].lower()
                by_pkg.setdefault(pkg_key, [])
                if ver not in by_pkg[pkg_key]:
                    by_pkg[pkg_key].append(ver)

    deps = lock_raw.get("dependencies")
    if isinstance(deps, dict):
        for pkg_name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if ver and _EXACT_SEMVER_RE.match(ver):
                pk = str(pkg_name).strip().lower()
                by_pkg.setdefault(pk, [])
                if ver not in by_pkg[pk]:
                    by_pkg[pk].append(ver)
    return by_node, by_pkg


def _parse_npm_audit_json(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    """Parse `npm audit --json` (npm v7+ auditReportVersion == 2)."""
    findings: list[Finding] = []
    lock_path, target = _find_manifest(ctx, ("package-lock.json", "npm-shrinkwrap.json"), "npm audit")
    cover = [Coverage(scanner="npm-audit", path_prefix=target, categories=(FindingCategory.VULN.value,))]
    vulns = data.get("vulnerabilities") or {}
    if not isinstance(vulns, dict):
        return findings, cover

    by_node, by_pkg = _resolve_npm_lock_versions(lock_path)
    if by_node:
        unknown_nodes = sorted({
            node
            for entry in vulns.values()
            if isinstance(entry, dict) and isinstance(entry.get("nodes"), list)
            for node in entry["nodes"]
            if isinstance(node, str) and node.strip().lstrip("/") not in by_node
        })
        if unknown_nodes:
            raise ValueError(
                f"{ctx.source_path}: this npm audit report is not about {target} (it mentions {unknown_nodes[0]}, which that "
                f"lockfile does not contain). Re-run npm audit, or name the project: `{ctx.source_path}::path/to/package-lock.json`."
            )

    for pkg_name, entry in vulns.items():
        if not isinstance(entry, dict):
            continue
        via_list = entry.get("via")
        if not isinstance(via_list, list):
            continue
        canon_pkg = _canonical_pkg_name(str(pkg_name), target="package-lock.json")
        fix_avail = entry.get("fixAvailable")
        fix_str = ""
        if isinstance(fix_avail, dict) and fix_avail.get("version"):
            fix_str = str(fix_avail["version"])
        elif fix_avail is True:
            fix_str = "available"

        # Resolve exact installed version(s); NEVER hash major track from npm range strings like `<16.4.1`!
        raw_ver = str(entry.get("version") or "").strip()
        resolved_versions: list[str] = []
        if raw_ver and _EXACT_SEMVER_RE.match(raw_ver):
            resolved_versions.append(raw_ver)
        else:
            nodes = entry.get("nodes")
            if isinstance(nodes, list):
                for node in nodes:
                    if isinstance(node, str):
                        v = by_node.get(node.strip().lstrip("/"))
                        if v and v not in resolved_versions:
                            resolved_versions.append(v)
            if not resolved_versions and canon_pkg in by_pkg:
                resolved_versions.extend(by_pkg[canon_pkg])
        if not resolved_versions:
            resolved_versions = [""]

        for via in via_list:
            if not isinstance(via, dict):
                continue
            url = _safe_http_uri(via.get("url"))
            # npm only names the GitHub advisory; load_scans() swaps in the CVE when another scan knows it.
            ids = [str(via.get("cve") or ""), *re.findall(r"(?:GHSA(?:-[a-z0-9]{4}){3}|CVE-\d{4}-\d+)", url, re.IGNORECASE)]
            if not any(ids):
                ids = [f"NPM-{via.get('source') or canon_pkg}"]
            for inst in resolved_versions:
                title = str(via.get("title") or "").strip()
                findings.append(_vuln_finding(
                    ids, scanner="npm-audit", target=target, package=canon_pkg, version=inst, fixed=fix_str,
                    purl=f"pkg:npm/{canon_pkg}@{inst}" if inst else f"pkg:npm/{canon_pkg}",
                    severity=Severity.parse(via.get("severity") or entry.get("severity")), title=title,
                    message=title, help_uri=url,
                ))
    return findings, cover


def _parse_pip_audit_json(data: dict[str, Any], ctx: _ScanContext) -> tuple[list[Finding], list[Coverage]]:
    """Parse `pip-audit --format json` output natively."""
    findings: list[Finding] = []
    deps = [d for d in data.get("dependencies", []) or [] if isinstance(d, dict)]
    manifest, target = _find_manifest(
        ctx, ("requirements.txt", "pyproject.toml", "uv.lock", "poetry.lock", "Pipfile.lock"), "pip-audit"
    )
    if manifest is not None and manifest.suffix == ".txt" and deps and not ctx.label:
        pep503 = lambda n: re.sub(r"[-_.]+", "-", n.lower())  # noqa: E731
        wanted = {pep503(m) for m in re.findall(r"(?m)^\s*([A-Za-z0-9][\w.-]*)", manifest.read_text(encoding="utf-8", errors="replace"))}
        if wanted and not wanted & {pep503(str(d.get("name") or "")) for d in deps}:
            raise ValueError(
                f"{ctx.source_path}: this pip-audit report is not about {target} (they share no packages). "
                f"Name the project: `{ctx.source_path}::path/to/requirements.txt`."
            )
    for dep in deps:
        raw_pkg = str(dep.get("name") or "").strip()
        inst = str(dep.get("version") or "").strip()
        purl = f"pkg:pypi/{raw_pkg}@{inst}" if raw_pkg and inst else ""
        for v in dep.get("vulns") or []:
            if not isinstance(v, dict):
                continue
            desc = str(v.get("description") or "").strip()
            # pip-audit omits severity -> default HIGH for CVEs so gate fails closed unless triaged
            sev = Severity.parse(v.get("severity"))
            findings.append(_vuln_finding(
                [str(v.get("id") or ""), *(str(a) for a in v.get("aliases") or [])],
                scanner="pip-audit", target=target, package=raw_pkg, version=inst,
                fixed=", ".join(str(x) for x in (v.get("fix_versions") or [])[:3]), purl=purl,
                severity=Severity.HIGH if sev == Severity.UNKNOWN else sev,
                title=desc.splitlines()[0] if desc else "", message=desc,
            ))
    return findings, [Coverage(scanner="pip-audit", path_prefix=target, categories=(FindingCategory.VULN.value,))]


def split_scan_spec(spec: str | Path) -> tuple[Path, str]:
    """Split `scan.json::TARGET`. A file whose name really contains `::` wins over the syntax."""
    raw = str(spec)
    if "::" not in raw or Path(raw).is_file():
        return Path(raw), ""
    path, _, label = raw.rpartition("::")
    if not path or not label.strip():
        raise ValueError(f"Invalid scan argument '{raw}'. Expected FILE or FILE::TARGET.")
    return Path(path), label.strip()


def _parse_scan(
    spec: str | Path,
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
) -> tuple[list[Finding], list[Coverage], _ScanContext]:
    p, label = split_scan_spec(spec)
    if not p.is_file():
        raise FileNotFoundError(f"Scan file not found: {p}")
    size = p.stat().st_size
    if size > MAX_SCAN_BYTES:
        raise ValueError(
            f"Scan file {p} is {size // (1024 * 1024)} MB, exceeding 100 MB safety limit."
        )
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"Scan file {p} is not valid JSON ({exc}). Did the scanner fail?") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Unsupported scan file format in {p}: expected JSON object")

    ctx = _ScanContext(
        source_path=p, root=Path(root) if root is not None else None, label=label, strip=tuple(strip_prefixes)
    )
    parser = _select_parser(raw, p)
    try:
        findings, coverage = parser(raw, ctx)
    except (AttributeError, IndexError, KeyError, TypeError) as exc:
        # Half-understood output must not be mistaken for a clean scan.
        raise ValueError(f"Malformed scan file {p}: its structure does not match its format ({exc}).") from exc
    _check_stripping([ctx])
    return findings, coverage, ctx


def _select_parser(raw: dict[str, Any], p: Path) -> Any:
    if "runs" in raw and ("version" in raw or "$schema" in raw):
        return _parse_sarif
    if "SchemaVersion" in raw and ("ArtifactName" in raw or "ArtifactType" in raw or "Trivy" in raw or "Results" in raw):
        return _parse_trivy_json
    if "Results" in raw and "ArtifactName" in raw:
        return _parse_trivy_json
    if "matches" in raw and "descriptor" in raw:
        return _parse_grype_json
    if "results" in raw and "metrics" not in raw and "errors" not in raw:
        res_val = raw.get("results")
        if not res_val and set(raw) <= {"results", "experimental_config", "image_metadata", "license_summary"}:
            return _parse_osv_scanner_json
        if isinstance(res_val, list) and res_val and isinstance(res_val[0], dict) and ("packages" in res_val[0] or "source" in res_val[0]):
            return _parse_osv_scanner_json
    if raw.get("auditReportVersion") == 2 and "vulnerabilities" in raw:
        return _parse_npm_audit_json
    if "dependencies" in raw and isinstance(raw.get("dependencies"), list) and (
        not raw["dependencies"] or any(isinstance(d, dict) and "vulns" in d for d in raw["dependencies"])
    ):
        return _parse_pip_audit_json
    raise ValueError(
        f"Unrecognized security scan format in {p}. "
        "Supported: SARIF 2.1.0, Trivy JSON, Grype JSON, OSV-Scanner JSON, npm audit JSON (v2), pip-audit JSON."
    )


def detect_and_parse_with_meta(
    path: str | Path,
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
) -> tuple[list[Finding], set[str]]:
    """Auto-detect scan format and return `(findings, detected_scanners)`."""
    findings, coverage, _ = _parse_scan(path, strip_prefixes=strip_prefixes, root=root)
    return findings, {c.scanner for c in coverage}


def detect_and_parse(
    path: str | Path,
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
) -> list[Finding]:
    """Auto-detect scan format and return normalized findings."""
    return _parse_scan(path, strip_prefixes=strip_prefixes, root=root)[0]


def _is_generic_title(f: Finding) -> bool:
    t = f.title.strip().lower()
    return t == f.rule_id.lower() or t == f"{f.rule_id} in {f.package}".lower()


def _merge_findings(a: Finding, b: Finding) -> Finding:
    """Order-independent lossless merge of two findings sharing a fingerprint."""
    def _rank_key(f: Finding) -> tuple[int, int, str]:
        return (-f.severity.rank, _SCANNER_PRIORITY.get(f.scanner, 99), f.scanner)

    primary, secondary = (a, b) if _rank_key(a) <= _rank_key(b) else (b, a)
    title = primary.title
    if _is_generic_title(primary) and not _is_generic_title(secondary):
        title = secondary.title
    aliases = tuple(sorted({*primary.aliases, *secondary.aliases}))
    return replace(
        primary,
        title=title,
        # SARIF does not name the distro; keep it if the other report did.
        target=secondary.target if primary.target == "os:linux" else primary.target,
        aliases=aliases,
        alt_fingerprints=tuple(sorted({*primary.alt_fingerprints, *secondary.alt_fingerprints})),
        package=primary.package or secondary.package,
        installed_version=primary.installed_version or secondary.installed_version,
        fixed_version=primary.fixed_version or secondary.fixed_version,
        purl=primary.purl or secondary.purl,
        line=primary.line if primary.line is not None else secondary.line,
        message=primary.message if len(primary.message) >= len(secondary.message) else secondary.message,
        help_uri=primary.help_uri or secondary.help_uri,
    )


@dataclass
class ScanLoad:
    """Deduplicated findings from all scan files, plus what those files covered."""
    findings: list[Finding]
    coverage: list[Coverage]
    warnings: list[str] = field(default_factory=list)

    @property
    def scanners(self) -> set[str]:
        return {c.scanner for c in self.coverage}


def _apply_aliases(findings: list[Finding], known_aliases: dict[tuple[str, str], str]) -> list[Finding]:
    """Rename GHSA-only findings to the CVE another scan (or state.json) knows them by."""
    names: dict[tuple[str, str], set[str]] = {k: {v} for k, v in known_aliases.items()}
    for f in findings:
        if f.identity == "package" and f.rule_id.upper().startswith("CVE-"):
            for alias in f.aliases:
                names.setdefault((alias.upper(), f.package), set()).add(f.rule_id)
    out: list[Finding] = []
    for f in findings:
        cves = names.get((f.rule_id.upper(), f.package), set())
        if f.identity == "package" and not f.rule_id.upper().startswith("CVE-") and len(cves) == 1:
            title = "" if _is_generic_title(f) else f.title
            f = _vuln_finding(
                [*cves, f.rule_id, *f.aliases], scanner=f.scanner, target=f.target, artifact=f.artifact,
                package=f.package, version=f.installed_version, fixed=f.fixed_version, purl=f.purl,
                severity=f.severity, title=title, message=f.message, help_uri=f.help_uri, line=f.line,
            )
        out.append(f)
    return out


def load_scan_set(
    paths: Iterable[str | Path],
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
    known_aliases: dict[tuple[str, str], str] | None = None,
) -> ScanLoad:
    """Load scan files (each `FILE` or `FILE::TARGET`) and losslessly merge duplicates across scanners."""
    parsed: list[Finding] = []
    coverage: list[Coverage] = []
    contexts: list[_ScanContext] = []
    prefixes = tuple(strip_prefixes)
    for path in paths:
        found, cover, ctx = _parse_scan(path, strip_prefixes=prefixes, root=root)
        parsed.extend(found)
        coverage.extend(cover)
        contexts.append(ctx)
    _check_stripping(contexts)

    by_fp: dict[str, Finding] = {}
    for f in _apply_aliases(parsed, known_aliases or {}):
        existing = by_fp.get(f.fingerprint)
        by_fp[f.fingerprint] = f if existing is None else _merge_findings(existing, f)
    ordered = sorted(
        by_fp.values(),
        key=lambda f: (-f.severity.rank, f.category.value, f.rule_id, f.artifact, f.target, f.package, f.fingerprint),
    )
    return ScanLoad(ordered, coverage, [note for ctx in contexts for note in ctx.warnings])


def load_scans_with_meta(
    paths: Iterable[str | Path],
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
) -> tuple[list[Finding], set[str]]:
    """Load and deduplicate findings; also returns the names of all detected scanners.

    Prefer `load_scan_set`, whose coverage also says which image or folder each scanner looked at.
    """
    loaded = load_scan_set(paths, strip_prefixes=strip_prefixes, root=root)
    return loaded.findings, loaded.scanners


def load_scans(
    paths: Iterable[str | Path],
    *,
    strip_prefixes: Iterable[str] = (),
    root: str | Path | None = None,
) -> list[Finding]:
    """Load and losslessly deduplicate findings across one or more scan files."""
    return load_scan_set(paths, strip_prefixes=strip_prefixes, root=root).findings
