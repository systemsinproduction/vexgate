"""Multi-scanner parsers with collision-free `vg1_` fingerprinting & cross-ecosystem normalization.

Supported native formats (zero external dependencies):
  - SARIF 2.1.0 (Trivy SARIF, Grype SARIF, Semgrep, Gitleaks, CodeQL, Checkov, Bandit, OSV-Scanner)
  - Trivy JSON (Vulnerabilities, Misconfigurations, Secrets, Container Images, & clean 0-finding reports)
  - Grype JSON (Directory & Container Image scans, with automatic GHSA -> CVE alias resolution)
  - OSV-Scanner JSON
  - npm audit JSON (v2 / npm 7+)
  - pip-audit JSON

Fingerprints use versioned prefix `vg1_<12 hex>` and are intentionally stable across rescans,
mutable container image tags/SHAs, and minor/patch dependency updates while strictly separating
distinct secrets, K8s containers, IaC resources, and multi-major-version lockfile packages.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import posixpath
import re
from typing import Any
from urllib.parse import unquote

from vexgate.models import Finding, FindingCategory, Severity

MAX_SCAN_BYTES = 100 * 1024 * 1024  # 100 MB safety cap against malformed/oversized inputs

_OS_PKG_DB_PATHS = (
    "lib/apk/db/installed",
    "var/lib/dpkg/status",
    "var/lib/rpm/packages",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "var/lib/rpm/rpmdb.sqlite",
)
_TRIVY_OS_TARGET_RE = re.compile(r"^.+?\s+\(([a-z0-9._-]+)(?:\s+([0-9][0-9.]*))?\)$", re.IGNORECASE)
_KNOWN_OS_DISTROS = {
    "debian", "ubuntu", "alpine", "redhat", "rhel", "centos", "rocky", "alma",
    "fedora", "amazon", "amzn", "oracle", "suse", "opensuse", "sles",
    "mariner", "azurelinux", "wolfi", "chainguard", "photon", "arch",
    "kali", "distroless", "cbl-mariner",
}
_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
_PYPI_LOCKFILES = ("requirements", "pyproject.toml", "poetry.lock", "pipfile.lock", "uv.lock", "setup.py", "setup.cfg")
_GIT_META_FP_KEYS = {"commitsha", "commit", "email", "date", "author", "committer"}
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


def _norm_path(raw: str | None, *, strip_prefixes: tuple[str, ...] | list[str] = ()) -> str:
    if not raw or not isinstance(raw, str):
        return "unknown"
    p = unquote(raw.strip()).replace("\\", "/")
    p = re.sub(r"^file://", "", p)
    p = re.sub(r"^(\./|/)+", "", p)
    if p:
        normed = posixpath.normpath(p)
        # Prevent leading ../ traversal drift while keeping clean relative paths
        while normed.startswith("../"):
            normed = normed[3:]
        p = "" if normed in (".", "..") else normed.lstrip("/")
    for pref in strip_prefixes:
        cp = pref.strip().replace("\\", "/").lstrip("/")
        if cp and not cp.endswith("/"):
            cp += "/"
        if cp and p.startswith(cp):
            p = p[len(cp):]
            break
    return p or "unknown"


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


def _norm_target(
    raw_target: Any,
    *,
    res_class: str = "",
    res_type: str = "",
    distro_name: str = "",
    distro_version: str = "",
    strip_prefixes: tuple[str, ...] | list[str] = (),
) -> str:
    """Normalize filesystem paths and container image targets (stripping mutable tags/SHAs)."""
    # Grype image scans pass a dict for source.target containing mutable imageID / userInput
    if isinstance(raw_target, dict):
        raw_target = raw_target.get("userInput") or raw_target.get("imageID") or "container-image"

    raw_s = str(raw_target or "").strip()

    # Trivy container OS package results: "local/app:<git-sha> (debian 12.8)" -> "os:debian-12"
    # Guard against ordinary filenames containing parentheses like "docs/report (final)"
    m_os = _TRIVY_OS_TARGET_RE.match(raw_s)
    is_os_target = res_class == "os-pkgs" or (m_os is not None and m_os.group(1).lower() in _KNOWN_OS_DISTROS)
    if is_os_target:
        if m_os:
            return _canonical_os_distro(m_os.group(1), m_os.group(2) or "")
        if res_type:
            return _canonical_os_distro(res_type, "")

    normed = _norm_path(raw_s, strip_prefixes=strip_prefixes)

    # Grype OS package DB paths (/lib/apk/db/installed, /var/lib/dpkg/status, etc.) -> "os:<distro>"
    if distro_name and any(normed.lower().startswith(dbp) for dbp in _OS_PKG_DB_PATHS):
        return _canonical_os_distro(distro_name, distro_version)

    # Strip mutable :tag or @sha256:... if raw_target looked like an image reference without path separators
    if "@" in normed and "sha256:" in normed:
        normed = normed.split("@", 1)[0]
    return normed or "unknown"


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
    if any(k in t for k in _PYPI_LOCKFILES):
        return "pypi"
    if "package-lock.json" in t or "yarn.lock" in t or "pnpm-lock.yaml" in t or "package.json" in t:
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
    v = (version or "").strip()
    m = re.match(r"^v?(\d+)(?:\.|-|~|\+|$)", v, re.IGNORECASE)
    return f"v{m.group(1)}" if m else ""


def _hash_snippet(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]


def make_fingerprint(
    rule_id: str,
    target: str,
    package: str = "",
    purl: str = "",
    partial_fp: str = "",
    *,
    category: FindingCategory = FindingCategory.VULN,
    installed_version: str = "",
    discriminator: str = "",
    line: int | None = None,
) -> str:
    """Compute a deterministic, collision-resistant versioned fingerprint (`vg1_<12 hex>`)."""
    rid = (rule_id or "UNKNOWN").strip().upper()
    tgt = _norm_path(target).lower() if not str(target).startswith("os:") else str(target).lower()
    pkg_id = _canonical_pkg_name(package, purl, target)

    if category == FindingCategory.SECRET:
        disc = discriminator.strip() or partial_fp.strip() or (f"line:{line}" if line is not None else "loc")
        key = f"sec|{rid}|{tgt}|{disc}"
    elif category == FindingCategory.MISCONFIG:
        disc = discriminator.strip() or partial_fp.strip() or (f"line:{line}" if line is not None else "loc")
        key = f"cfg|{rid}|{tgt}|{disc}"
    elif pkg_id:
        major = _major_version_track(installed_version)
        key = f"pkg|{rid}|{tgt}|{pkg_id}|{major}" if major else f"pkg|{rid}|{tgt}|{pkg_id}"
    elif category == FindingCategory.SAST or partial_fp or discriminator:
        disc = partial_fp.strip() or discriminator.strip() or (f"line:{line}" if line is not None else "loc")
        key = f"sast|{rid}|{tgt}|{disc}"
    else:
        disc = f"line:{line}" if line is not None else "loc"
        key = f"loc|{rid}|{tgt}|{disc}"

    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"vg1_{digest}"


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


def _classify_sarif_category(scanner: str, rule_id: str, package: str) -> FindingCategory:
    sc = scanner.lower()
    rid = rule_id.upper()
    if sc in ("gitleaks", "trufflehog", "detect-secrets"):
        return FindingCategory.SECRET
    if package or rid.startswith(("CVE-", "GHSA-", "OSV-", "PYSEC-", "RUSTSEC-")):
        return FindingCategory.VULN
    if sc in ("checkov", "tfsec", "kics", "hadolint") or re.match(r"^(AVD-)?(DS|KSV|GCP|AWS|AZU|CKV)[-_]", rid):
        return FindingCategory.MISCONFIG
    if "secret" in rid.lower() or "api-key" in rid.lower() or "private-key" in rid.lower():
        return FindingCategory.SECRET
    return FindingCategory.SAST


def _parse_sarif(data: dict[str, Any], *, strip_prefixes: tuple[str, ...] = ()) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanners: set[str] = set()
    for run in data.get("runs", []) or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        scanner = (driver.get("name") or "sarif").strip().lower()[:40] or "sarif"
        scanners.add(scanner)

        rules_by_id: dict[str, dict[str, Any]] = {}
        for r in driver.get("rules", []) or []:
            if r.get("id"):
                rules_by_id[str(r["id"])] = r
        for ext in (run.get("tool") or {}).get("extensions", []) or []:
            for r in ext.get("rules", []) or []:
                if r.get("id"):
                    rules_by_id.setdefault(str(r["id"]), r)

        for res in run.get("results", []) or []:
            # Skip non-failure SARIF results (e.g. kind: pass / notApplicable / informational)
            kind = str(res.get("kind") or "fail").strip().lower()
            if kind in ("pass", "notapplicable", "informational"):
                continue

            rule_id = str(res.get("ruleId") or (res.get("rule") or {}).get("id") or "UNKNOWN").strip()
            rule_meta = rules_by_id.get(rule_id, {})
            rule_props = rule_meta.get("properties") or {}
            res_props = res.get("properties") or {}

            msg_obj = res.get("message") or {}
            message = str(msg_obj.get("text") or msg_obj.get("markdown") or "").strip()

            # Restrict message-body Severity:/Package: extraction strictly to Trivy SARIF
            # so untrusted source snippets in Semgrep/CodeQL cannot hijack severity.
            explicit = res_props.get("severity") or rule_props.get("severity")
            if not explicit and scanner == "trivy" and "Severity:" in message:
                m_sev = re.search(r"Severity:\s*([A-Za-z]+)", message)
                if m_sev:
                    explicit = m_sev.group(1).strip()

            sev: Severity | None = Severity.parse(str(explicit)) if explicit else None
            if sev is None or sev == Severity.UNKNOWN:
                sev = (
                    _severity_from_cvss(res_props.get("security-severity"))
                    or _severity_from_cvss(rule_props.get("security-severity"))
                )
            if sev is None or sev == Severity.UNKNOWN:
                level = res.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level")
                sev = Severity.parse(level)
            if sev == Severity.UNKNOWN and scanner in ("gitleaks", "trufflehog"):
                sev = Severity.HIGH

            locs = res.get("locations") or []
            target = "unknown"
            line: int | None = None
            col: int | None = None
            snippet_text = ""
            if locs:
                ploc = (locs[0] or {}).get("physicalLocation") or {}
                uri = (ploc.get("artifactLocation") or {}).get("uri")
                if uri:
                    target = _norm_target(uri, strip_prefixes=strip_prefixes)
                reg = ploc.get("region") or {}
                if isinstance(reg.get("startLine"), int):
                    line = reg["startLine"]
                if isinstance(reg.get("startColumn"), int):
                    col = reg["startColumn"]
                snippet_text = str((reg.get("snippet") or {}).get("text") or "").strip()

            title = str(
                (rule_meta.get("shortDescription") or {}).get("text")
                or rule_meta.get("name")
                or rule_id
            ).strip()
            help_uri = _safe_http_uri(rule_meta.get("helpUri"))

            package = str(res_props.get("package") or res_props.get("pkgName") or "").strip()
            installed = str(res_props.get("installedVersion") or "").strip()
            fixed = str(res_props.get("fixedVersion") or "").strip()
            purl = str(res_props.get("purl") or "").strip()
            if scanner == "trivy":
                if not package and "Package:" in message:
                    m = re.search(r"Package:\s*([^\n\r,]+)", message)
                    if m:
                        package = m.group(1).strip()
                if not installed and "Installed Version:" in message:
                    m = re.search(r"Installed Version:\s*([^\n\r,]+)", message)
                    if m:
                        installed = m.group(1).strip()
                if not fixed and "Fixed Version:" in message:
                    m = re.search(r"Fixed Version:\s*([^\n\r,]+)", message)
                    if m:
                        fixed = m.group(1).strip()

            canon_pkg = _canonical_pkg_name(package, purl, target)
            category = _classify_sarif_category(scanner, rule_id, canon_pkg)

            # Extract stable content fingerprint (NEVER commitSha / email / date / author)
            pfp_map = res.get("partialFingerprints") or {}
            partial_fp = ""
            for preferred_key in ("secretFingerprint", "primaryLocationLineHash", "matchBasedId/v1", "semgrep/v1"):
                v = str(pfp_map.get(preferred_key) or "").strip()
                if v:
                    partial_fp = v
                    break
            if not partial_fp:
                for k, v in pfp_map.items():
                    if str(k).strip().lower() in _GIT_META_FP_KEYS:
                        continue
                    sv = str(v or "").strip()
                    if sv:
                        partial_fp = sv
                        break

            if category == FindingCategory.SECRET and (partial_fp.upper() == "REDACTED" or "***" in partial_fp):
                partial_fp = ""

            discriminator = ""
            if not partial_fp:
                is_redacted_snip = (
                    category == FindingCategory.SECRET
                    and (snippet_text.upper() == "REDACTED" or "***" in snippet_text)
                )
                if snippet_text and not is_redacted_snip:
                    discriminator = f"snip:{_hash_snippet(snippet_text)}"
                elif line is not None:
                    discriminator = f"line:{line}:{col}" if col is not None else f"line:{line}"

            fp = make_fingerprint(
                rule_id=rule_id,
                target=target,
                package=canon_pkg,
                purl=purl,
                partial_fp=partial_fp,
                category=category,
                installed_version=installed,
                discriminator=discriminator,
                line=line,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
                    rule_id=rule_id[:120],
                    title=title[:140],
                    severity=sev,
                    scanner=scanner,
                    target=target[:240],
                    category=category,
                    package=canon_pkg[:120],
                    installed_version=installed[:80],
                    fixed_version=fixed[:80],
                    purl=purl[:240],
                    line=line,
                    message=message[:400],
                    help_uri=help_uri,
                )
            )
    return findings, scanners


def _parse_trivy_json(data: dict[str, Any], *, strip_prefixes: tuple[str, ...] = ()) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    for res in data.get("Results", []) or []:
        res_class = str(res.get("Class") or "").strip().lower()
        res_type = str(res.get("Type") or "").strip().lower()
        target = _norm_target(
            res.get("Target") or data.get("ArtifactName") or "unknown",
            res_class=res_class,
            res_type=res_type,
            strip_prefixes=strip_prefixes,
        )
        for v in res.get("Vulnerabilities", []) or []:
            cve = str(v.get("VulnerabilityID") or "UNKNOWN").strip()
            raw_pkg = str(v.get("PkgName") or "").strip()
            inst = str(v.get("InstalledVersion") or "").strip()
            fix = str(v.get("FixedVersion") or "").strip()
            purl = str((v.get("PkgIdentifier") or {}).get("PURL") or "").strip()
            canon_pkg = _canonical_pkg_name(raw_pkg, purl, target)
            title = str(v.get("Title") or f"{cve} in {canon_pkg or raw_pkg}").strip()
            msg = str(v.get("Description") or "").strip()
            help_uri = _safe_http_uri(v.get("PrimaryURL"))
            sev = Severity.parse(v.get("Severity"))
            fp = make_fingerprint(
                rule_id=cve,
                target=target,
                package=canon_pkg,
                purl=purl,
                category=FindingCategory.VULN,
                installed_version=inst,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
                    rule_id=cve[:120],
                    title=title[:140],
                    severity=sev,
                    scanner="trivy",
                    target=target[:240],
                    category=FindingCategory.VULN,
                    package=canon_pkg[:120],
                    installed_version=inst[:80],
                    fixed_version=fix[:80],
                    purl=purl[:240],
                    message=msg[:400],
                    help_uri=help_uri,
                )
            )
        for m in res.get("Misconfigurations", []) or []:
            if str(m.get("Status") or "FAIL").upper() == "PASS":
                continue
            mid = str(m.get("ID") or m.get("AVDID") or "MISCONFIG").strip()
            title = str(m.get("Title") or mid).strip()
            msg = str(m.get("Message") or m.get("Description") or "").strip()
            sev = Severity.parse(m.get("Severity"))
            cause = m.get("CauseMetadata") or {}
            line = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
            resource = str(cause.get("Resource") or "").strip()
            code_lines = ((cause.get("Code") or {}).get("Lines")) or []
            code_blob = "\n".join(str(ln.get("Content") or "") for ln in code_lines if isinstance(ln, dict))
            disc = ""
            if resource:
                disc = f"res:{resource.lower()}"
                if line is not None:
                    disc += f":L{line}"
            elif code_blob.strip():
                disc = f"code:{_hash_snippet(code_blob)}"
            elif line is not None:
                disc = f"line:{line}"
            fp = make_fingerprint(
                rule_id=mid,
                target=target,
                category=FindingCategory.MISCONFIG,
                discriminator=disc,
                line=line,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
                    rule_id=mid[:120],
                    title=title[:140],
                    severity=sev,
                    scanner="trivy",
                    target=target[:240],
                    category=FindingCategory.MISCONFIG,
                    line=line,
                    message=msg[:400],
                    help_uri=_safe_http_uri(m.get("PrimaryURL")),
                )
            )
        for s in res.get("Secrets", []) or []:
            sid = str(s.get("RuleID") or "SECRET").strip()
            title = str(s.get("Title") or sid).strip()
            sev = Severity.parse(s.get("Severity"))
            line = s.get("StartLine") if isinstance(s.get("StartLine"), int) else None
            # Hash raw match/code content into discriminator WITHOUT ever storing the raw secret.
            # When Trivy redacts secrets (`*****`) or omits Match, include code_blob hash AND StartLine
            # so distinct secrets in the same file never collide.
            match_str = str(s.get("Match") or "").strip()
            code_lines = ((s.get("Code") or {}).get("Lines")) or []
            code_blob = "\n".join(str(ln.get("Content") or "") for ln in code_lines if isinstance(ln, dict))
            is_masked = ("***" in match_str) or (not match_str)
            if not is_masked:
                disc = f"m:{_hash_snippet(match_str)}"
            else:
                disc_parts: list[str] = []
                if match_str:
                    disc_parts.append(f"m:{_hash_snippet(match_str)}")
                if code_blob.strip():
                    disc_parts.append(f"c:{_hash_snippet(code_blob)}")
                if line is not None:
                    disc_parts.append(f"L{line}")
                disc = ":".join(disc_parts) if disc_parts else "loc"
            fp = make_fingerprint(
                rule_id=sid,
                target=target,
                category=FindingCategory.SECRET,
                discriminator=disc,
                line=line,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
                    rule_id=sid[:120],
                    title=title[:140],
                    severity=sev,
                    scanner="trivy",
                    target=target[:240],
                    category=FindingCategory.SECRET,
                    line=line,
                    message=str(s.get("Category") or "Hardcoded secret detected")[:400],
                )
            )
    return findings, {"trivy"}


def _parse_grype_json(data: dict[str, Any], *, strip_prefixes: tuple[str, ...] = ()) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    distro = data.get("distro") or {}
    distro_name = str(distro.get("name") or "").strip()
    distro_ver = str(distro.get("version") or "").strip()
    source_raw = (data.get("source") or {}).get("target") or "grype-target"
    source_target = _norm_target(
        source_raw,
        distro_name=distro_name,
        distro_version=distro_ver,
        strip_prefixes=strip_prefixes,
    )
    for m in data.get("matches", []) or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        raw_id = str(vuln.get("id") or "UNKNOWN").strip()
        cve = raw_id
        if not raw_id.upper().startswith("CVE-"):
            for rv in m.get("relatedVulnerabilities") or []:
                rv_id = str((rv or {}).get("id") or "").strip()
                if rv_id.upper().startswith("CVE-"):
                    cve = rv_id
                    break
        raw_pkg = str(art.get("name") or "").strip()
        inst = str(art.get("version") or "").strip()
        purl = str(art.get("purl") or "").strip()
        fix_vers = (vuln.get("fix") or {}).get("versions") or []
        fix = ", ".join(str(x) for x in fix_vers[:3])
        locs = art.get("locations") or []
        loc_path = locs[0].get("path") if locs and isinstance(locs[0], dict) and locs[0].get("path") else None
        target = _norm_target(
            loc_path or source_target,
            distro_name=distro_name,
            distro_version=distro_ver,
            strip_prefixes=strip_prefixes,
        )
        canon_pkg = _canonical_pkg_name(raw_pkg, purl, target)
        sev = Severity.parse(vuln.get("severity"))
        title = f"{cve} in {canon_pkg}" if canon_pkg else cve
        msg = str(vuln.get("description") or "").strip()
        help_uri = _safe_http_uri(vuln.get("dataSource"))
        fp = make_fingerprint(
            rule_id=cve,
            target=target,
            package=canon_pkg,
            purl=purl,
            category=FindingCategory.VULN,
            installed_version=inst,
        )
        findings.append(
            Finding(
                fingerprint=fp,
                rule_id=cve[:120],
                title=title[:140],
                severity=sev,
                scanner="grype",
                target=target[:240],
                category=FindingCategory.VULN,
                package=canon_pkg[:120],
                installed_version=inst[:80],
                fixed_version=fix[:80],
                purl=purl[:240],
                message=msg[:400],
                help_uri=help_uri,
            )
        )
    return findings, {"grype"}


def _parse_osv_scanner_json(data: dict[str, Any], *, strip_prefixes: tuple[str, ...] = ()) -> tuple[list[Finding], set[str]]:
    """Parse Google OSV-Scanner JSON output natively."""
    findings: list[Finding] = []
    for res in data.get("results", []) or []:
        source_path = (res.get("source") or {}).get("path") or "osv-target"
        target = _norm_target(source_path, strip_prefixes=strip_prefixes)
        for pkg_entry in res.get("packages", []) or []:
            pkg_obj = pkg_entry.get("package") or {}
            raw_pkg = str(pkg_obj.get("name") or "").strip()
            inst = str(pkg_obj.get("version") or "").strip()
            eco = str(pkg_obj.get("ecosystem") or "").strip().lower()
            purl_eco = {"pypi": "pypi", "npm": "npm", "go": "golang", "maven": "maven", "crates.io": "cargo"}.get(eco, eco)
            purl = f"pkg:{purl_eco}/{raw_pkg}@{inst}" if purl_eco and raw_pkg and inst else ""
            canon_pkg = _canonical_pkg_name(raw_pkg, purl, target)

            # Index max_severity from groups if present
            group_sev: dict[str, Severity] = {}
            for grp in pkg_entry.get("groups", []) or []:
                g_sev = _severity_from_cvss(grp.get("max_severity"))
                if g_sev is not None:
                    for gid in grp.get("ids", []) or []:
                        group_sev[str(gid)] = g_sev

            for v in pkg_entry.get("vulnerabilities", []) or []:
                vid = str(v.get("id") or "UNKNOWN").strip()
                aliases = [str(a).strip() for a in (v.get("aliases") or []) if a]
                cve = next((a for a in aliases if a.upper().startswith("CVE-")), vid)
                sev = (
                    Severity.parse((v.get("database_specific") or {}).get("severity"))
                )
                if sev == Severity.UNKNOWN:
                    sev = group_sev.get(vid, Severity.UNKNOWN)
                if sev == Severity.UNKNOWN:
                    for s_obj in v.get("severity") or []:
                        parsed_cvss = _severity_from_cvss(s_obj.get("score"))
                        if parsed_cvss:
                            sev = parsed_cvss
                            break

                fixes: list[str] = []
                for aff in v.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if ev.get("fixed"):
                                fixes.append(str(ev["fixed"]))
                fix_ver = ", ".join(dict.fromkeys(fixes))[:80]
                title = str(v.get("summary") or f"{cve} in {canon_pkg}").strip()
                msg = str(v.get("details") or "").strip()
                refs = v.get("references") or []
                help_uri = _safe_http_uri(refs[0].get("url") if refs and isinstance(refs[0], dict) else "")
                fp = make_fingerprint(
                    rule_id=cve,
                    target=target,
                    package=canon_pkg,
                    purl=purl,
                    category=FindingCategory.VULN,
                    installed_version=inst,
                )
                findings.append(
                    Finding(
                        fingerprint=fp,
                        rule_id=cve[:120],
                        title=title[:140],
                        severity=sev,
                        scanner="osv-scanner",
                        target=target[:240],
                        category=FindingCategory.VULN,
                        package=canon_pkg[:120],
                        installed_version=inst[:80],
                        fixed_version=fix_ver,
                        purl=purl[:240],
                        message=msg[:400],
                        help_uri=help_uri,
                    )
                )
    return findings, {"osv-scanner"}


def _resolve_npm_lock_versions(source_path: Path | None) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Read sibling package-lock.json (if present) to map node paths & package names to exact installed versions."""
    by_node: dict[str, str] = {}
    by_pkg: dict[str, list[str]] = {}
    if source_path is None:
        return by_node, by_pkg
    lock_path = source_path.parent / "package-lock.json"
    if not lock_path.is_file():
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
            if not ver or not _EXACT_SEMVER_RE.match(ver):
                continue
            np = str(node_path).strip().lstrip("/")
            if np:
                by_node[np] = ver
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


def _parse_npm_audit_json(
    data: dict[str, Any],
    *,
    strip_prefixes: tuple[str, ...] = (),
    source_path: Path | None = None,
) -> tuple[list[Finding], set[str]]:
    """Parse `npm audit --json` (npm v7+ auditReportVersion == 2)."""
    findings: list[Finding] = []
    target = _norm_path("package-lock.json", strip_prefixes=strip_prefixes)
    vulns = data.get("vulnerabilities") or {}
    if not isinstance(vulns, dict):
        return findings, {"npm-audit"}

    by_node, by_pkg = _resolve_npm_lock_versions(source_path)

    for pkg_name, entry in vulns.items():
        if not isinstance(entry, dict):
            continue
        via_list = entry.get("via")
        if not isinstance(via_list, list):
            continue
        canon_pkg = _canonical_pkg_name(str(pkg_name), target=target)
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
            rule_id = ""
            raw_cve = via.get("cve")
            if isinstance(raw_cve, str) and raw_cve.strip().upper().startswith("CVE-"):
                rule_id = raw_cve.strip().upper()
            if not rule_id and url:
                m_ghsa = re.search(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", url, re.IGNORECASE)
                m_cve = re.search(r"(CVE-\d{4}-\d+)", url, re.IGNORECASE)
                if m_cve:
                    rule_id = m_cve.group(1).upper()
                elif m_ghsa:
                    rule_id = m_ghsa.group(1)
            if not rule_id:
                rule_id = f"NPM-{via.get('source') or canon_pkg}"
            sev = Severity.parse(via.get("severity") or entry.get("severity"))
            title = str(via.get("title") or f"{rule_id} in {canon_pkg}").strip()
            for inst in resolved_versions:
                purl = f"pkg:npm/{canon_pkg}@{inst}" if (canon_pkg and inst) else (f"pkg:npm/{canon_pkg}" if canon_pkg else "")
                fp = make_fingerprint(
                    rule_id=rule_id,
                    target=target,
                    package=canon_pkg,
                    purl=purl,
                    category=FindingCategory.VULN,
                    installed_version=inst,
                )
                findings.append(
                    Finding(
                        fingerprint=fp,
                        rule_id=rule_id[:120],
                        title=title[:140],
                        severity=sev,
                        scanner="npm-audit",
                        target=target[:240],
                        category=FindingCategory.VULN,
                        package=canon_pkg[:120],
                        installed_version=inst[:80],
                        fixed_version=fix_str[:80],
                        purl=purl[:240],
                        message=title[:400],
                        help_uri=url,
                    )
                )
    return findings, {"npm-audit"}


def _parse_pip_audit_json(data: dict[str, Any], *, strip_prefixes: tuple[str, ...] = ()) -> tuple[list[Finding], set[str]]:
    """Parse `pip-audit --format json` output natively."""
    findings: list[Finding] = []
    target = _norm_path("requirements.txt", strip_prefixes=strip_prefixes)
    for dep in data.get("dependencies", []) or []:
        if not isinstance(dep, dict):
            continue
        raw_pkg = str(dep.get("name") or "").strip()
        inst = str(dep.get("version") or "").strip()
        purl = f"pkg:pypi/{raw_pkg}@{inst}" if raw_pkg and inst else ""
        canon_pkg = _canonical_pkg_name(raw_pkg, purl, target)
        for v in dep.get("vulns") or []:
            if not isinstance(v, dict):
                continue
            vid = str(v.get("id") or "UNKNOWN").strip()
            aliases = [str(a).strip() for a in (v.get("aliases") or []) if a]
            cve = next((a for a in aliases if a.upper().startswith("CVE-")), vid)
            fixes = ", ".join(str(x) for x in (v.get("fix_versions") or [])[:3])
            desc = str(v.get("description") or "").strip()
            title = desc.splitlines()[0][:140] if desc else f"{cve} in {canon_pkg}"
            # pip-audit omits severity -> default HIGH for CVEs so gate fails closed unless triaged
            sev = Severity.parse(v.get("severity"))
            if sev == Severity.UNKNOWN:
                sev = Severity.HIGH
            fp = make_fingerprint(
                rule_id=cve,
                target=target,
                package=canon_pkg,
                purl=purl,
                category=FindingCategory.VULN,
                installed_version=inst,
            )
            findings.append(
                Finding(
                    fingerprint=fp,
                    rule_id=cve[:120],
                    title=title[:140],
                    severity=sev,
                    scanner="pip-audit",
                    target=target[:240],
                    category=FindingCategory.VULN,
                    package=canon_pkg[:120],
                    installed_version=inst[:80],
                    fixed_version=fixes[:80],
                    purl=purl[:240],
                    message=desc[:400],
                )
            )
    return findings, {"pip-audit"}


def detect_and_parse_with_meta(
    path: str | Path,
    *,
    strip_prefixes: tuple[str, ...] | list[str] = (),
) -> tuple[list[Finding], set[str]]:
    """Auto-detect scan format and return `(findings, detected_scanners)`."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Scan file not found: {p}")
    size = p.stat().st_size
    if size > MAX_SCAN_BYTES:
        raise ValueError(
            f"Scan file {p} is {size // (1024 * 1024)} MB, exceeding 100 MB safety limit."
        )
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Unsupported scan file format in {p}: expected JSON object")

    sp = tuple(strip_prefixes)
    if "runs" in raw and ("version" in raw or "$schema" in raw):
        return _parse_sarif(raw, strip_prefixes=sp)
    if "Results" in raw and ("SchemaVersion" in raw or "ArtifactName" in raw):
        return _parse_trivy_json(raw, strip_prefixes=sp)
    if "SchemaVersion" in raw and ("ArtifactName" in raw or "ArtifactType" in raw or "Trivy" in raw):
        return _parse_trivy_json(raw, strip_prefixes=sp)
    if "matches" in raw and "descriptor" in raw:
        return _parse_grype_json(raw, strip_prefixes=sp)
    if "results" in raw and "metrics" not in raw and "errors" not in raw:
        res_val = raw.get("results")
        if res_val is None and set(raw.keys()) <= {"results", "experimental_config"}:
            return _parse_osv_scanner_json(raw, strip_prefixes=sp)
        if isinstance(res_val, list):
            if not res_val and set(raw.keys()) <= {"results", "experimental_config"}:
                return _parse_osv_scanner_json(raw, strip_prefixes=sp)
            if res_val and isinstance(res_val[0], dict) and ("packages" in res_val[0] or "source" in res_val[0]):
                return _parse_osv_scanner_json(raw, strip_prefixes=sp)
    if raw.get("auditReportVersion") == 2 and "vulnerabilities" in raw:
        return _parse_npm_audit_json(raw, strip_prefixes=sp, source_path=p)
    if "dependencies" in raw and isinstance(raw.get("dependencies"), list) and (
        not raw["dependencies"] or isinstance(raw["dependencies"][0], dict) and "vulns" in raw["dependencies"][0]
    ):
        return _parse_pip_audit_json(raw, strip_prefixes=sp)

    raise ValueError(
        f"Unrecognized security scan format in {p}. "
        "Supported: SARIF 2.1.0, Trivy JSON, Grype JSON, OSV-Scanner JSON, npm audit JSON (v2), pip-audit JSON."
    )


def detect_and_parse(
    path: str | Path,
    *,
    strip_prefixes: tuple[str, ...] | list[str] = (),
) -> list[Finding]:
    """Auto-detect scan format and return normalized findings."""
    findings, _ = detect_and_parse_with_meta(path, strip_prefixes=strip_prefixes)
    return findings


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
    return Finding(
        fingerprint=primary.fingerprint,
        rule_id=primary.rule_id,
        title=title,
        severity=primary.severity if primary.severity.rank >= secondary.severity.rank else secondary.severity,
        scanner=primary.scanner,
        target=primary.target,
        category=primary.category,
        package=primary.package or secondary.package,
        installed_version=primary.installed_version or secondary.installed_version,
        fixed_version=primary.fixed_version or secondary.fixed_version,
        purl=primary.purl or secondary.purl,
        line=primary.line if primary.line is not None else secondary.line,
        message=primary.message if len(primary.message) >= len(secondary.message) else secondary.message,
        help_uri=primary.help_uri or secondary.help_uri,
    )


def load_scans_with_meta(
    paths: list[str | Path],
    *,
    strip_prefixes: tuple[str, ...] | list[str] = (),
) -> tuple[list[Finding], set[str]]:
    """Load and losslessly deduplicate findings across scan files; also returns all detected scanners."""
    by_fp: dict[str, Finding] = {}
    scanners: set[str] = set()
    for path in paths:
        parsed, sc = detect_and_parse_with_meta(path, strip_prefixes=strip_prefixes)
        scanners.update(sc)
        for f in parsed:
            existing = by_fp.get(f.fingerprint)
            by_fp[f.fingerprint] = f if existing is None else _merge_findings(existing, f)
    ordered = sorted(
        by_fp.values(),
        key=lambda f: (-f.severity.rank, f.category.value, f.rule_id, f.target, f.package, f.fingerprint),
    )
    return ordered, scanners


def load_scans(
    paths: list[str | Path],
    *,
    strip_prefixes: tuple[str, ...] | list[str] = (),
) -> list[Finding]:
    """Load and losslessly deduplicate findings across one or more scan files."""
    findings, _ = load_scans_with_meta(paths, strip_prefixes=strip_prefixes)
    return findings
