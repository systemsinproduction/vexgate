"""Of the vulnerabilities that Trivy and Grype both report for an image, how many become one finding in vexgate?

"Both report" is decided from the scanners' own JSON, without vexgate: the same CVE, package, and installed version.
Usage: python3 compare.py [folder with NAME.trivy.json and NAME.grype.json]
"""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import vexgate

_PYPI_TYPES = {"python", "python-pkg", "pip", "poetry", "pipenv", "uv"}
_MAVEN_TYPES = {"pom", "jar", "java-archive"}


def canonical_pkg(name, purl="", pkg_type=""):
    """Normalize ecosystem package casing/separators (e.g. PEP 503 PyPI names) without calling vexgate."""
    low = (name or "").strip().lower()
    purl_low = (purl or "").strip().lower()
    kind = (pkg_type or "").strip().lower()
    if purl_low.startswith("pkg:pypi/") or kind in _PYPI_TYPES:
        return re.sub(r"[-_.]+", "-", low)
    if (purl_low.startswith("pkg:maven/") or kind in _MAVEN_TYPES) and "/" in low and ":" not in low:
        return low.replace("/", ":", 1)
    return low


def from_trivy(path):
    report = json.loads(path.read_text(encoding="utf-8"))
    artifact = (report.get("ArtifactName") or "").split("@", 1)[0].strip()
    found = set()
    for part in report.get("Results") or []:
        pkg_type = part.get("Type") or ""
        for v in part.get("Vulnerabilities") or []:
            purl = (v.get("PkgIdentifier") or {}).get("PURL") or ""
            found.add((
                v["VulnerabilityID"].strip().upper(),
                canonical_pkg(v["PkgName"], purl, pkg_type),
                (v["InstalledVersion"] or "").strip(),
            ))
    return artifact, found


def from_grype(path):
    """The rows of the report, and the same rows under every number that Grype gives a vulnerability."""
    rows, found = set(), set()
    for match in json.loads(path.read_text(encoding="utf-8")).get("matches") or []:
        art = match["artifact"]
        package = (
            canonical_pkg(art["name"], art.get("purl") or "", art.get("type") or ""),
            (art["version"] or "").strip(),
        )
        first = match["vulnerability"]["id"].strip().upper()
        rows.add((first, *package))
        # Grype may lead with a GHSA number and name the CVE under "relatedVulnerabilities"
        related = (v["id"].strip().upper() for v in match.get("relatedVulnerabilities") or [] if v.get("id"))
        found |= {(i, *package) for i in (first, *related)}
    return rows, found


def ids_in_vexgate(*paths):
    """The IDs vexgate gives each (CVE, package, version). A package installed in two places has two."""
    findings = vexgate.load_scan_set(paths).findings
    ids = defaultdict(set)
    for finding in findings:
        key = (
            finding.rule_id.strip().upper(),
            canonical_pkg(finding.package, finding.purl),
            (finding.installed_version or "").strip(),
        )
        ids[key].add(finding.fingerprint)
    return ids, findings


def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "scans")
    reports = sorted(folder.glob("*.trivy.json"))
    if not reports:
        sys.exit(f"No scans in {folder}. Run scan.sh first.")
    print(f"vexgate {vexgate.__version__}\n")
    print("| Image (linux/amd64) | Trivy | Grype | Reported by both | One finding |")
    print("| --- | ---: | ---: | ---: | ---: |")
    all_both = all_one = 0
    apart = []
    collisions = []
    for trivy in reports:
        name = trivy.name.removesuffix(".trivy.json")
        grype = folder / f"{name}.grype.json"
        if not grype.is_file():
            sys.exit(f"Missing matching Grype report: {grype}")
        artifact, in_trivy = from_trivy(trivy)
        rows, in_grype = from_grype(grype)
        label = artifact or name.replace("_", ":", 1)
        both = in_trivy & in_grype
        alone_t, findings_t = ids_in_vexgate(trivy)
        alone_g, findings_g = ids_in_vexgate(grype)
        together, findings_tg = ids_in_vexgate(trivy, grype)
        # Verify no two distinct (rule_id, package) pairs share a fingerprint ID
        by_fp = defaultdict(set)
        for f in (*findings_t, *findings_g, *findings_tg):
            by_fp[f.fingerprint].add((f.rule_id.strip().upper(), f.package))
        for fp, pairs in sorted(by_fp.items()):
            if len(pairs) > 1:
                collisions.append((label, fp, sorted(pairs)))
        # One finding: every shared location gets the same ID in both scanners, and loading both adds none
        one = {
            key
            for key in both
            if alone_t[key]
            and alone_g[key]
            and (alone_t[key] <= alone_g[key] or alone_g[key] <= alone_t[key])
            and together[key] == (alone_t[key] | alone_g[key])
        }
        apart += [(label, *key) for key in sorted(both - one)]
        all_both, all_one = all_both + len(both), all_one + len(one)
        print(f"| `{label}` | {len(in_trivy):,} | {len(rows):,} | {len(both):,} | {len(one):,} |")
    print(f"| **Total** | | | **{all_both:,}** | **{all_one:,}** |")
    for row in apart:
        print("Not combined:", *row)
    for label, fp, pairs in collisions:
        print("Collision:", label, fp, pairs)
    if apart or collisions:
        sys.exit(1)


if __name__ == "__main__":
    main()
