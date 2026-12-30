"""Of the vulnerabilities that Trivy and Grype both report for an image, how many become one finding in vexgate?

"Both report" is decided from the scanners' own JSON, without vexgate: the same CVE, package, and installed version.
Usage: python compare.py [folder with NAME.trivy.json and NAME.grype.json]
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

import vexgate


def from_trivy(path):
    report = json.loads(path.read_text(encoding="utf-8"))
    rows = [v for part in report.get("Results") or [] for v in part.get("Vulnerabilities") or []]
    return {(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"]) for v in rows}


def from_grype(path):
    """The rows of the report, and the same rows under every number that Grype gives a vulnerability."""
    rows, found = set(), set()
    for match in json.loads(path.read_text(encoding="utf-8"))["matches"]:
        first, package = match["vulnerability"]["id"], (match["artifact"]["name"], match["artifact"]["version"])
        rows.add((first, *package))
        # Grype may lead with a GHSA number and name the CVE under "relatedVulnerabilities"
        found |= {(i, *package) for i in (first, *(v["id"] for v in match.get("relatedVulnerabilities") or []))}
    return rows, found


def ids_in_vexgate(*paths):
    """The IDs vexgate gives each (CVE, package, version). A package installed in two places has two."""
    ids = defaultdict(set)
    for finding in vexgate.load_scan_set(paths).findings:
        ids[finding.rule_id, finding.package, finding.installed_version].add(finding.fingerprint)
    return ids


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
    for trivy in reports:
        name = trivy.name.removesuffix(".trivy.json")
        grype = folder / f"{name}.grype.json"
        in_trivy, (rows, in_grype) = from_trivy(trivy), from_grype(grype)
        both = in_trivy & in_grype
        alone_t, alone_g, together = ids_in_vexgate(trivy), ids_in_vexgate(grype), ids_in_vexgate(trivy, grype)
        # One finding: both scanners lead to the same IDs, and loading both reports adds none
        one = {key for key in both if alone_t[key] & alone_g[key] and together[key] == alone_t[key] | alone_g[key]}
        apart += [(name, *key) for key in sorted(both - one)]
        all_both, all_one = all_both + len(both), all_one + len(one)
        print(f"| `{name.replace('_', ':', 1)}` | {len(in_trivy):,} | {len(rows):,} | {len(both):,} | {len(one):,} |")
    print(f"| **Total** | | | **{all_both:,}** | **{all_one:,}** |")
    for row in apart:
        print("Not combined:", *row)


if __name__ == "__main__":
    main()
