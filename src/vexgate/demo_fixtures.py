"""Built-in realistic 3-act demo fixtures (Trivy JSON + Semgrep SARIF).

Shows why stateless scanners fail:
  Day 1 : Initial scan finds 4 issues (CRITICAL openssl CVE, HIGH requests CVE, HIGH Semgrep SQLi, MEDIUM urllib3 CVE).
  Day 5 : Team fixes openssl CVE, marks requests CVE not_affected (OpenVEX), accepts urllib3 risk until 2026-12-10, fixes Semgrep SQLi -> GATE PASSES.
  Day 14: Base image accidentally reverts openssl (REGRESSED!) + urllib3 acceptance expires (EXPIRED!) + 1 net-new CVE -> GATE FAILS CLOSED while preserving the `not_affected` decision!
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _trivy_day1() -> dict[str, Any]:
    return {
        "SchemaVersion": 2,
        "ArtifactName": "api-service:1.0.0",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "api-service:1.0.0 (debian 12)",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-40909",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.11-1~deb12u2",
                        "FixedVersion": "3.0.15-1~deb12u1",
                        "Severity": "CRITICAL",
                        "Title": "OpenSSL buffer over-read in TLS handshake parser",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2025-40909",
                        "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.11-1~deb12u2"},
                    }
                ],
            },
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-35195",
                        "PkgName": "requests",
                        "InstalledVersion": "2.31.0",
                        "FixedVersion": "2.32.2",
                        "Severity": "HIGH",
                        "Title": "Requests session verify=False persists across redirects",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-35195",
                        "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.31.0"},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-37891",
                        "PkgName": "urllib3",
                        "InstalledVersion": "2.2.1",
                        "FixedVersion": "2.2.2",
                        "Severity": "HIGH",
                        "Title": "Proxy-Authorization header not stripped on cross-origin redirect",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-37891",
                        "PkgIdentifier": {"PURL": "pkg:pypi/urllib3@2.2.1"},
                    },
                ],
            },
        ],
    }


def _semgrep_day1() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.sqlalchemy.security.raw-sql-format",
                                "shortDescription": {"text": "Formatted SQL string passed to text() query"},
                                "properties": {"security-severity": "8.2"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.sqlalchemy.security.raw-sql-format",
                        "level": "error",
                        "message": {"text": "Avoid f-string interpolation inside SQLAlchemy text()."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/api/reports.py"},
                                    "region": {"startLine": 48},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _semgrep_day5() -> dict[str, Any]:
    """Day 5: the SQL injection is fixed. The rule still ran, so vexgate can tell it is really gone."""
    clean = _semgrep_day1()
    clean["runs"][0]["results"] = []
    return clean


def _trivy_day5() -> dict[str, Any]:
    """Day 5: openssl upgraded (FIXED!), requests still present (triaged not_affected), urllib3 accepted until Dec 10."""
    return {
        "SchemaVersion": 2,
        "ArtifactName": "api-service:1.1.0",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-35195",
                        "PkgName": "requests",
                        "InstalledVersion": "2.31.0",
                        "FixedVersion": "2.32.2",
                        "Severity": "HIGH",
                        "Title": "Requests session verify=False persists across redirects",
                        "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.31.0"},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-37891",
                        "PkgName": "urllib3",
                        "InstalledVersion": "2.2.1",
                        "FixedVersion": "2.2.2",
                        "Severity": "HIGH",
                        "Title": "Proxy-Authorization header not stripped on cross-origin redirect",
                        "PkgIdentifier": {"PURL": "pkg:pypi/urllib3@2.2.1"},
                    },
                ],
            }
        ],
    }


def _trivy_day14() -> dict[str, Any]:
    """Day 14: Dockerfile base image accidentally reverted -> openssl CVE REGRESSED! Plus 1 new HIGH CVE."""
    return {
        "SchemaVersion": 2,
        "ArtifactName": "api-service:1.2.0",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "api-service:1.2.0 (debian 12)",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2025-40909",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.11-1~deb12u2",
                        "FixedVersion": "3.0.15-1~deb12u1",
                        "Severity": "CRITICAL",
                        "Title": "OpenSSL buffer over-read in TLS handshake parser",
                        "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.11-1~deb12u2"},
                    }
                ],
            },
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-35195",
                        "PkgName": "requests",
                        "InstalledVersion": "2.31.0",
                        "FixedVersion": "2.32.2",
                        "Severity": "HIGH",
                        "Title": "Requests session verify=False persists across redirects",
                        "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.31.0"},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-37891",
                        "PkgName": "urllib3",
                        "InstalledVersion": "2.2.1",
                        "FixedVersion": "2.2.2",
                        "Severity": "HIGH",
                        "Title": "Proxy-Authorization header not stripped on cross-origin redirect",
                        "PkgIdentifier": {"PURL": "pkg:pypi/urllib3@2.2.1"},
                    },
                    {
                        "VulnerabilityID": "CVE-2026-11042",
                        "PkgName": "cryptography",
                        "InstalledVersion": "42.0.5",
                        "FixedVersion": "43.0.1",
                        "Severity": "HIGH",
                        "Title": "NULL pointer dereference in PKCS7 signature verification",
                        "PkgIdentifier": {"PURL": "pkg:pypi/cryptography@42.0.5"},
                    },
                ],
            },
        ],
    }


def write_demo_scans(scans_dir: Path) -> dict[str, Path]:
    scans_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "day1_trivy": scans_dir / "day1_trivy.json",
        "day1_semgrep": scans_dir / "day1_semgrep.sarif",
        "day5_trivy": scans_dir / "day5_trivy.json",
        "day5_semgrep": scans_dir / "day5_semgrep.sarif",
        "day14_trivy": scans_dir / "day14_trivy.json",
    }
    files["day1_trivy"].write_text(json.dumps(_trivy_day1(), indent=2), encoding="utf-8")
    files["day1_semgrep"].write_text(json.dumps(_semgrep_day1(), indent=2), encoding="utf-8")
    files["day5_trivy"].write_text(json.dumps(_trivy_day5(), indent=2), encoding="utf-8")
    files["day5_semgrep"].write_text(json.dumps(_semgrep_day5(), indent=2), encoding="utf-8")
    files["day14_trivy"].write_text(json.dumps(_trivy_day14(), indent=2), encoding="utf-8")
    return files
