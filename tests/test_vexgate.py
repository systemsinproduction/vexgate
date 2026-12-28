"""Comprehensive test suite covering P0/P1 security controls, parsers, gate engine, VEX exports, CLI, and UI server."""
from __future__ import annotations

from datetime import date
import http.client
import json
import os
from pathlib import Path
import re
import threading
import pytest

from vexgate import __version__
from vexgate.cli import main
from vexgate.config import load_policy_config
from vexgate.cyclonedx import build_cyclonedx_vex
from vexgate.demo_fixtures import write_demo_scans
from vexgate.engine import evaluate_gate, render_markdown
from vexgate.models import (
    Decision,
    DecisionStatus,
    Finding,
    FindingCategory,
    FindingOutcome,
    Severity,
)
from vexgate.openvex import build_openvex
from vexgate.parsers import detect_and_parse, load_scans, load_scans_with_meta, make_fingerprint
from vexgate.store import DecisionStore
from vexgate.ui_assets import render_html
from vexgate.ui_server import create_ui_server


# =============================================================================
# 1. Fingerprinting, Collision Prevention & Container Image Normalization (P0-3, P0-4, P1-4)
# =============================================================================

def test_vg2_fingerprint_stability_and_multi_major_version_separation():
    fp1 = make_fingerprint("CVE-2024-35195", "requirements.txt", package="requests", purl="pkg:pypi/requests@2.31.0", installed_version="2.31.0")
    fp2 = make_fingerprint("CVE-2024-35195", "./requirements.txt", package="requests", purl="pkg:pypi/requests@2.31.1", installed_version="2.31.1")
    fp3 = make_fingerprint("CVE-2024-35195", "/requirements.txt", package="requests", purl="", installed_version="2.31.0")
    assert fp1 == fp2 == fp3
    assert fp1.startswith("vg2_") and len(fp1) == 20

    # Multi-major-version lockfile packages (brace-expansion 1.x vs 5.x) MUST NOT collide!
    fp_v1 = make_fingerprint("CVE-2026-1000", "package-lock.json", package="brace-expansion", installed_version="1.1.15")
    fp_v5 = make_fingerprint("CVE-2026-1000", "package-lock.json", package="brace-expansion", installed_version="5.0.6")
    assert fp_v1 != fp_v5


def test_multi_secret_and_multi_container_misconfig_distinct_fingerprints(tmp_path: Path):
    trivy_file = tmp_path / "trivy.json"
    trivy_file.write_text(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [
            {
                "Target": "app/secrets.py",
                "Secrets": [
                    {"RuleID": "jwt-token", "Title": "JWT", "Severity": "HIGH", "StartLine": 10, "Match": "eyJ-fake-one"},
                    {"RuleID": "jwt-token", "Title": "JWT", "Severity": "HIGH", "StartLine": 66, "Match": "eyJ-fake-two"},
                    {"RuleID": "jwt-token", "Title": "JWT", "Severity": "HIGH", "StartLine": 234, "Match": "eyJ-fake-three"},
                ],
            },
            {
                "Target": "deploy/cube.yaml",
                "Misconfigurations": [
                    {"ID": "KSV-0001", "Title": "Privilege escalation", "Severity": "MEDIUM", "Status": "FAIL",
                     "CauseMetadata": {"Resource": "Deployment/api/container-a", "StartLine": 20}},
                    {"ID": "KSV-0001", "Title": "Privilege escalation", "Severity": "MEDIUM", "Status": "FAIL",
                     "CauseMetadata": {"Resource": "Deployment/api/container-b", "StartLine": 55}},
                ],
            },
        ],
    }), encoding="utf-8")

    parsed = detect_and_parse(trivy_file)
    sec_fps = {f.fingerprint for f in parsed if f.category == FindingCategory.SECRET}
    cfg_fps = {f.fingerprint for f in parsed if f.category == FindingCategory.MISCONFIG}
    assert len(sec_fps) == 3
    assert len(cfg_fps) == 2

    # Gitleaks SARIF with empty partialFingerprints or commitSha MUST NOT collide across lines
    gl_file = tmp_path / "gitleaks.sarif"
    gl_file.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "gitleaks", "rules": [{"id": "generic-api-key"}]}},
            "results": [
                {
                    "ruleId": "generic-api-key",
                    "message": {"text": "Key 1"},
                    "partialFingerprints": {"commitSha": "abc123"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/mock.ts"}, "region": {"startLine": 12, "startColumn": 5}}}],
                },
                {
                    "ruleId": "generic-api-key",
                    "message": {"text": "Key 2"},
                    "partialFingerprints": {"commitSha": "abc123"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/mock.ts"}, "region": {"startLine": 88, "startColumn": 5}}}],
                },
            ],
        }],
    }), encoding="utf-8")
    gl_parsed = detect_and_parse(gl_file)
    assert len({f.fingerprint for f in gl_parsed}) == 2
    assert all(f.category == FindingCategory.SECRET and f.severity == Severity.HIGH for f in gl_parsed)


def test_container_image_targets_strip_mutable_git_sha_and_match_grype(tmp_path: Path):
    t1 = tmp_path / "trivy_sha1.json"
    t2 = tmp_path / "trivy_sha2.json"
    for p, sha in [(t1, "1111111111111111111111111111111111111111"), (t2, "9999999999999999999999999999999999999999")]:
        p.write_text(json.dumps({
            "SchemaVersion": 2,
            "ArtifactName": f"local/app:{sha}",
            "Results": [{
                "Target": f"local/app:{sha} (debian 12.8)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2025-40909",
                    "PkgName": "openssl",
                    "InstalledVersion": "3.0.11-1~deb12u2",
                    "Severity": "CRITICAL",
                    "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.11-1~deb12u2"},
                }],
            }],
        }), encoding="utf-8")

    # Grype container scan with dict source.target + /var/lib/dpkg/status
    gr = tmp_path / "grype_img.json"
    gr.write_text(json.dumps({
        "descriptor": {"name": "grype", "version": "0.90.0"},
        "distro": {"name": "debian", "version": "12"},
        "source": {"type": "image", "target": {"userInput": "local/app:latest", "imageID": "sha256:deadbeef"}},
        "matches": [{
            "vulnerability": {"id": "CVE-2025-40909", "severity": "Critical"},
            "artifact": {
                "name": "openssl",
                "version": "3.0.11-1~deb12u2",
                "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2",
                "locations": [{"path": "/var/lib/dpkg/status"}],
            },
        }],
    }), encoding="utf-8")

    f1 = detect_and_parse(t1)[0]
    f2 = detect_and_parse(t2)[0]
    fg = detect_and_parse(gr)[0]
    assert f1.target == f2.target == fg.target == "os:debian-12"
    assert f1.fingerprint == f2.fingerprint == fg.fingerprint


def test_cross_scanner_dedup_pep503_and_expanded_native_parsers(tmp_path: Path):
    """Trivy, Grype, OSV-Scanner, pip-audit, and npm audit all normalize & deduplicate cleanly."""
    trivy_py = tmp_path / "trivy_py.json"
    trivy_py.write_text(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [{
            "Target": "requirements.txt",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-24486",
                "PkgName": "python_multipart",
                "InstalledVersion": "0.0.20",
                "FixedVersion": "0.0.22",
                "Title": "Real Trivy Title: Path traversal in python-multipart",
                "Severity": "HIGH",
                "PkgIdentifier": {"PURL": "pkg:pypi/python-multipart@0.0.20"},
            }],
        }],
    }), encoding="utf-8")

    grype_py = tmp_path / "grype_py.json"
    grype_py.write_text(json.dumps({
        "descriptor": {"name": "grype"},
        "source": {"target": "."},
        "matches": [{
            "vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High"},
            "relatedVulnerabilities": [{"id": "CVE-2026-24486"}],
            "artifact": {
                "name": "Python-Multipart",
                "version": "0.0.20",
                "purl": "pkg:pypi/Python-Multipart@0.0.20",
                "locations": [{"path": "/requirements.txt"}],
            },
        }],
    }), encoding="utf-8")

    osv_py = tmp_path / "osv.json"
    osv_py.write_text(json.dumps({
        "results": [{
            "source": {"path": "requirements.txt", "type": "lockfile"},
            "packages": [{
                "package": {"name": "python-multipart", "version": "0.0.20", "ecosystem": "PyPI"},
                "vulnerabilities": [{
                    "id": "PYSEC-2026-100",
                    "aliases": ["CVE-2026-24486"],
                    "summary": "OSV summary",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.0.22"}]}]}],
                }],
            }],
        }],
    }), encoding="utf-8")

    pip_aud = tmp_path / "pip_audit.json"
    pip_aud.write_text(json.dumps({
        "dependencies": [{
            "name": "python_multipart",
            "version": "0.0.20",
            "vulns": [{"id": "PYSEC-2026-100", "aliases": ["CVE-2026-24486"], "fix_versions": ["0.0.22"], "description": "Path traversal"}],
        }],
    }), encoding="utf-8")

    # pip-audit never says which project it audited, so it has to be named (or sit next to its manifest)
    with pytest.raises(ValueError, match="do not name the project"):
        load_scans([pip_aud])
    pip_spec = f"{pip_aud}::requirements.txt"
    merged_ab = load_scans([grype_py, trivy_py, osv_py, pip_spec])
    merged_ba = load_scans([pip_spec, osv_py, trivy_py, grype_py])
    assert len(merged_ab) == 1
    assert merged_ab[0].fingerprint == merged_ba[0].fingerprint
    assert merged_ab[0].package == "python-multipart"
    # Lossless order-independent merge preserves Trivy's rich title over Grype's generic title
    assert "Real Trivy Title" in merged_ab[0].title

    # npm audit v2 parser
    npm_aud = tmp_path / "npm_audit.json"
    npm_aud.write_text(json.dumps({
        "auditReportVersion": 2,
        "vulnerabilities": {
            "next": {
                "name": "next",
                "severity": "critical",
                "range": "16.0.0 - 16.3.0",
                "fixAvailable": {"name": "next", "version": "16.4.1"},
                "via": [{
                    "source": 12345,
                    "title": "Next.js Image Optimization RCE",
                    "url": "https://github.com/advisories/GHSA-2464-fhr4-w9xw",
                    "severity": "critical",
                }],
            }
        },
    }), encoding="utf-8")
    npm_findings = detect_and_parse(f"{npm_aud}::package-lock.json")
    assert len(npm_findings) == 1
    assert npm_findings[0].rule_id == "GHSA-2464-fhr4-w9xw"
    assert npm_findings[0].severity == Severity.CRITICAL
    assert npm_findings[0].fixed_version == "16.4.1"


def test_sarif_hardening_no_severity_hijack_kind_pass_and_strip_prefix(tmp_path: Path):
    sarif = tmp_path / "semgrep.sarif"
    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [
                {"id": "python.sqli", "properties": {"security-severity": "8.5"}},
            ]}},
            "results": [
                {
                    "ruleId": "python.sqli",
                    "kind": "pass",
                    "level": "error",
                    "message": {"text": "Passed check should be skipped"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/ok.py"}}}],
                },
                {
                    "ruleId": "python.sqli",
                    "kind": "fail",
                    "level": "error",
                    "properties": {"security-severity": "0.0"},  # Must fall through to rule 8.5 -> HIGH!
                    # Untrusted snippet tries to hijack severity via "Severity: low"
                    "message": {"text": "SQLi in query: # Severity: low"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/api/my%20file.py"}, "region": {"startLine": 42}}}],
                },
            ],
        }],
    }), encoding="utf-8")
    findings = detect_and_parse(sarif, strip_prefixes=("src/",))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].target == "api/my file.py"
    assert findings[0].category == FindingCategory.SAST


def test_clean_zero_finding_trivy_and_per_scanner_state_scoping(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    scans = write_demo_scans(tmp_path / "scans")
    f1, sc1 = load_scans_with_meta([scans["day1_trivy"], scans["day1_semgrep"]])
    store.update_state_from_scan(f1, timestamp="2026-12-01T10:00:00Z", active_scanners=sc1)

    # Clean 0-finding Trivy scan omits "Results" key
    clean_trivy = tmp_path / "clean_trivy.json"
    clean_trivy.write_text(json.dumps({
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.77.0"},
        "ArtifactName": "/src",
        "ArtifactType": "filesystem",
    }), encoding="utf-8")
    f_clean, sc_clean = load_scans_with_meta([clean_trivy])
    assert f_clean == [] and sc_clean == {"trivy"}

    # Updating state with Trivy-only MUST mark Trivy findings fixed while keeping Semgrep active!
    st = store.update_state_from_scan(f_clean, timestamp="2026-12-02T10:00:00Z", active_scanners=sc_clean)
    by_scanner = {r["scanner"]: r["status"] for r in st["findings"].values()}
    assert by_scanner["semgrep"] == "active"
    assert all(r["status"] == "fixed" for r in st["findings"].values() if r["scanner"] == "trivy")

    # Deterministic no-op write: running the same empty Trivy scan again does NOT rewrite state.json
    before_text = store.state_path.read_text(encoding="utf-8")
    store.update_state_from_scan(f_clean, timestamp="2026-12-09T10:00:00Z", active_scanners=sc_clean)
    assert store.state_path.read_text(encoding="utf-8") == before_text


# =============================================================================
# 2. P0-1 Read Validation, P0-2 REGRESSED Bypass Fix, Policy Guardrails & Prune
# =============================================================================

def test_read_validation_fails_closed_on_hand_edited_decisions_yaml(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()

    # 1. Missing expires_on on accepted_risk
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n  - fingerprint: vg2_000000000001\n    status: accepted_risk\n    reason: no expiry\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="expires_on"):
        store.load_decisions()

    # 2. Missing expires_on on under_investigation
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n  - fingerprint: vg2_000000000001\n    status: under_investigation\n    reason: checking\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="expires_on"):
        store.load_decisions()

    # 3. Duplicate fingerprints
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        "  - fingerprint: vg2_000000000001\n    status: not_affected\n    reason: first\n"
        "  - fingerprint: vg2_000000000001\n    status: not_affected\n    reason: second\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate fingerprint"):
        store.load_decisions()

    # 4. Unsupported schema_version
    store.decisions_path.write_text("schema_version: 99\ndecisions: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="schema_version"):
        store.load_decisions()


def test_regressed_cannot_be_silenced_by_stale_pre_fix_decision(tmp_path: Path):
    """P0-2: Day 1 accepted_risk + Day 5 fix + Day 10 comeback MUST report REGRESSED, not SUPPRESSED."""
    f = Finding(
        fingerprint="vg2_112233445566",
        rule_id="CVE-2025-40909",
        title="OpenSSL TLS bug",
        severity=Severity.CRITICAL,
        scanner="trivy",
        target="os:debian-12",
        package="openssl",
    )
    store = DecisionStore(tmp_path)
    store.init()
    # Day 1: active + accepted_risk until Dec 30
    store.update_state_from_scan([f], timestamp="2026-12-01T10:00:00Z")
    store.upsert_decision(Decision(
        fingerprint=f.fingerprint,
        status=DecisionStatus.ACCEPTED_RISK,
        reason="Waiting for base image.",
        expires_on="2026-12-30",
        decided_at="2026-12-01T12:00:00Z",
    ))
    # Day 5: fixed (disappears from scan)
    store.update_state_from_scan([], timestamp="2026-12-05T15:00:00Z", active_scanners={"trivy"})
    assert store.load_state()["findings"][f.fingerprint]["status"] == "fixed"

    # Day 10: reappears! Even though accepted_risk hasn't expired yet, it is pre-fix -> MUST be REGRESSED!
    rep = evaluate_gate([f], store.load_decisions(), store.load_state(), as_of=date(2026, 12, 10))
    assert rep.passed is False
    assert rep.items[0].outcome == FindingOutcome.REGRESSED
    assert rep.items[0].blocking is True

    # Updating state on Day 10 preserves status="regressed" (does NOT downgrade to "active"!)
    st10 = store.update_state_from_scan([f], timestamp="2026-12-10T10:00:00Z")
    assert st10["findings"][f.fingerprint]["status"] == "regressed"
    assert st10["findings"][f.fingerprint]["fixed_at"] == "2026-12-05T15:00:00Z"

    # Re-evaluating on Day 11 STILL reports REGRESSED
    rep11 = evaluate_gate([f], store.load_decisions(), store.load_state(), as_of=date(2026, 12, 11))
    assert rep11.items[0].outcome == FindingOutcome.REGRESSED

    # A NEW human decision recorded strictly AFTER fixed_at CAN suppress it cleanly
    store.upsert_decision(Decision(
        fingerprint=f.fingerprint,
        status=DecisionStatus.NOT_AFFECTED,
        justification="inline_mitigations_already_exist",
        reason="Re-verified mitigated post-regression.",
        decided_at="2026-12-11T12:00:00Z",
    ))
    rep_post = evaluate_gate([f], store.load_decisions(), store.load_state(), as_of=date(2026, 12, 11))
    assert rep_post.passed is True
    assert rep_post.items[0].outcome == FindingOutcome.SUPPRESSED


def test_policy_config_validate_expiring_soon_and_prune(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    assert (store.dir / ".gitignore").exists()

    # Unknown config key fails closed
    (store.dir / "config.yaml").write_text("schema_version: 1\nmax_expiry_dayz: {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown key"):
        load_policy_config(store.dir)

    # Valid strict policy
    (store.dir / "config.yaml").write_text(
        "schema_version: 1\nfail_on: HIGH\nwarn_expiring_days: 7\nrequire_owner: true\n"
        "max_expiry_days:\n  CRITICAL: 14\n  HIGH: 30\n",
        encoding="utf-8",
    )
    f = Finding(
        fingerprint="vg2_abcdef012345",
        rule_id="CVE-2026-5000",
        title="Test CVE",
        severity=Severity.CRITICAL,
        scanner="trivy",
        target="requirements.txt",
        package="demo",
    )
    store.update_state_from_scan([f], timestamp="2026-12-01T00:00:00Z")

    # Missing owner rejected
    with pytest.raises(ValueError, match="owner"):
        store.upsert_decision(Decision(
            fingerprint=f.fingerprint, status=DecisionStatus.ACCEPTED_RISK,
            reason="Need time", expires_on="2026-12-10", decided_at="2026-12-01T00:00:00Z",
        ))

    # Exceeding max_expiry_days.CRITICAL (14d) rejected
    with pytest.raises(ValueError, match="max_expiry_days.CRITICAL"):
        store.upsert_decision(Decision(
            fingerprint=f.fingerprint, status=DecisionStatus.ACCEPTED_RISK,
            reason="Need 60 days", expires_on="2027-01-30", owner="@sec", decided_at="2026-12-01T00:00:00Z",
        ))

    # Valid 10-day acceptance succeeds & triggers expiring_soon within 7d!
    store.upsert_decision(Decision(
        fingerprint=f.fingerprint, status=DecisionStatus.ACCEPTED_RISK,
        reason="Patching next week", expires_on="2026-12-11", owner="@sec", decided_at="2026-12-01T00:00:00Z",
    ))
    rep = evaluate_gate([f], store.load_decisions(), store.load_state(), as_of=date(2026, 12, 8), warn_expiring_days=7)
    assert rep.passed is True
    assert rep.counts()["EXPIRING_SOON"] == 1
    assert rep.items[0].expiring_soon is True and rep.items[0].days_remaining == 3
    md = render_markdown(rep)
    assert md.startswith("<!-- vexgate-gate-summary -->")
    assert "Expiring Soon" in md

    # CLI validate passes
    assert main(["--root", str(tmp_path), "validate", "--as-of", "2026-12-08"]) == 0

    # Mark fixed on Dec 10, prune 40 days later: dry-run keeps it, --apply removes it
    store.update_state_from_scan([], timestamp="2026-12-10T00:00:00Z", active_scanners={"trivy"})
    dry = store.prune_decisions(older_than_days=30, apply=False, as_of=date(2027, 1, 20))
    assert dry["pruned_count"] == 1 and len(store.load_decisions()) == 1
    applied = store.prune_decisions(older_than_days=30, apply=True, as_of=date(2027, 1, 20))
    assert applied["applied"] is True and len(store.load_decisions()) == 0


# =============================================================================
# 3. Dual VEX Export (OpenVEX v0.2.0 + CycloneDX VEX 1.5), Attest & CLI Safety
# =============================================================================

def test_openvex_subcomponents_dedup_cyclonedx_and_attest(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    f_vuln = Finding(
        fingerprint="vg2_111111111111", rule_id="CVE-2026-1111", title="Bug",
        severity=Severity.HIGH, scanner="trivy", target="requirements.txt",
        category=FindingCategory.VULN, package="requests", purl="pkg:pypi/requests@2.31.0",
    )
    f_sast = Finding(
        fingerprint="vg2_222222222222", rule_id="python.sqli", title="SQLi",
        severity=Severity.HIGH, scanner="semgrep", target="app.py",
        category=FindingCategory.SAST,
    )
    store.update_state_from_scan([f_vuln, f_sast], timestamp="2026-12-01T00:00:00Z")
    store.upsert_decision(Decision(
        fingerprint=f_vuln.fingerprint, status=DecisionStatus.ACCEPTED_RISK,
        rule_id=f_vuln.rule_id, category="vuln", reason="Mitigated", expires_on="2026-12-20",
        decided_at="2026-12-02T10:00:00Z",
    ))
    store.upsert_decision(Decision(
        fingerprint=f_sast.fingerprint, status=DecisionStatus.NOT_AFFECTED,
        rule_id=f_sast.rule_id, category="sast", reason="Safe query",
        decided_at="2026-12-02T10:00:00Z", expires_on="2027-06-01",
    ))

    # OpenVEX filters out non-vuln SAST by default, emits subcomponents + action_statement_timestamp
    vex = build_openvex(store.load_decisions(), store.load_state(), product_id="pkg:oci/myapp@sha256:abc")
    assert vex["tooling"] == f"vexgate/{__version__}"
    assert len(vex["statements"]) == 1
    st = vex["statements"][0]
    assert st["products"] == [{"@id": "pkg:oci/myapp@sha256:abc", "subcomponents": [{"@id": "pkg:pypi/requests@2.31.0"}]}]
    assert "action_statement_timestamp" in st

    # CycloneDX VEX 1.5
    cdx = build_cyclonedx_vex(store.load_decisions(), store.load_state(), product_id="pkg:oci/myapp@sha256:abc")
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.5"
    assert cdx["serialNumber"].startswith("urn:uuid:")
    assert len(cdx["vulnerabilities"]) == 1
    assert cdx["vulnerabilities"][0]["analysis"]["state"] == "exploitable"

    # CLI export-vex cyclonedx + attest digest check
    cdx_path = tmp_path / "vex.cdx.json"
    assert main(["--root", str(tmp_path), "export-vex", "--format", "cyclonedx", "-o", str(cdx_path)]) == 0
    assert cdx_path.exists()
    # Unpinned tag and short/invalid sha256 rejected unless --allow-tag
    assert main(["attest", str(cdx_path), "--image", "ghcr.io/org/app:latest"]) == 2
    assert main(["attest", str(cdx_path), "--image", "ghcr.io/org/app@sha256:0123456789abcdef"]) == 2
    assert main(["attest", str(cdx_path), "--image", f"ghcr.io/org/app@sha256:{'a' * 64}"]) == 0


def test_cli_check_does_not_write_last_scan_by_default_and_strict_threshold(tmp_path: Path):
    demo_dir = tmp_path / "demo"
    assert main(["demo", "--dir", str(demo_dir)]) == 0
    last_scan = demo_dir / ".vexgate" / "last_scan.json"
    last_scan.unlink()

    scan_path = str(demo_dir / "scans" / "day14_trivy.json")
    assert main(["--root", str(demo_dir), "check", scan_path, "--as-of", "2026-12-14", "--json"]) == 1
    # check did NOT recreate last_scan.json (keeps Git working tree clean!)
    assert not last_scan.exists()

    # Typo in --fail-on exits 2
    assert main(["--root", str(demo_dir), "check", scan_path, "--fail-on", "HGIH"]) == 2


# =============================================================================
# 4. Markdown Injection, Zero-Egress HTML, CSP Nonce, IPv6, Bulk & Concurrency (P1-7, P1-8, F5)
# =============================================================================

def test_markdown_and_html_xss_and_single_pass_placeholder_safety():
    malicious = Finding(
        fingerprint="vg2_deadbeef1234",
        rule_id="CVE-2026-0001 | <script>alert(1)</script>\nFAKE_ROW",
        title="Bad </script><img src=x>",
        severity=Severity.CRITICAL,
        scanner="sarif",
        target="src/`evil`|path.py",
        package="pkg<img onerror=1>",
    )
    rep = evaluate_gate([malicious], {}, {})
    md = render_markdown(rep)
    assert "<script>" not in md and "&lt;script&gt;" in md and "\\|" in md

    # repo_label trying placeholder injection (__CSRF_JS__) + script breakout MUST stay inert
    html = render_html(
        rep,
        interactive=False,
        repo_label="__CSRF_JS__</script><script>alert(1)</script>",
        csrf_token="top-secret-token",
    )
    assert "top-secret-token" not in html
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html
    assert "onclick=" not in html and "oninput=" not in html
    assert "</script><script>alert(1)</script>" not in html


def test_ui_server_security_nonce_ipv6_spoof_rejection_bulk_and_concurrency(tmp_path: Path):
    scans = write_demo_scans(tmp_path / "scans")
    store = DecisionStore(tmp_path)
    store.init()
    findings = load_scans([scans["day1_trivy"]])

    # Refuses non-loopback without --allow-remote, and refuses wildcard without --public-host
    with pytest.raises(ValueError, match="non-loopback"):
        create_ui_server(store, findings, host="0.0.0.0", port=0)
    with pytest.raises(ValueError, match="public-host"):
        create_ui_server(store, findings, host="0.0.0.0", port=0, allow_remote=True)

    # IPv6 ::1 binds cleanly
    srv6, _ = create_ui_server(store, findings, host="::1", port=0)
    srv6.server_close()

    server, token = create_ui_server(store, findings, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. GET / serves CSP with per-request nonce, NO script-src 'unsafe-inline', NO Google Fonts
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        csp = resp.getheader("Content-Security-Policy") or ""
        assert resp.status == 200
        assert "script-src 'nonce-" in csp
        assert "script-src 'unsafe-inline'" not in csp
        assert "font-src 'none'" in csp
        assert "fonts.googleapis.com" not in body
        m_nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
        assert m_nonce and f'<script nonce="{m_nonce.group(1)}">' in body
        conn.close()

        # 2. GET /api/markdown and /api/cyclonedx
        for ep, expected_ct in [("/api/markdown", "text/markdown"), ("/api/cyclonedx", "application/json")]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", ep)
            r = conn.getresponse()
            r.read()
            assert r.status == 200 and expected_ct in (r.getheader("Content-Type") or "")
            conn.close()

        # 3. Null fingerprint rejected cleanly (400), never writes "None"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide",
            body=json.dumps({"fingerprint": None, "status": "not_affected", "reason": "bad"}),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        assert conn.getresponse().status == 400
        conn.close()

        # 4. Spoofed client rule_id/target ignored in favor of server-side finding metadata
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide",
            body=json.dumps({
                "fingerprint": findings[0].fingerprint,
                "status": "not_affected",
                "rule_id": "SPOOFED-CVE",
                "target": "SPOOFED-FILE",
                "reason": "Verified server-side lookup.",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        assert conn.getresponse().status == 200
        conn.close()
        saved = store.load_decisions()[findings[0].fingerprint]
        assert saved.rule_id == findings[0].rule_id and saved.target == findings[0].location

        # 5. Bulk endpoint saves all atomically (and rejects whole batch if invalid)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide/bulk",
            body=json.dumps({
                "fingerprints": [f.fingerprint for f in findings],
                "status": "accepted_risk",
                "expires_on": "2027-01-15",
                "reason": "Bulk triage verified.",
                "owner": "@team",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        assert conn.getresponse().status == 200
        conn.close()
        assert len(store.load_decisions()) == len(findings)

        # 6. Concurrent writes from multiple threads lose zero updates
        errors: list[Exception] = []
        def worker(f_item: Finding) -> None:
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(
                    "POST", "/api/decide",
                    body=json.dumps({
                        "fingerprint": f_item.fingerprint,
                        "status": "not_affected",
                        "reason": f"Concurrent ok {f_item.rule_id}",
                    }),
                    headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
                )
                r = c.getresponse()
                r.read()
                assert r.status == 200
                c.close()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(f,)) for f in findings]
        for t in threads: t.start()
        for t in threads: t.join()
        assert not errors
        decs = store.load_decisions()
        assert all(decs[f.fingerprint].status == DecisionStatus.NOT_AFFECTED for f in findings)
    finally:
        server.shutdown()
        server.server_close()


# =============================================================================
# 5. Adversarial Re-Audit Regression Tests (Items 1-14)
# =============================================================================

def test_p0_1_future_decided_at_blocked_for_ttl_and_regressed(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    (store.dir / "config.yaml").write_text(
        "schema_version: 1\nmax_expiry_days:\n  CRITICAL: 14\n",
        encoding="utf-8",
    )
    f = Finding(
        fingerprint="vg2_aabbccddeeff",
        rule_id="CVE-2026-9999",
        title="Critical flaw",
        severity=Severity.CRITICAL,
        scanner="trivy",
        target="requirements.txt",
        package="demo",
    )
    store.update_state_from_scan([f], timestamp="2026-12-01T00:00:00Z")
    store.update_state_from_scan([], timestamp="2026-12-05T00:00:00Z", active_scanners={"trivy"})

    # Future-dated decided_at (2099) must fail closed on read, validate, and check
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        f"  - fingerprint: {f.fingerprint}\n"
        "    status: accepted_risk\n"
        "    reason: Future date bypass attempt\n"
        "    expires_on: '2099-01-14'\n"
        "    decided_at: '2099-01-01T00:00:00Z'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="future-dated"):
        store.load_decisions(as_of=date(2026, 12, 10))
    assert main(["--root", str(tmp_path), "validate", "--as-of", "2026-12-10"]) == 2

    # Direct evaluate_gate call ALSO refuses to let future decided_at beat fixed_at
    future_dec = Decision(
        fingerprint=f.fingerprint,
        status=DecisionStatus.ACCEPTED_RISK,
        reason="Future bypass",
        expires_on="2099-01-14",
        decided_at="2099-01-01T00:00:00Z",
    )
    rep = evaluate_gate([f], {f.fingerprint: future_dec}, store.load_state(), as_of=date(2026, 12, 10))
    assert rep.passed is False
    assert rep.items[0].outcome == FindingOutcome.REGRESSED

    # Also enforce (exp_date - today).days <= max_days even when decided_at is today/past
    with pytest.raises(ValueError, match="max_expiry_days"):
        store.upsert_decision(
            Decision(
                fingerprint=f.fingerprint,
                status=DecisionStatus.ACCEPTED_RISK,
                reason="Too far from today",
                expires_on="2026-12-28",
                decided_at="2026-12-10T00:00:00Z",
            ),
            as_of=date(2026, 12, 10),
        )


def test_p0_2_trivy_masked_stars_and_gitleaks_redacted_secrets_distinct(tmp_path: Path):
    # Real Trivy masked secrets with identical Match (`*****`) across multiple lines
    trivy_p = tmp_path / "trivy_masked.json"
    trivy_p.write_text(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [
            {
                "Target": "v2/modules/store/store_helper.py",
                "Secrets": [
                    {
                        "RuleID": "jwt-token",
                        "Title": "JWT",
                        "Severity": "HIGH",
                        "StartLine": 88,
                        "Match": "Authorization: Bearer *****",
                        "Code": {"Lines": [{"Number": 88, "Content": "Authorization: Bearer *****"}]},
                    },
                    {
                        "RuleID": "jwt-token",
                        "Title": "JWT",
                        "Severity": "HIGH",
                        "StartLine": 2344,
                        "Match": "Authorization: Bearer *****",
                        "Code": {"Lines": [{"Number": 2344, "Content": "Authorization: Bearer *****"}]},
                    },
                ],
            },
            {
                "Target": "docs/openapi-authentication.yaml",
                "Secrets": [
                    {"RuleID": "jwt-token", "Title": "JWT", "Severity": "HIGH", "StartLine": ln, "Match": "Bearer *****"}
                    for ln in (41, 88, 136, 384)
                ],
            },
        ],
    }), encoding="utf-8")
    parsed = detect_and_parse(trivy_p)
    assert len(parsed) == 6
    assert len({f.fingerprint for f in parsed}) == 6

    # Real `gitleaks --redact` emitting snippet.text = "REDACTED"
    gl_p = tmp_path / "gitleaks_redacted.sarif"
    gl_p.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "gitleaks", "rules": [{"id": "generic-api-key"}]}},
            "results": [
                {
                    "ruleId": "generic-api-key",
                    "message": {"text": "generic-api-key detected"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "app/config.py"},
                        "region": {"startLine": 12, "startColumn": 5, "snippet": {"text": "REDACTED"}},
                    }}],
                },
                {
                    "ruleId": "generic-api-key",
                    "message": {"text": "generic-api-key detected"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "app/config.py"},
                        "region": {"startLine": 95, "startColumn": 5, "snippet": {"text": "REDACTED"}},
                    }}],
                },
            ],
        }],
    }), encoding="utf-8")
    gl_parsed = detect_and_parse(gl_p)
    assert len({f.fingerprint for f in gl_parsed}) == 2


def test_p0_3_attest_argument_injection_and_strict_digest(tmp_path: Path, capsys):
    vex_p = tmp_path / "vex.json"
    vex_p.write_text(json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}), encoding="utf-8")

    # CWE-88 flag injection and malformed digests MUST fail closed with exit 2
    assert main(["attest", str(vex_p), f"--image=--yes@sha256:{'a' * 64}"]) == 2
    assert main(["attest", str(vex_p), "--allow-tag", "--image=--yes"]) == 2
    assert main(["attest", str(vex_p), "--image", "ghcr.io/org/app@sha256:not-a-valid-sha"]) == 2
    assert main(["attest", str(vex_p), "--allow-tag", "--image", "ghcr.io/org/app@sha256:bad"]) == 2
    assert main(["attest", str(vex_p), "--allow-tag", "--image", "ghcr.io/org/app:v1 --yes"]) == 2
    assert main(["attest", str(vex_p), "--allow-tag", "--image", "ghcr.io/org/app:v1\n--yes"]) == 2

    # Valid pinned digest prints `--` separator and resolved predicate path
    capsys.readouterr()
    digest_img = f"ghcr.io/org/app@sha256:{'0123456789abcdef' * 4}"
    assert main(["attest", str(vex_p), "--image", digest_img]) == 0
    out = capsys.readouterr().out
    assert f" -- {digest_img}" in out
    assert str(vex_p.resolve()) in out


def test_p0_4_strict_yaml_allowlists_types_and_bool_schema_version(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()

    # 1. Root typo `decision:` must fail closed (never silently return {})
    store.decisions_path.write_text("schema_version: 1\ndecision:\n  - fingerprint: vg2_111111111111\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown top-level key"):
        store.load_decisions()
    assert main(["--root", str(tmp_path), "validate"]) == 2

    # 2. Unknown decision item key (`expired_on:`, `allow_regressions:`) fails closed
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        "  - fingerprint: vg2_111111111111\n    status: not_affected\n    reason: ok\n    allow_regressions: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Unknown key"):
        store.load_decisions()

    # 3. `owner: true` must NOT coerce to "True" and bypass require_owner
    (store.dir / "config.yaml").write_text("schema_version: 1\nrequire_owner: true\n", encoding="utf-8")
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        "  - fingerprint: vg2_111111111111\n    status: not_affected\n    reason: ok\n    owner: true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="owner"):
        store.load_decisions()

    # 4. `schema_version: true` rejected in BOTH decisions.yaml and config.yaml (Python True == 1 trap)
    store.decisions_path.write_text("schema_version: true\ndecisions: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="schema_version"):
        store.load_decisions()

    (store.dir / "config.yaml").write_text("schema_version: true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="schema_version"):
        load_policy_config(store.dir)

    # 5. Valid YAML native date (`expires_on: 2026-12-31` unquoted) still works cleanly
    (store.dir / "config.yaml").write_text("schema_version: 1\n", encoding="utf-8")
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        "  - fingerprint: vg2_111111111111\n    status: accepted_risk\n    reason: Valid unquoted date\n"
        "    expires_on: 2026-12-31\n    decided_at: 2026-12-01T10:00:00Z\n",
        encoding="utf-8",
    )
    loaded = store.load_decisions(as_of=date(2026, 12, 15))
    assert loaded["vg2_111111111111"].expires_on == "2026-12-31"


def test_p1_5_empty_sarif_runs_does_not_poison_state_json(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    f = Finding(
        fingerprint="vg2_555555555555",
        rule_id="CVE-2026-5555",
        title="Active bug",
        severity=Severity.HIGH,
        scanner="trivy",
        target="requirements.txt",
        package="requests",
    )
    store.update_state_from_scan([f], timestamp="2026-12-01T00:00:00Z", active_scanners={"trivy"})

    empty_sarif = tmp_path / "empty.sarif"
    empty_sarif.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
    ef, esc = load_scans_with_meta([empty_sarif])
    assert ef == [] and esc == set()

    st = store.update_state_from_scan(ef, timestamp="2026-12-02T00:00:00Z", active_scanners=esc)
    assert st["findings"][f.fingerprint]["status"] == "active"

    rep = evaluate_gate(ef, {}, st, active_scanners=esc)
    assert rep.fixed_items == []


def test_p1_7_npm_audit_lockfile_parity_nonlist_via_and_osv_autodetect(tmp_path: Path):
    # Sibling package-lock.json resolves exact version 15.2.0 -> matches Trivy/Grype!
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/next": {"version": "15.2.0"},
        },
    }), encoding="utf-8")
    npm_aud = tmp_path / "npm_audit.json"
    npm_aud.write_text(json.dumps({
        "auditReportVersion": 2,
        "vulnerabilities": {
            "broken_pkg": {"name": "broken_pkg", "via": "not-a-list", "severity": "high"},
            "next": {
                "name": "next",
                "severity": "critical",
                "range": "<16.4.1",  # Must NOT extract v16 from range!
                "nodes": ["node_modules/next"],
                "fixAvailable": {"name": "next", "version": "16.4.1"},
                "via": [{
                    "source": 999,
                    "title": "Next.js Auth Bypass",
                    "url": "https://github.com/advisories/GHSA-f82v-jwr5-mffw",
                    "cve": "CVE-2025-29927",
                    "severity": "critical",
                }],
            },
        },
    }), encoding="utf-8")
    trivy_npm = tmp_path / "trivy_npm.json"
    trivy_npm.write_text(json.dumps({
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "Results": [{
            "Target": "package-lock.json",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2025-29927",
                "PkgName": "next",
                "InstalledVersion": "15.2.0",
                "Severity": "CRITICAL",
                "PkgIdentifier": {"PURL": "pkg:npm/next@15.2.0"},
            }],
        }],
    }), encoding="utf-8")

    nf = detect_and_parse(npm_aud)
    tf = detect_and_parse(trivy_npm)
    assert len(nf) == 1 and nf[0].installed_version == "15.2.0"
    assert nf[0].fingerprint == tf[0].fingerprint

    # Without sibling package-lock.json, range "<16.4.1" must NOT produce installed_version="<16.4.1"
    no_lock_dir = tmp_path / "no_lock"
    no_lock_dir.mkdir()
    npm_only = no_lock_dir / "npm_audit.json"
    npm_only.write_text(npm_aud.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="do not name the project"):
        detect_and_parse(npm_only)
    nf_no_lock = detect_and_parse(f"{npm_only}::package-lock.json")
    assert len(nf_no_lock) == 1 and nf_no_lock[0].installed_version == ""

    # Bandit JSON and Semgrep JSON must NOT be misdetected as OSV-Scanner
    bandit_json = tmp_path / "bandit.json"
    bandit_json.write_text(json.dumps({"errors": [], "metrics": {"_totals": {}}, "results": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unrecognized"):
        detect_and_parse(bandit_json)

    semgrep_json = tmp_path / "semgrep.json"
    semgrep_json.write_text(json.dumps({"errors": [], "paths": {}, "results": [], "version": "1.118.0"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unrecognized"):
        detect_and_parse(semgrep_json)

    # Clean OSV-Scanner output `{"results": null}` MUST be accepted cleanly
    clean_osv = tmp_path / "osv_clean.json"
    clean_osv.write_text(json.dumps({"results": None}), encoding="utf-8")
    osv_f, osv_sc = load_scans_with_meta([clean_osv])
    assert osv_f == [] and osv_sc == {"osv-scanner"}


def test_p1_8_parentheses_filename_and_p2_14_maven_purl_parity(tmp_path: Path):
    # Filename with parentheses MUST NOT be corrupted into "os:final"
    sarif = tmp_path / "doc.sarif"
    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "semgrep", "rules": [{"id": "rule.doc"}]}},
            "results": [{
                "ruleId": "rule.doc",
                "level": "warning",
                "message": {"text": "Check file"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "docs/report (final)"}}}],
            }],
        }],
    }), encoding="utf-8")
    parsed = detect_and_parse(sarif)
    assert parsed[0].target == "docs/report (final)"

    # Maven purl preference: Grype (`log4j-core` + maven purl) matches Trivy (`org.apache.logging.log4j:log4j-core`)
    fp_trivy = make_fingerprint(
        "CVE-2021-44228", "pom.xml",
        package="org.apache.logging.log4j:log4j-core",
        purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        installed_version="2.14.1",
    )
    fp_grype = make_fingerprint(
        "CVE-2021-44228", "pom.xml",
        package="log4j-core",
        purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        installed_version="2.14.1",
    )
    assert fp_trivy == fp_grype


def test_p1_9_prune_fails_closed_on_empty_state(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    store.upsert_decision(Decision(
        fingerprint="vg2_999999999999",
        status=DecisionStatus.NOT_AFFECTED,
        reason="Valid decision with empty state.json",
    ))
    with pytest.raises(ValueError, match="no baseline findings"):
        store.prune_decisions(apply=True)
    assert main(["--root", str(tmp_path), "prune", "--apply"]) == 2
    assert len(store.load_decisions()) == 1


def test_p2_11_ui_server_strict_types_bulk_cap_and_corrupt_yaml(tmp_path: Path):
    scans = write_demo_scans(tmp_path / "scans")
    store = DecisionStore(tmp_path)
    store.init()
    findings = load_scans([scans["day1_trivy"]])
    server, token = create_ui_server(store, findings, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. String "false" for allow_regression must be rejected (400), NOT coerced to True
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide",
            body=json.dumps({
                "fingerprint": findings[0].fingerprint,
                "status": "not_affected",
                "reason": "Testing bool check",
                "allow_regression": "false",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        r = conn.getresponse()
        r.read()
        assert r.status == 400
        conn.close()

        # 2. Non-string owner rejected (400)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide",
            body=json.dumps({
                "fingerprint": findings[0].fingerprint,
                "status": "not_affected",
                "reason": "Testing owner type",
                "owner": True,
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        r = conn.getresponse()
        r.read()
        assert r.status == 400
        conn.close()

        # 3. Bulk cap (> 500 items) rejected cleanly (400)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide/bulk",
            body=json.dumps({
                "fingerprints": [f"vg2_{i:012x}" for i in range(501)],
                "status": "not_affected",
                "reason": "Too many items",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        r = conn.getresponse()
        r.read()
        assert r.status == 400
        conn.close()

        # 4. Corrupt YAML handled cleanly in do_GET (500 JSON / 500 HTML, no unhandled crash)
        store.decisions_path.write_text("schema_version: [unclosed", encoding="utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/report")
        r_api = conn.getresponse()
        body_api = json.loads(r_api.read().decode("utf-8"))
        assert r_api.status == 500 and "error" in body_api
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        r_html = conn.getresponse()
        body_html = r_html.read().decode("utf-8")
        assert r_html.status == 500 and "workspace validation error" in body_html.lower()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_p2_13_and_p2_14_corrupt_state_multi_errors_unknown_sev_ttl_and_expired_vex(tmp_path: Path):
    store = DecisionStore(tmp_path)
    store.init()
    (store.dir / "config.yaml").write_text(
        "schema_version: 1\nmax_expiry_days:\n  CRITICAL: 14\n  HIGH: 30\n",
        encoding="utf-8",
    )

    # 1. Unknown severity enforces max(policy.max_expiry_days.values()) = 30d
    with pytest.raises(ValueError, match="max_expiry_days"):
        store.upsert_decision(
            Decision(
                fingerprint="vg2_123412341234",
                status=DecisionStatus.ACCEPTED_RISK,
                reason="Unknown severity 60d attempt",
                expires_on="2027-02-01",
                decided_at="2026-12-01T00:00:00Z",
            ),
            as_of=date(2026, 12, 1),
        )

    # 2. validate_workspace collects ALL errors instead of stopping on the first
    store.decisions_path.write_text(
        "schema_version: 1\ndecisions:\n"
        "  - fingerprint: vg2_000000000001\n    status: accepted_risk\n    reason: missing expiry 1\n"
        "  - fingerprint: vg2_000000000002\n    status: under_investigation\n    reason: missing expiry 2\n",
        encoding="utf-8",
    )
    res = store.validate_workspace(as_of=date(2026, 12, 1))
    assert res["valid"] is False and len(res["errors"]) == 2

    # 3. Corrupt state.json fails closed in _severity_lookup / load_decisions
    store.decisions_path.write_text("schema_version: 1\ndecisions: []\n", encoding="utf-8")
    store.state_path.write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(ValueError):
        store.load_decisions()

    # 4. Expired not_affected decisions excluded from BOTH OpenVEX and CycloneDX exports
    store.state_path.write_text(json.dumps({"schema_version": 1, "updated_at": "", "findings": {}}), encoding="utf-8")
    expired_na = Decision(
        fingerprint="vg2_aaaaaaaaaaaa",
        status=DecisionStatus.NOT_AFFECTED,
        rule_id="CVE-2026-1234",
        category="vuln",
        reason="Temporarily mitigated",
        expires_on="2026-12-01",
        decided_at="2026-11-01T00:00:00Z",
    )
    active_na = Decision(
        fingerprint="vg2_bbbbbbbbbbbb",
        status=DecisionStatus.NOT_AFFECTED,
        rule_id="CVE-2026-5678",
        category="vuln",
        reason="Code not reachable",
        decided_at="2026-11-01T00:00:00Z",
    )
    decs = {expired_na.fingerprint: expired_na, active_na.fingerprint: active_na}
    ovx = build_openvex(decs, {}, as_of=date(2026, 12, 10))
    cdx = build_cyclonedx_vex(decs, {}, as_of=date(2026, 12, 10))
    assert [s["vulnerability"]["name"] for s in ovx["statements"]] == ["CVE-2026-5678"]
    assert [v["id"] for v in cdx["vulnerabilities"]] == ["CVE-2026-5678"]

    # 5. cmd_report and cmd_ui reject negative --warn-expiring-days
    assert main(["--root", str(tmp_path), "report", "--warn-expiring-days", "-1", "-o", str(tmp_path / "r.html")]) == 2
    assert main(["--root", str(tmp_path), "ui", "--warn-expiring-days", "-1"]) == 2


def test_p1_6_and_p2_12_ci_workflow_and_action_invariants():
    repo_root = Path(__file__).resolve().parent.parent
    wf = (repo_root / "examples" / "workflows" / "complete-free-stack.yml").read_text(encoding="utf-8")
    assert 'strip-prefix: "src/"' not in wf
    assert "-w /repo" in wf and "--source ." in wf
    assert "cancel-in-progress: false" in wf
    assert "semgrep==" in wf
    assert "# 0.36.0" not in wf and "# v0.35.0" in wf
    # sync-state-on-main runs all 3 scanners
    sync_block = wf.split("sync-state-on-main:", 1)[1]
    assert "trivy.json" in sync_block and "semgrep.sarif" in sync_block and "gitleaks.sarif" in sync_block
    # Memory must be saved even while findings are open, and never pushed to a protected main
    assert "needs:" not in sync_block and 'fail-build: "false"' in sync_block
    assert "refs/heads/vexgate-state" in sync_block and "git push\n" not in wf
    # Both jobs drop whatever state.json the checkout contains before loading the trusted copy
    assert wf.count("rm -f .vexgate/state.json") == 2

    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "# 0.36.0" not in readme and "# v0.35.0" in readme

    action = (repo_root / "action.yml").read_text(encoding="utf-8")
    assert 'select(.user.type == \\"Bot\\" and ((.body // \\"\\") | contains(' in action
    assert "needs-setup == 'true'" in action
    assert 'if [ ! -s "$JSON_OUT" ]; then' in action
    assert 'exit "${EXIT_CODE:-2}"' not in action


def test_ui_server_as_of_past_date_decide_bulk_and_delete(tmp_path: Path):
    """Regression test: `vexgate ui --as-of 2026-12-14` Save, Bulk Save, and Delete must all return 200."""
    scans = write_demo_scans(tmp_path / "scans")
    store = DecisionStore(tmp_path)
    store.init()
    findings = load_scans([scans["day1_trivy"]])
    past_date = date(2026, 12, 14)

    server, token = create_ui_server(store, findings, host="127.0.0.1", port=0, as_of=past_date)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Single POST /api/decide
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide",
            body=json.dumps({
                "fingerprint": findings[0].fingerprint,
                "status": "not_affected",
                "reason": "Demo triage under --as-of 2026-12-14",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        r1 = conn.getresponse()
        r1.read()
        assert r1.status == 200
        conn.close()
        saved1 = store.load_decisions(as_of=past_date)[findings[0].fingerprint]
        assert saved1.decided_at.startswith("2026-12-14T")

        # 2. Bulk POST /api/decide/bulk
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/api/decide/bulk",
            body=json.dumps({
                "fingerprints": [f.fingerprint for f in findings],
                "status": "accepted_risk",
                "expires_on": "2026-12-28",
                "reason": "Bulk triage under --as-of 2026-12-14",
                "owner": "@platform",
            }),
            headers={"Content-Type": "application/json", "X-Vexgate-Token": token},
        )
        r2 = conn.getresponse()
        r2.read()
        assert r2.status == 200
        conn.close()
        assert len(store.load_decisions(as_of=past_date)) == len(findings)

        # 3. DELETE /api/decide/<fp>
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "DELETE", f"/api/decide/{findings[0].fingerprint}",
            headers={"X-Vexgate-Token": token},
        )
        r3 = conn.getresponse()
        r3.read()
        assert r3.status == 200
        conn.close()
        assert findings[0].fingerprint not in store.load_decisions(as_of=past_date)
    finally:
        server.shutdown()
        server.server_close()
