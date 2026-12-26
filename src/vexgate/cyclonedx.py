"""Spec-compliant CycloneDX VEX 1.5 JSON exporter (zero external dependencies).

Maps `.vexgate/decisions.yaml` + `.vexgate/state.json` into CycloneDX 1.5 `vulnerabilities[]`
for teams using OWASP Dependency-Track, Cosign CycloneDX attestations, or EU CRA compliance workflows.
"""
from __future__ import annotations

from datetime import date
import json
from pathlib import Path
from typing import Any
import uuid

from vexgate import __version__
from vexgate.models import Decision, DecisionStatus, Finding
from vexgate.openvex import _is_vuln_decision
from vexgate.store import (
    _atomic_write_text,
    format_rfc3339,
    parse_iso_date,
    parse_iso_timestamp,
    utc_now_iso,
    utc_today,
)

_OPENVEX_TO_CDX_JUSTIFICATION = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "protected_by_compiler",
    "inline_mitigations_already_exist": "protected_at_runtime",
}


def build_cyclonedx_vex(
    decisions: dict[str, Decision],
    state: dict[str, Any],
    *,
    author: str = "vexgate",
    product_id: str | None = None,
    doc_id: str | None = None,
    include_all: bool = False,
    last_scan: list[Finding] | None = None,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Convert vexgate human decisions into a deduplicated CycloneDX 1.5 VEX JSON document."""
    now = utc_now_iso()
    today = as_of or utc_today()
    known: dict[str, dict[str, Any]] = state.get("findings") or {}
    last_by_fp = {f.fingerprint: f for f in (last_scan or [])}

    dedup: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}

    for fp in sorted(decisions.keys()):
        dec = decisions[fp]
        rec = known.get(fp, {})
        lf = last_by_fp.get(fp)

        if not include_all and not _is_vuln_decision(dec, rec, lf):
            continue

        # Exclude expired not_affected decisions so stale suppressions are never attested in VEX
        if dec.status == DecisionStatus.NOT_AFFECTED and dec.expires_on:
            exp = parse_iso_date(dec.expires_on)
            if exp is not None and exp < today:
                continue

        rule_id = dec.rule_id or rec.get("rule_id") or (lf.rule_id if lf else fp)
        purl = rec.get("purl") or (lf.purl if lf else "")
        affects_ref = purl or product_id or "pkg:generic/application"
        ts = format_rfc3339(dec.decided_at, fallback=now)

        if dec.status == DecisionStatus.NOT_AFFECTED:
            cdx_just = _OPENVEX_TO_CDX_JUSTIFICATION.get(dec.justification, "code_not_reachable")
            analysis: dict[str, Any] = {
                "state": "not_affected",
                "justification": cdx_just,
                "detail": dec.reason,
                "firstIssued": ts,
                "lastUpdated": ts,
            }
        elif dec.status == DecisionStatus.ACCEPTED_RISK:
            exp = f" (review due {dec.expires_on})" if dec.expires_on else ""
            analysis = {
                "state": "exploitable",
                "response": ["will_not_fix"],
                "detail": f"Risk accepted{exp}: {dec.reason}",
                "firstIssued": ts,
                "lastUpdated": ts,
            }
        elif dec.status == DecisionStatus.UNDER_INVESTIGATION:
            exp = f" (review due {dec.expires_on})" if dec.expires_on else ""
            analysis = {
                "state": "in_triage",
                "detail": f"{dec.reason}{exp}",
                "firstIssued": ts,
                "lastUpdated": ts,
            }
        else:
            analysis = {
                "state": "resolved",
                "detail": dec.reason,
                "firstIssued": ts,
                "lastUpdated": ts,
            }

        entry: dict[str, Any] = {
            "id": rule_id,
            "analysis": analysis,
            "affects": [{"ref": affects_ref}],
        }

        key = (rule_id.upper(), affects_ref)
        prev = dedup.get(key)
        if prev is None:
            dedup[key] = (ts, entry)
        else:
            prev_dt, _ = parse_iso_timestamp(prev[0])
            cur_dt, _ = parse_iso_timestamp(ts)
            if cur_dt is not None and (prev_dt is None or cur_dt >= prev_dt):
                dedup[key] = (ts, entry)

    serial = doc_id if (doc_id and doc_id.startswith("urn:uuid:")) else f"urn:uuid:{uuid.uuid4()}"
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "vexgate",
                        "version": __version__,
                    }
                ]
            },
            "authors": [{"name": author}],
        },
        "vulnerabilities": [dedup[k][1] for k in sorted(dedup.keys())],
    }
    if product_id:
        doc["metadata"]["component"] = {
            "type": "application",
            "name": product_id,
            "purl": product_id if product_id.startswith("pkg:") else None,
        }
        if doc["metadata"]["component"]["purl"] is None:
            del doc["metadata"]["component"]["purl"]
    return doc


def write_cyclonedx_vex(doc: dict[str, Any], out_path: str | Path) -> Path:
    p = Path(out_path)
    _atomic_write_text(p, json.dumps(doc, indent=2) + "\n")
    return p
