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
from vexgate.openvex import vex_entries
from vexgate.store import _atomic_write_text, utc_now_iso

_OPENVEX_TO_CDX_JUSTIFICATION = {
    "component_not_present": "code_not_present",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "inline_mitigations_already_exist": "protected_at_runtime",
    # vulnerable_code_cannot_be_controlled_by_adversary has no CycloneDX equivalent. It is kept in
    # `detail`; protected_by_compiler (used before) means a compiler flag prevents the exploit.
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
    scope: str | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Convert vexgate human decisions into a deduplicated CycloneDX 1.5 VEX JSON document."""
    now = utc_now_iso()
    vulnerabilities: list[dict[str, Any]] = []
    for entry in vex_entries(
        decisions, state, include_all=include_all, last_scan=last_scan, as_of=as_of, scope=scope, notes=notes
    ):
        dec = entry.decision
        due = f" (review due {dec.expires_on})" if dec.expires_on else ""
        if dec.status == DecisionStatus.NOT_AFFECTED:
            analysis: dict[str, Any] = {"state": "not_affected", "detail": dec.reason}
            cdx_just = _OPENVEX_TO_CDX_JUSTIFICATION.get(dec.justification)
            if cdx_just:
                analysis["justification"] = cdx_just
            elif dec.justification:
                analysis["detail"] = f"{dec.justification}: {dec.reason}"
        elif dec.status == DecisionStatus.ACCEPTED_RISK:
            analysis = {
                "state": "exploitable",
                "response": ["will_not_fix"],
                "detail": f"Risk accepted{due}: {dec.reason}",
            }
        elif dec.status == DecisionStatus.UNDER_INVESTIGATION:
            analysis = {"state": "in_triage", "detail": f"{dec.reason}{due}"}
        else:
            analysis = {"state": "resolved", "detail": dec.reason}
        analysis.update(firstIssued=entry.timestamp, lastUpdated=entry.timestamp)
        vulnerabilities.append({
            "id": entry.rule_id,
            "analysis": analysis,
            "affects": [{"ref": entry.purl or product_id or "pkg:generic/application"}],
        })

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
        "vulnerabilities": vulnerabilities,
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
