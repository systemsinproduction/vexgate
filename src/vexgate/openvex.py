"""Spec-compliant OpenVEX v0.2.0 exporter.

Generates a valid OpenVEX JSON document from `.vexgate/decisions.yaml` and `.vexgate/state.json`
so teams can pass it directly into `trivy --vex vex.json` or `cosign attest` without hand-writing JSON.
"""
from __future__ import annotations

from datetime import date
import json
from pathlib import Path
import re
from typing import Any
import uuid

from vexgate import __version__
from vexgate.models import Decision, DecisionStatus, Finding, FindingCategory
from vexgate.store import (
    _atomic_write_text,
    format_rfc3339,
    parse_iso_date,
    parse_iso_timestamp,
    utc_now_iso,
    utc_today,
)

_VULN_ID_RE = re.compile(r"^(CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-|PYSEC-|RUSTSEC-)", re.IGNORECASE)


def _is_vuln_decision(dec: Decision, rec: dict[str, Any], lf: Finding | None) -> bool:
    cat = dec.category or rec.get("category") or (lf.category.value if lf else "")
    if cat == FindingCategory.VULN.value:
        return True
    if cat in (FindingCategory.MISCONFIG.value, FindingCategory.SECRET.value, FindingCategory.SAST.value):
        return False
    rule_id = dec.rule_id or rec.get("rule_id") or (lf.rule_id if lf else "")
    return bool(_VULN_ID_RE.match(rule_id))


def build_openvex(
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
    """Convert vexgate human decisions into a deduplicated OpenVEX v0.2.0 JSON document."""
    now = utc_now_iso()
    today = as_of or utc_today()
    known: dict[str, dict[str, Any]] = state.get("findings") or {}
    last_by_fp = {f.fingerprint: f for f in (last_scan or [])}

    # Deduplicate by (vulnerability_name, product_key) keeping the newest decided_at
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

        if product_id and purl:
            products: list[dict[str, Any]] = [{"@id": product_id, "subcomponents": [{"@id": purl}]}]
            product_key = f"{product_id}|{purl}"
        elif purl:
            products = [{"@id": purl}]
            product_key = purl
        else:
            fallback_prod = product_id or "pkg:generic/application"
            products = [{"@id": fallback_prod}]
            product_key = fallback_prod

        stmt_ts = format_rfc3339(dec.decided_at, fallback=now)
        if dec.status == DecisionStatus.NOT_AFFECTED:
            stmt: dict[str, Any] = {
                "vulnerability": {"name": rule_id},
                "products": products,
                "status": "not_affected",
                "justification": dec.justification or "vulnerable_code_not_in_execute_path",
                "impact_statement": dec.reason,
                "timestamp": stmt_ts,
            }
        elif dec.status == DecisionStatus.FIXED:
            stmt = {
                "vulnerability": {"name": rule_id},
                "products": products,
                "status": "fixed",
                "status_notes": dec.reason,
                "timestamp": stmt_ts,
            }
        elif dec.status == DecisionStatus.UNDER_INVESTIGATION:
            exp = f" (review due {dec.expires_on})" if dec.expires_on else ""
            stmt = {
                "vulnerability": {"name": rule_id},
                "products": products,
                "status": "under_investigation",
                "status_notes": f"{dec.reason}{exp}",
                "timestamp": stmt_ts,
            }
        else:  # ACCEPTED_RISK -> OpenVEX `affected` with explicit action_statement + timestamp
            exp = f" (review due {dec.expires_on})" if dec.expires_on else ""
            stmt = {
                "vulnerability": {"name": rule_id},
                "products": products,
                "status": "affected",
                "action_statement": f"Risk accepted{exp}: {dec.reason}",
                "action_statement_timestamp": stmt_ts,
                "timestamp": stmt_ts,
            }

        key = (rule_id.upper(), product_key)
        prev = dedup.get(key)
        if prev is None:
            dedup[key] = (stmt_ts, stmt)
        else:
            prev_dt, _ = parse_iso_timestamp(prev[0])
            cur_dt, _ = parse_iso_timestamp(stmt_ts)
            if cur_dt is not None and (prev_dt is None or cur_dt >= prev_dt):
                dedup[key] = (stmt_ts, stmt)

    statements = [dedup[k][1] for k in sorted(dedup.keys())]
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": doc_id or f"urn:uuid:{uuid.uuid4()}",
        "author": author,
        "timestamp": now,
        "version": 1,
        "tooling": f"vexgate/{__version__}",
        "statements": statements,
    }


def write_openvex(doc: dict[str, Any], out_path: str | Path) -> Path:
    p = Path(out_path)
    _atomic_write_text(p, json.dumps(doc, indent=2) + "\n")
    return p
