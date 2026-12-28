"""Spec-compliant OpenVEX v0.2.0 exporter.

Generates a valid OpenVEX JSON document from `.vexgate/decisions.yaml` and `.vexgate/state.json`
so teams can pass it directly into `trivy --vex vex.json` or `cosign attest` without hand-writing JSON.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
from typing import Any
import uuid

from vexgate import __version__
from vexgate.models import Decision, DecisionStatus, Finding, FindingCategory
from vexgate.parsers import _image_name
from vexgate.store import (
    _atomic_write_text,
    format_rfc3339,
    is_legacy_fingerprint,
    parse_iso_date,
    usable_records,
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


# When one package has different answers in different places, publish the most cautious one.
_CAUTION = {
    DecisionStatus.ACCEPTED_RISK: 0,
    DecisionStatus.UNDER_INVESTIGATION: 1,
    DecisionStatus.FIXED: 2,
    DecisionStatus.ROTATED: 2,
    DecisionStatus.NOT_AFFECTED: 3,
}


@dataclass(frozen=True)
class VexEntry:
    decision: Decision
    rule_id: str
    purl: str
    timestamp: str


def _in_scope(artifact: str, target: str, scope: str | None) -> bool:
    if not scope:
        return True
    path = scope.strip().rstrip("/")
    return (bool(artifact) and artifact in (scope, _image_name(scope))) or (
        not artifact and (target == path or target.startswith(path + "/"))
    )


def vex_entries(
    decisions: dict[str, Decision],
    state: dict[str, Any],
    *,
    include_all: bool = False,
    last_scan: list[Finding] | None = None,
    as_of: date | None = None,
    scope: str | None = None,
    notes: list[str] | None = None,
) -> Iterator[VexEntry]:
    """Yield one entry per `(vulnerability, package)`.

    A VEX statement names a package, not the image or folder it was reviewed in, so consumers apply it
    everywhere. `not_affected` is therefore only published if it holds in every place in scope.
    """
    today = as_of or utc_today()
    now = utc_now_iso()
    known = usable_records(state)
    last_by_fp = {fp: f for f in last_scan or [] for fp in (*f.alt_fingerprints, f.fingerprint)}
    valid: set[str] = set()
    groups: dict[tuple[str, str], list[VexEntry]] = {}

    for fp in sorted(decisions):
        dec = decisions[fp]
        rec = known.get(fp, {})
        lf = last_by_fp.get(fp)
        if is_legacy_fingerprint(fp) or (not include_all and not _is_vuln_decision(dec, rec, lf)):
            continue
        # Exclude expired not_affected decisions so stale suppressions are never attested in VEX
        exp = parse_iso_date(dec.expires_on)
        if dec.status == DecisionStatus.NOT_AFFECTED and exp is not None and exp < today:
            continue
        artifact, _, rest = dec.target.rpartition(": ")
        if not _in_scope(
            lf.artifact if lf else str(rec.get("artifact") or artifact),
            lf.target if lf else str(rec.get("target") or rest),
            scope,
        ):
            continue
        valid.add(fp)
        rule_id = (lf.rule_id if lf else "") or rec.get("rule_id") or dec.rule_id or fp
        purl = (lf.purl if lf else "") or rec.get("purl") or ""
        entry = VexEntry(dec, str(rule_id), str(purl), format_rfc3339(dec.decided_at, fallback=now))
        # Distinct findings without a PURL (e.g. --include-all SAST or hand-written entries) must not collapse.
        group_target = entry.purl.split("?", 1)[0] or f"fp:{fp}"
        groups.setdefault((entry.rule_id.upper(), group_target), []).append(entry)

    # Places where the same package has the same flaw but nobody has decided anything.
    undecided: dict[tuple[str, str], str] = {}
    places = [
        (key, rec.get("artifact") or "", rec.get("target") or "", rec.get("rule_id") or "", rec.get("purl") or "")
        for key, rec in usable_records(state).items()
        if rec.get("status") in ("active", "regressed")
    ] + [(f.fingerprint, f.artifact, f.target, f.rule_id, f.purl) for f in last_scan or []]
    alts = {f.fingerprint: f.alt_fingerprints for f in last_scan or []}
    for fp, artifact, target, rule_id, purl in places:
        if purl and not {fp, *alts.get(fp, ())} & valid and _in_scope(str(artifact), str(target), scope):
            undecided[(str(rule_id).upper(), str(purl).split("?", 1)[0])] = f"{artifact}: {target}" if artifact else str(target)

    for key in sorted(groups):
        entries = groups[key]
        cautious = min(_CAUTION[e.decision.status] for e in entries)
        chosen = max((e for e in entries if _CAUTION[e.decision.status] == cautious), key=lambda e: e.timestamp)
        if chosen.decision.status == DecisionStatus.NOT_AFFECTED and chosen.purl and key in undecided:
            if notes is not None:
                notes.append(
                    f"{chosen.rule_id} in {chosen.purl} was not exported as not_affected: it is still undecided in {undecided[key]}. "
                    "Decide it there too, or export one place with --scope."
                )
            continue
        if notes is not None and len({e.decision.status for e in entries}) > 1:
            notes.append(
                f"{chosen.rule_id} in {chosen.purl or 'the product'} has different decisions in different places; "
                f"exported the most cautious one ({chosen.decision.status.value}). Use --scope to export one place."
            )
        yield chosen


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
    scope: str | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Convert vexgate human decisions into a deduplicated OpenVEX v0.2.0 JSON document."""
    statements: list[dict[str, Any]] = []
    for entry in vex_entries(
        decisions, state, include_all=include_all, last_scan=last_scan, as_of=as_of, scope=scope, notes=notes
    ):
        dec = entry.decision
        product: dict[str, Any] = {"@id": product_id or entry.purl or "pkg:generic/application"}
        if product_id and entry.purl:
            product["subcomponents"] = [{"@id": entry.purl}]
        due = f" (review due {dec.expires_on})" if dec.expires_on else ""
        stmt: dict[str, Any] = {"vulnerability": {"name": entry.rule_id}, "products": [product]}
        if dec.status == DecisionStatus.NOT_AFFECTED:
            stmt["status"] = "not_affected"
            # The spec accepts an impact_statement on its own; never invent a justification nobody chose.
            if dec.justification:
                stmt["justification"] = dec.justification
            stmt["impact_statement"] = dec.reason
        elif dec.status in (DecisionStatus.FIXED, DecisionStatus.ROTATED):
            stmt.update(status="fixed", status_notes=dec.reason)
        elif dec.status == DecisionStatus.UNDER_INVESTIGATION:
            stmt.update(status="under_investigation", status_notes=f"{dec.reason}{due}")
        else:  # ACCEPTED_RISK -> OpenVEX `affected` with explicit action_statement + timestamp
            stmt.update(
                status="affected",
                action_statement=f"Risk accepted{due}: {dec.reason}",
                action_statement_timestamp=entry.timestamp,
            )
        stmt["timestamp"] = entry.timestamp
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": doc_id or f"urn:uuid:{uuid.uuid4()}",
        "author": author,
        "timestamp": utc_now_iso(),
        "version": 1,
        "tooling": f"vexgate/{__version__}",
        "statements": statements,
    }


def write_openvex(doc: dict[str, Any], out_path: str | Path) -> Path:
    p = Path(out_path)
    _atomic_write_text(p, json.dumps(doc, indent=2) + "\n")
    return p
