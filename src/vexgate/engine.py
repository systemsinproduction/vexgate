"""Fail-closed security regression gate engine.

State transition rules (UTC date math everywhere):
  1. REGRESSED  (ALWAYS blocks): Previously fixed/regressed in state.json OR marked `fixed` in decisions.yaml,
                                 yet present in the current scan — unless a NEW decision was explicitly created
                                 strictly AFTER `fixed_at` (or has `allow_regression: true`).
  2. EXPIRED    (ALWAYS blocks): Human decision has `expires_on < today` (UTC).
  3. SUPPRESSED (never blocks) : Valid `not_affected` or unexpired `accepted_risk`/`under_investigation`.
                                 Flags `expiring_soon=True` if `0 <= (expires_on - today).days <= warn_expiring_days`.
  4. NEW        (blocks >= fail_on): Unreviewed finding never seen in state.json.
  5. OPEN       (blocks >= fail_on unless allow_existing_open=True): Known unreviewed active finding.
  6. FIXED      (informational): Previously active/regressed in state for an active scanner, absent in current scan.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from vexgate.models import (
    Decision,
    DecisionStatus,
    EvaluatedFinding,
    Finding,
    FindingOutcome,
    GateReport,
    Severity,
)
from vexgate.store import parse_iso_date, parse_iso_timestamp, utc_now, utc_now_iso, utc_today


def _decided_strictly_after(
    decided_at: str | None,
    fixed_at: str | None,
    *,
    as_of: date | None = None,
) -> bool:
    """Return True only when a human decision was clearly recorded AFTER the finding was fixed
    and is NOT future-dated beyond UTC clock skew (+1 day).

    - Full ISO timestamp vs full ISO timestamp: `dec_dt > fix_dt`.
    - Legacy date-only `decided_at` (`YYYY-MM-DD`): requires `dec_date > fix_date` (same-day
      date-only decisions do NOT beat a timestamped `fixed_at` unless `allow_regression=True`).
    """
    if not decided_at or not fixed_at:
        return False
    dec_dt, dec_date_only = parse_iso_timestamp(decided_at)
    fix_dt, _ = parse_iso_timestamp(fixed_at)
    if dec_dt is None or fix_dt is None:
        return False
    ref_now = (
        datetime(as_of.year, as_of.month, as_of.day, 23, 59, 59, tzinfo=timezone.utc)
        if as_of is not None
        else utc_now()
    )
    if dec_dt > ref_now + timedelta(days=1):
        return False
    if dec_date_only:
        return dec_dt.date() > fix_dt.date()
    return dec_dt > fix_dt


def evaluate_gate(
    findings: list[Finding],
    decisions: dict[str, Decision],
    state: dict[str, Any],
    *,
    fail_on: Severity = Severity.HIGH,
    allow_existing_open: bool = False,
    as_of: date | None = None,
    warn_expiring_days: int = 7,
    active_scanners: set[str] | None = None,
    prune_missing_scanners: bool = False,
) -> GateReport:
    """Evaluate a scan against Git decision memory and historical scan state."""
    today = as_of or utc_today()
    known: dict[str, dict[str, Any]] = state.get("findings") or {}
    scanners_set = set(active_scanners or set()) | {f.scanner for f in findings}
    scanners = sorted(scanners_set)
    seen_fps: set[str] = set()
    evaluated: list[EvaluatedFinding] = []

    for f in findings:
        seen_fps.add(f.fingerprint)
        dec = decisions.get(f.fingerprint)
        prev = known.get(f.fingerprint)

        # 1. Fail-closed regression check
        was_fixed_or_regressed = prev is not None and prev.get("status") in ("fixed", "regressed")
        marked_fixed_by_human = dec is not None and dec.status == DecisionStatus.FIXED

        if was_fixed_or_regressed or marked_fixed_by_human:
            fixed_when = (prev.get("fixed_at") if prev else None) or (dec.decided_at if dec else "earlier")
            # A pre-fix decision left in decisions.yaml MUST NOT silence a regression!
            can_suppress_regression = (
                dec is not None
                and dec.status != DecisionStatus.FIXED
                and (
                    dec.allow_regression
                    or _decided_strictly_after(
                        dec.decided_at,
                        prev.get("fixed_at") if prev else None,
                        as_of=as_of,
                    )
                )
            )
            if not can_suppress_regression:
                if dec is not None and dec.status != DecisionStatus.FIXED:
                    note = (
                        f"Previously resolved ({fixed_when}) and reappeared. "
                        f"Stale pre-fix decision ({dec.status.value} from {dec.decided_at or 'unknown'}) cannot silence a regression."
                    )
                else:
                    note = f"Previously resolved ({fixed_when}) and reappeared in this scan."
                evaluated.append(
                    EvaluatedFinding(
                        finding=f,
                        outcome=FindingOutcome.REGRESSED,
                        blocking=True,
                        decision=dec,
                        note=note,
                    )
                )
                continue

        # 2. Active human decision check (not_affected / accepted_risk / under_investigation)
        if dec is not None and dec.status != DecisionStatus.FIXED:
            exp = parse_iso_date(dec.expires_on)
            if exp is not None and exp < today:
                days_over = (today - exp).days
                evaluated.append(
                    EvaluatedFinding(
                        finding=f,
                        outcome=FindingOutcome.EXPIRED,
                        blocking=True,
                        decision=dec,
                        note=f"Decision ({dec.status.value}) expired on {dec.expires_on} ({days_over}d overdue).",
                    )
                )
            else:
                days_left = (exp - today).days if exp is not None else None
                exp_soon = (
                    days_left is not None
                    and warn_expiring_days > 0
                    and 0 <= days_left <= warn_expiring_days
                )
                exp_note = f" until {dec.expires_on}" if dec.expires_on else ""
                if exp_soon:
                    exp_note += f" (expires in {days_left}d)"
                just_note = f" [{dec.justification}]" if dec.justification else ""
                evaluated.append(
                    EvaluatedFinding(
                        finding=f,
                        outcome=FindingOutcome.SUPPRESSED,
                        blocking=False,
                        decision=dec,
                        note=f"{dec.status.value}{just_note}{exp_note}: {dec.reason}",
                        expiring_soon=exp_soon,
                        days_remaining=days_left,
                    )
                )
            continue

        # 3. Unreviewed finding: NEW vs OPEN
        if prev is None:
            blocks = f.severity.rank >= fail_on.rank
            evaluated.append(
                EvaluatedFinding(
                    finding=f,
                    outcome=FindingOutcome.NEW,
                    blocking=blocks,
                    decision=None,
                    note="New finding — needs a decision." if blocks else f"New finding below --fail-on {fail_on.value}.",
                )
            )
        else:
            blocks = (not allow_existing_open) and (f.severity.rank >= fail_on.rank)
            evaluated.append(
                EvaluatedFinding(
                    finding=f,
                    outcome=FindingOutcome.OPEN,
                    blocking=blocks,
                    decision=None,
                    note="Still open — needs a decision." if blocks else "Existing open finding (non-blocking).",
                )
            )

    outcome_order = {
        FindingOutcome.REGRESSED: 0,
        FindingOutcome.EXPIRED: 1,
        FindingOutcome.NEW: 2,
        FindingOutcome.OPEN: 3,
        FindingOutcome.SUPPRESSED: 4,
    }
    evaluated.sort(
        key=lambda x: (
            outcome_order[x.outcome],
            0 if x.blocking else 1,
            -x.finding.severity.rank,
            x.finding.rule_id,
            x.finding.target,
            x.finding.fingerprint,
        )
    )

    # 4. Fixed findings (scoped strictly to scanners that ran in this invocation)
    fixed_items: list[dict[str, Any]] = []
    for fp, rec in sorted(known.items()):
        if rec.get("status") in ("active", "regressed") and fp not in seen_fps:
            rec_scanner = rec.get("scanner", "")
            if prune_missing_scanners or (rec_scanner in scanners_set):
                fixed_items.append({
                    "fingerprint": fp,
                    "rule_id": rec.get("rule_id", ""),
                    "title": rec.get("title", ""),
                    "severity": rec.get("severity", "UNKNOWN"),
                    "scanner": rec_scanner,
                    "category": rec.get("category", "vuln"),
                    "target": rec.get("target", ""),
                    "package": rec.get("package", ""),
                    "help_uri": rec.get("help_uri", ""),
                    "first_seen": rec.get("first_seen", ""),
                })

    return GateReport(
        evaluated_at=utc_now_iso(),
        fail_on=fail_on,
        scanners=scanners,
        items=evaluated,
        fixed_items=fixed_items,
        warn_expiring_days=warn_expiring_days,
    )


def _md_text(raw: Any) -> str:
    """Sanitize untrusted scan/decision text for safe embedding inside GitHub Markdown table cells."""
    s = str(raw or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("`", "'")
    return s


def _md_code(raw: Any) -> str:
    return f"`{_md_text(raw)}`"


def render_markdown(report: GateReport) -> str:
    """Render a sticky GitHub PR comment / step summary table (escaped against Markdown/HTML injection)."""
    c = report.counts()
    status_badge = "PASS" if report.passed else "FAIL (BLOCKED)"
    lines = [
        "<!-- vexgate-gate-summary -->",
        f"### vexgate Security Gate — **{status_badge}**",
        "",
        f"| Regressed | Expired | New | Open | Fixed | Suppressed | Expiring Soon | Blocking (`>= {report.fail_on.value}`) |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| **{c['REGRESSED']}** | **{c['EXPIRED']}** | **{c['NEW']}** | {c['OPEN']} | {c['FIXED']} | {c['SUPPRESSED']} | {c['EXPIRING_SOON']} | **{c['BLOCKING']}** |",
        "",
    ]

    blockers = report.blocking_items
    if blockers:
        lines.append("#### Blocking Findings")
        lines.append("| Outcome | Severity | Rule / CVE | Target / Package | Fingerprint | Reason / Action |")
        lines.append("|---|---|---|---|---|---|")
        for it in blockers[:30]:
            f = it.finding
            loc = _md_code(f.target) + (f" ({_md_code(f.package)})" if f.package else "")
            lines.append(
                f"| **{it.outcome.value}** | {f.severity.value} | {_md_code(f.rule_id)} | {loc} | {_md_code(f.fingerprint)} | {_md_text(it.note)} |"
            )
        if len(blockers) > 30:
            lines.append(f"\n_...and {len(blockers) - 30} more blocking findings._")
        lines.append("")

    exp_soon = report.expiring_soon_items
    if exp_soon:
        lines.append(f"#### Expiring Soon (within {report.warn_expiring_days} days)")
        lines.append("| Days Left | Expires On | Rule / CVE | Target / Package | Owner | Fingerprint |")
        lines.append("|---:|---|---|---|---|---|")
        for it in exp_soon[:20]:
            f = it.finding
            loc = _md_code(f.target) + (f" ({_md_code(f.package)})" if f.package else "")
            owner = _md_text(it.decision.owner if it.decision and it.decision.owner else "unassigned")
            exp_on = _md_text(it.decision.expires_on if it.decision else "")
            lines.append(
                f"| **{it.days_remaining}d** | {exp_on} | {_md_code(f.rule_id)} | {loc} | {owner} | {_md_code(f.fingerprint)} |"
            )
        lines.append("")

    if report.fixed_items:
        lines.append(f"#### Resolved Since Baseline ({len(report.fixed_items)})")
        for fx in report.fixed_items[:15]:
            pkg = f" ({_md_code(fx['package'])})" if fx.get("package") else ""
            lines.append(
                f"- {_md_code(fx['rule_id'])} in {_md_code(fx['target'])}{pkg} ({_md_code(fx['fingerprint'])}) — locked against regression"
            )
        lines.append("")

    if not blockers:
        lines.append("No blocking, regressed, or expired findings. Human decisions preserved from `.vexgate/decisions.yaml`.")

    return "\n".join(lines).strip() + "\n"
