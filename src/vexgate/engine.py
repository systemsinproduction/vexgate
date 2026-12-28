"""Fail-closed security regression gate engine.

State transition rules (UTC date math everywhere):
  1. REGRESSED  (ALWAYS blocks): Previously fixed/regressed in state.json OR marked `fixed` in decisions.yaml,
                                 yet present in the current scan — unless a NEW decision was explicitly created
                                 strictly AFTER `fixed_at` (or has `allow_regression: true`).
  2. EXPIRED    (ALWAYS blocks): Human decision has `expires_on < today` (UTC), or approves code without a date.
  3. SUPPRESSED (never blocks) : Valid `not_affected`, unexpired `accepted_risk`/`under_investigation`, or a
                                 `rotated` secret. Flags `expiring_soon` within `warn_expiring_days`.
  4. NEW        (blocks >= fail_on): Never seen in state.json, or approved code that has changed since.
  5. OPEN       (blocks >= fail_on unless allow_existing_open=True): Known unreviewed finding, including a
                                 secret whose line was deleted but which nobody has confirmed as rotated.
  6. FIXED      (informational): Previously active, covered by a current scan, and gone.

Findings of UNKNOWN severity count as blocking unless `block_unknown_severity: false`.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import re
from typing import Any

from vexgate.models import (
    Coverage,
    Decision,
    DecisionStatus,
    EvaluatedFinding,
    Finding,
    FindingCategory,
    FindingOutcome,
    GateReport,
    Severity,
    format_location,
)
from vexgate.store import (
    CLOSES_SECRET,
    is_tracked_secret,
    match_history,
    parse_iso_date,
    parse_iso_timestamp,
    usable_records,
    utc_now,
    utc_now_iso,
    utc_today,
    was_covered,
)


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


def _place_key(location: str) -> str:
    """A location without its distro version: moving debian-12 to debian-13 is not a different place."""
    return re.sub(r"(^|: )os:[\w.-]+$", r"\1os", location.strip())


def _decision_mismatch(dec: Decision, f: Finding) -> str:
    """Explain why a decision's readable fields contradict the finding its fingerprint points to.

    Reviewers approve what they can read. An entry that says `CVE-1 in lodash` but carries the
    fingerprint of something else must not take effect.
    """
    if dec.rule_id and dec.rule_id.upper() not in {f.rule_id.upper(), *(a.upper() for a in f.aliases)}:
        return f"it names {dec.rule_id}"
    if dec.package and f.package and dec.package.lower() != f.package.lower():
        return f"it names package {dec.package}"
    # decisions.yaml keeps at most 240 characters of the location.
    if dec.target and _place_key(dec.target) != _place_key(f.location[:240]):
        return f"it names {dec.target}"
    return ""


def _find_decision(f: Finding, decisions: dict[str, Decision]) -> tuple[Decision | None, str]:
    for fp in (f.fingerprint, *f.alt_fingerprints):
        dec = decisions.get(fp)
        if dec is not None:
            why = _decision_mismatch(dec, f)
            return (None, f"Decision {fp} was ignored because {why}. ") if why else (dec, "")
    return None, ""


def _outdated_approval(f: Finding, prev: dict[str, Any] | None, decisions: dict[str, Decision]) -> str:
    """Fingerprint of a decision made about an earlier version of this code, if there is one."""
    for field in ("fingerprint", "reviewed_fingerprint"):
        old = str((prev or {}).get(field) or "")
        if old and old != f.fingerprint and old not in f.alt_fingerprints and old in decisions:
            return old
    return ""


def _finding_from_record(key: str, rec: dict[str, Any]) -> Finding:
    return Finding(
        fingerprint=key,
        rule_id=str(rec.get("rule_id") or ""),
        title=str(rec.get("title") or ""),
        severity=Severity.parse(rec.get("severity")),
        scanner=str(rec.get("scanner") or ""),
        target=str(rec.get("target") or ""),
        category=FindingCategory.parse(rec.get("category")),
        help_uri=str(rec.get("help_uri") or ""),
        artifact=str(rec.get("artifact") or ""),
        identity=str(rec.get("identity") or ""),
    )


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
    coverage: list[Coverage] | None = None,
    block_unknown_severity: bool = True,
) -> GateReport:
    """Evaluate a scan against Git decision memory and historical scan state."""
    today = as_of or utc_today()
    known = usable_records(state)
    if coverage is not None:
        active_scanners = (active_scanners or set()) | {c.scanner for c in coverage}
    scanners_set = set(active_scanners or set()) | {f.scanner for f in findings}
    scanners = sorted(scanners_set)
    history = match_history(findings, known)
    evaluated: list[EvaluatedFinding] = []

    def severe(sev: Severity) -> bool:
        return sev.rank >= fail_on.rank or (sev == Severity.UNKNOWN and block_unknown_severity)

    def judge(f: Finding, dec: Decision) -> EvaluatedFinding:
        """Apply an existing decision: EXPIRED or SUPPRESSED."""
        exp = parse_iso_date(dec.expires_on)
        overdue = ""
        if exp is not None and exp < today:
            overdue = f"Decision ({dec.status.value}) expired on {dec.expires_on} ({(today - exp).days}d overdue)."
        elif exp is None and dec.status == DecisionStatus.NOT_AFFECTED and f.category == FindingCategory.SAST:
            overdue = "Approvals of code findings need an expires_on date; this one has none."
        if overdue:
            return EvaluatedFinding(finding=f, outcome=FindingOutcome.EXPIRED, blocking=True, decision=dec, note=overdue)
        days_left = (exp - today).days if exp is not None else None
        exp_soon = days_left is not None and warn_expiring_days > 0 and 0 <= days_left <= warn_expiring_days
        exp_note = f" until {dec.expires_on}" if dec.expires_on else ""
        if exp_soon:
            exp_note += f" (expires in {days_left}d)"
        just_note = f" [{dec.justification}]" if dec.justification else ""
        return EvaluatedFinding(
            finding=f,
            outcome=FindingOutcome.SUPPRESSED,
            blocking=False,
            decision=dec,
            note=f"{dec.status.value}{just_note}{exp_note}: {dec.reason}",
            expiring_soon=exp_soon,
            days_remaining=days_left,
        )

    for f in findings:
        dec, ignored = _find_decision(f, decisions)
        prev = history.by_fingerprint.get(f.fingerprint)

        # A rotated credential is dead wherever it still appears. That only holds when the fingerprint is
        # the secret's value: a masked secret on the same line could be a different, live one.
        if dec is not None and dec.status == DecisionStatus.ROTATED and f.identity == "value":
            evaluated.append(judge(f, dec))
            continue

        # 1. Fail-closed regression check
        was_fixed_or_regressed = prev is not None and prev.get("status") in ("fixed", "regressed")
        closed = (DecisionStatus.FIXED, DecisionStatus.ROTATED)
        marked_fixed_by_human = dec is not None and dec.status in closed

        if was_fixed_or_regressed or marked_fixed_by_human:
            fixed_when = (prev.get("fixed_at") if prev else None) or (dec.decided_at if dec else "earlier")
            # A pre-fix decision left in decisions.yaml MUST NOT silence a regression!
            can_suppress_regression = (
                dec is not None
                and dec.status not in closed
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
                if dec is not None and dec.status == DecisionStatus.ROTATED:
                    note = (
                        "Marked rotated, but the scanner hides the value, so this may be a different secret. "
                        "Remove it from the file, or scan with Gitleaks without --redact."
                    )
                elif dec is not None and dec.status != DecisionStatus.FIXED:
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
        if dec is not None:
            evaluated.append(judge(f, dec))
            continue

        # 3. Unreviewed finding: NEW vs OPEN
        outdated = _outdated_approval(f, prev, decisions)
        uncertain = f.fingerprint in history.uncertain
        if prev is None or outdated or uncertain:
            blocks = severe(f.severity)
            if uncertain:
                note = "The scanner hides this secret's value, so it may not be the one seen before — review it."
            elif outdated:
                note = f"The code around this finding changed since it was approved ({outdated}) — review it again."
            elif not blocks:
                note = f"New finding below --fail-on {fail_on.value}."
            elif f.severity == Severity.UNKNOWN:
                note = "New finding with unknown severity — needs a decision."
            else:
                note = "New finding — needs a decision."
            evaluated.append(
                EvaluatedFinding(finding=f, outcome=FindingOutcome.NEW, blocking=blocks, note=ignored + note)
            )
        else:
            blocks = (not allow_existing_open) and severe(f.severity)
            evaluated.append(
                EvaluatedFinding(
                    finding=f,
                    outcome=FindingOutcome.OPEN,
                    blocking=blocks,
                    note=ignored + ("Still open — needs a decision." if blocks else "Existing open finding (non-blocking)."),
                )
            )

    # 4. Known findings that are gone. Only believed when a scan covered the place they were in.
    fixed_items: list[dict[str, Any]] = []
    for key, rec in sorted(known.items()):
        if rec.get("status") not in ("active", "regressed") or key in history.used:
            continue
        covered = prune_missing_scanners or was_covered(rec, coverage, scanners_set)
        # Trivy does not say whether it looked for secrets, but a leaked one is open either way.
        if is_tracked_secret(rec) and (covered or any(c.reaches(rec) for c in coverage or [])):
            gone = _finding_from_record(key, rec)
            dec = decisions.get(key)
            if dec is not None and _decision_mismatch(dec, gone):
                dec = None
            if dec is None or dec.status not in CLOSES_SECRET:
                if dec is not None:
                    evaluated.append(judge(gone, dec))
                    continue
                blocks = (not allow_existing_open) and severe(gone.severity)
                secret_note = (
                    "No longer reported, but it is still in Git history and may still work. "
                    "Revoke it, then record status `rotated`."
                    if covered
                    else (
                        "Not in this scan (and even if removed, it stays in Git history and may still work). "
                        "Revoke it, then record status `rotated`."
                    )
                )
                evaluated.append(EvaluatedFinding(
                    finding=gone,
                    outcome=FindingOutcome.OPEN,
                    blocking=blocks,
                    note=secret_note,
                ))
                continue
        if not covered:
            continue
        fixed_items.append({
            "fingerprint": key,
            "rule_id": rec.get("rule_id", ""),
            "title": rec.get("title", ""),
            "severity": rec.get("severity", "UNKNOWN"),
            "scanner": rec.get("scanner", ""),
            "category": rec.get("category", "vuln"),
            "target": rec.get("target", ""),
            "location": format_location(str(rec.get("artifact") or ""), str(rec.get("target") or "")),
            "package": rec.get("package", ""),
            "help_uri": rec.get("help_uri", ""),
            "first_seen": rec.get("first_seen", ""),
        })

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
            x.finding.location,
            x.finding.fingerprint,
        )
    )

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
            loc = _md_code(f.location) + (f" ({_md_code(f.package)})" if f.package else "")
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
            loc = _md_code(f.location) + (f" ({_md_code(f.package)})" if f.package else "")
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
                f"- {_md_code(fx['rule_id'])} in {_md_code(fx['location'])}{pkg} ({_md_code(fx['fingerprint'])}) — locked against regression"
            )
        lines.append("")

    if not blockers:
        lines.append("No blocking, regressed, or expired findings. Human decisions preserved from `.vexgate/decisions.yaml`.")

    return "\n".join(lines).strip() + "\n"
