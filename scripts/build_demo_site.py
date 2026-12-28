"""Generate the zero-server, zero-egress interactive GitHub Pages browser demo (`docs/index.html`).

Visitors can switch between Day 1, Day 5 (PASS), and Day 14 (REGRESSED + EXPIRED + NEW),
set decisions right in the browser using custom accessible dropdowns, click official advisory links,
and inspect the live `.vexgate/decisions.yaml` and OpenVEX v0.2.0 JSON output — zero install required.
"""
from __future__ import annotations

from datetime import date
from pathlib import Path
import re
import tempfile

from vexgate import __version__
from vexgate.demo_fixtures import write_demo_scans
from vexgate.engine import evaluate_gate
from vexgate.models import Decision, DecisionStatus, OPENVEX_JUSTIFICATIONS
from vexgate.parsers import load_scan_set
from vexgate.store import DecisionStore
from vexgate.ui_assets import _safe_json_for_script


def build_demo_payload() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scans = write_demo_scans(root / "scans")
        store = DecisionStore(root)
        store.init()

        day1 = load_scan_set([scans["day1_trivy"], scans["day1_semgrep"]])
        f_day1 = day1.findings
        rep1 = evaluate_gate(f_day1, {}, store.load_state(), as_of=date(2026, 12, 1), coverage=day1.coverage)
        store.update_state_from_scan(f_day1, timestamp="2026-12-01T10:00:00Z", coverage=day1.coverage)
        by_rule = {f.rule_id: f for f in f_day1}

        dec_req = Decision(
            fingerprint=by_rule["CVE-2024-35195"].fingerprint,
            status=DecisionStatus.NOT_AFFECTED,
            rule_id="CVE-2024-35195",
            target=by_rule["CVE-2024-35195"].location,
            package="requests",
            category="vuln",
            justification="vulnerable_code_not_in_execute_path",
            reason="All outbound requests enforce verify=True via shared HTTP client wrapper.",
            owner="@security-team",
            decided_at="2026-12-05T12:00:00Z",
        )
        dec_url = Decision(
            fingerprint=by_rule["CVE-2024-37891"].fingerprint,
            status=DecisionStatus.ACCEPTED_RISK,
            rule_id="CVE-2024-37891",
            target=by_rule["CVE-2024-37891"].location,
            package="urllib3",
            category="vuln",
            expires_on="2026-12-10",
            reason="No outbound HTTP proxy used; upgrading urllib3 in next sprint.",
            owner="@platform",
            decided_at="2026-12-05T12:00:00Z",
        )
        store.upsert_decision(dec_req, as_of=date(2026, 12, 5))
        store.upsert_decision(dec_url, as_of=date(2026, 12, 5))

        day5 = load_scan_set([scans["day5_trivy"], scans["day5_semgrep"]])
        f_day5 = day5.findings
        state_before_day5 = store.load_state()
        rep5 = evaluate_gate(
            f_day5,
            store.load_decisions(as_of=date(2026, 12, 5)),
            state_before_day5,
            as_of=date(2026, 12, 5),
            coverage=day5.coverage,
        )
        store.update_state_from_scan(f_day5, timestamp="2026-12-05T15:00:00Z", coverage=day5.coverage)

        day14 = load_scan_set([scans["day14_trivy"], scans["day5_semgrep"]])
        f_day14 = day14.findings
        state_after_day5 = store.load_state()
        rep14 = evaluate_gate(
            f_day14,
            store.load_decisions(as_of=date(2026, 12, 14)),
            state_after_day5,
            as_of=date(2026, 12, 14),
            coverage=day14.coverage,
        )

        return {
            "acts": {
                "day1": {
                    "label": "Day 1 · Initial Scan",
                    "as_of": "2026-12-01",
                    "blurb": "First Trivy + Semgrep scan finds 4 unreviewed alerts (1 Critical, 3 High). CI blocks until reviewed.",
                    "findings": [f.to_dict() for f in f_day1],
                    "state": {"findings": {}},
                    "initial_decisions": [],
                    "snapshot": rep1.to_dict(),
                },
                "day5": {
                    "label": "Day 5 · Reviewed & Fixed (PASS)",
                    "as_of": "2026-12-05",
                    "blurb": "OpenSSL & SQLi fixed (locked in state.json). Requests marked not_affected (OpenVEX), urllib3 accepted until Dec 10. Gate passes with 0 blocking.",
                    "findings": [f.to_dict() for f in f_day5],
                    "state": state_before_day5,
                    "initial_decisions": [dec_req.to_dict(), dec_url.to_dict()],
                    "snapshot": rep5.to_dict(),
                },
                "day14": {
                    "label": "Day 14 · Silent Regression Caught",
                    "as_of": "2026-12-14",
                    "blurb": "Base image accidentally reverts OpenSSL (REGRESSED!), urllib3 acceptance is 4d past due (EXPIRED!), plus 1 new CVE. Requests stays quietly SUPPRESSED.",
                    "findings": [f.to_dict() for f in f_day14],
                    "state": state_after_day5,
                    "initial_decisions": [dec_req.to_dict(), dec_url.to_dict()],
                    "snapshot": rep14.to_dict(),
                },
            },
            "justifications": list(OPENVEX_JUSTIFICATIONS),
            "version": __version__,
        }


_DEMO_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'none'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'" />
  <title>vexgate · Live Interactive Demo — Security Decision Memory &amp; Regression Gate</title>
  <meta name="description" content="Try vexgate right in your browser: switch between Day 1, Day 5, and Day 14 to see Git-native OpenVEX decisions catch a silent CVE regression and expired risk acceptance." />
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='%23fffcf0' stroke='%23af3029' stroke-width='2'/><path d='M9 11 L16 22 L23 11' fill='none' stroke='%23af3029' stroke-width='2.8' stroke-linecap='round' stroke-linejoin='round'/></svg>" />
  <style>
    :root {
      --paper: #fffcf0; --paper-2: #f2f0e5; --line: #e6e4d9; --line-2: #dad8ce;
      --muted: #6f6e69; --ink-2: #403e3c; --ink: #100f0f;
      --accent: #af3029; --accent-wash: rgba(175, 48, 41, 0.09); --accent-line: rgba(175, 48, 41, 0.36); --accent-fill: #f9eee2;
      --warn: #8a6400; --warn-wash: rgba(173, 131, 1, 0.14);
      --good: #4f6a08; --good-wash: rgba(102, 128, 11, 0.11);
      --serif: 'Iowan Old Style', 'Palatino Linotype', 'Book Antiqua', Georgia, serif;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      --mono: ui-monospace, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace;
    }
    * { box-sizing: border-box; }
    html, body { overflow-x: hidden; }
    body { margin: 0; background: var(--paper); color: var(--ink); font-family: var(--serif); font-size: 17px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
    .wrap { width: 100%; max-width: 100%; margin: 0 auto; padding: 0 clamp(14px, 2.2vw, 32px); }
    .topbar-inner > *, .hero > *, .summary-head > * { min-width: 0; max-width: 100%; }
    .meta, .brand, .sub, .summary-verdict { overflow-wrap: anywhere; }

    .topbar { border-bottom: 1px solid var(--line-2); padding: 13px 0; }
    .topbar-inner { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    .brand { font-family: var(--serif); font-size: 20px; font-weight: 600; letter-spacing: -0.015em; }
    .brand em { font-style: normal; color: var(--accent); }
    .meta { font-family: var(--mono); font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }

    .hero { padding: clamp(18px, 2.4vw, 28px) 0 14px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
    .kicker { font-family: var(--mono); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); margin: 0 0 7px; }
    h1 { font-family: var(--serif); font-size: clamp(1.75rem, 3.2vw, 2.7rem); font-weight: 500; line-height: 1.08; letter-spacing: -0.02em; margin: 0 0 8px; }
    h1 em { font-style: normal; color: var(--accent); }
    .sub { font-family: var(--sans); font-size: 14.5px; color: var(--ink-2); margin: 0; max-width: 84ch; }

    .gate-badge { font-family: var(--mono); font-size: 12.5px; font-weight: 500; padding: 8px 14px; border-radius: 5px; border: 1px solid; white-space: nowrap; }
    .gate-badge.fail { background: var(--accent-wash); color: var(--accent); border-color: var(--accent-line); }
    .gate-badge.pass { background: var(--good-wash); color: var(--good); border-color: rgba(79,106,8,0.35); }

    .story-bar {
      background: var(--accent-fill); border: 1px solid var(--accent-line); border-left: 3px solid var(--accent);
      border-radius: 0 5px 5px 0; padding: 13px 16px; margin: 8px 0 16px;
      display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
    }
    .story-acts { display: flex; gap: 8px; flex-wrap: wrap; }
    .act-btn {
      font-family: var(--mono); font-size: 11.5px; padding: 7px 12px; border-radius: 4px;
      border: 1px solid var(--line-2); background: var(--paper); color: var(--ink); cursor: pointer; transition: all 0.12s;
    }
    .act-btn:hover { border-color: var(--accent); color: var(--accent); }
    .act-btn.active { background: var(--accent); border-color: var(--accent); color: var(--paper); font-weight: 500; }
    .story-blurb { font-family: var(--sans); font-size: 13.5px; color: var(--ink); flex: 1; min-width: 260px; margin: 0; }

    .kpis { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0 20px; margin: 12px 0 16px; }
    @media (max-width: 1020px) { .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px 16px; } }
    @media (max-width: 540px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 12px; } }
    .kpi { border-top: 2px solid var(--ink); padding: 10px 0 12px; }
    .kpi.alert { border-top-color: var(--accent); }
    .kpi.good { border-top-color: var(--good); }
    .kpi .k { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
    .kpi .v { font-family: var(--serif); font-size: clamp(1.7rem, 2.4vw, 2.15rem); font-weight: 600; line-height: 1.1; margin: 4px 0 3px; }
    .kpi.alert .v { color: var(--accent); }
    .kpi.good .v { color: var(--good); }
    .kpi .n { font-family: var(--mono); font-size: 11px; color: var(--muted); }

    .summary-card { background: var(--paper-2); border: 1px solid var(--line-2); border-left: 3px solid var(--ink); border-radius: 0 5px 5px 0; padding: 12px 16px; margin: 0 0 14px; font-family: var(--sans); }
    .summary-card.fail { border-left-color: var(--accent); background: #faf5ea; }
    .summary-card.pass { border-left-color: var(--good); background: #f6f7ec; }
    .summary-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 8px; }
    .summary-title { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
    .summary-verdict { font-size: 14px; color: var(--ink); margin: 0; }
    .summary-rows { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 20px; padding-top: 8px; border-top: 1px solid var(--line); }
    .chip-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .chip-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); margin-right: 2px; }
    .qchip { font-family: var(--mono); font-size: 11px; padding: 3.5px 9px; border-radius: 999px; border: 1px solid var(--line-2); background: var(--paper); color: var(--ink-2); cursor: pointer; }
    .qchip:hover { border-color: var(--ink); color: var(--ink); }
    .qchip.active { border-color: var(--accent); background: var(--accent); color: var(--paper); font-weight: 500; }
    .clear-btn { font-family: var(--mono); font-size: 11px; background: transparent; border: 0; color: var(--accent); cursor: pointer; padding: 3px 6px; text-decoration: underline; margin-left: auto; }

    .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin: 0 0 14px; padding: 11px 14px; background: var(--paper-2); border: 1px solid var(--line-2); border-radius: 5px; }
    .tabs { display: flex; gap: 6px; flex-wrap: wrap; }
    .tab { font-family: var(--mono); font-size: 11.5px; padding: 5px 10px; border-radius: 999px; border: 1px solid var(--line-2); background: var(--paper); color: var(--ink-2); cursor: pointer; }
    .tab.active { border-color: var(--accent); background: var(--accent-wash); color: var(--accent); font-weight: 500; }
    .search { height: 36px; width: 290px; max-width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px; padding: 0 11px; font-family: var(--sans); font-size: 13.5px; color: var(--ink); }
    .search:focus { outline: 2px solid var(--accent-line); border-color: var(--accent); }

    .btn { height: 36px; font-family: var(--mono); font-size: 12px; padding: 0 13px; border-radius: 4px; border: 1px solid var(--accent); background: var(--accent); color: var(--paper); cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; white-space: nowrap; text-decoration: none; }
    .btn:hover { opacity: 0.9; }
    .btn.ghost { background: var(--paper); color: var(--ink); border-color: var(--line-2); }
    .btn.ghost:hover { border-color: var(--ink); }
    .btn.sm { height: 30px; padding: 0 10px; font-size: 11px; }

    .tbl-wrap { border: 1px solid var(--line-2); border-radius: 5px; background: var(--paper); overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-family: var(--sans); font-size: 13.5px; }
    th, td { text-align: left; padding: 11px 13px; border-bottom: 1px solid var(--line); vertical-align: top; }
    th { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); background: var(--paper-2); font-weight: 500; }
    tr:last-child td { border-bottom: 0; }
    tr:hover td { background: rgba(242, 240, 229, 0.42); }
    code { font-family: var(--mono); font-size: 11.5px; background: var(--paper-2); border: 1px solid var(--line); padding: 1px 5px; border-radius: 3px; color: var(--ink); word-break: break-word; }

    .rule-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .rule-link { display: inline-flex; align-items: center; gap: 4px; text-decoration: none; color: inherit; }
    .rule-link:hover code { border-color: var(--accent); color: var(--accent); background: var(--accent-wash); }
    .ext-ico { font-family: var(--mono); font-size: 11px; color: var(--muted); }
    .rule-link:hover .ext-ico { color: var(--accent); }
    .kind-tag { font-family: var(--mono); font-size: 10px; color: var(--muted); padding: 1px 6px; border-radius: 3px; background: var(--paper-2); border: 1px solid var(--line); white-space: nowrap; }

    .pill { display: inline-flex; align-items: center; font-family: var(--mono); font-size: 10.5px; font-weight: 500; padding: 2.5px 8px; border-radius: 999px; white-space: nowrap; }
    .pill.regressed, .pill.critical { background: var(--accent); color: var(--paper); }
    .pill.expired, .pill.high { background: var(--accent-wash); color: var(--accent); }
    .pill.new, .pill.medium { background: var(--warn-wash); color: var(--warn); }
    .pill.open, .pill.low, .pill.unknown { background: var(--paper-2); color: var(--ink-2); }
    .pill.suppressed, .pill.fixed { background: var(--good-wash); color: var(--good); }

    .note { font-size: 12.5px; color: var(--ink-2); margin-top: 3px; }
    .fp { font-family: var(--mono); font-size: 11px; color: var(--muted); }

    .split-code { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 22px; }
    @media (max-width: 960px) { .split-code { grid-template-columns: 1fr; } }
    .code-box { background: var(--paper-2); border: 1px solid var(--line-2); border-radius: 5px; padding: 12px 14px; }
    .code-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; font-family: var(--mono); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--accent); }
    .code-box pre { margin: 0; background: var(--paper); border: 1px solid var(--line); border-radius: 4px; padding: 10px 12px; font-family: var(--mono); font-size: 11.5px; line-height: 1.5; max-height: 290px; overflow: auto; color: var(--ink); }

    .cards-view { display: none; flex-direction: column; gap: 10px; }
    .fcard { background: var(--paper); border: 1px solid var(--line-2); border-left: 3px solid var(--ink); border-radius: 5px; padding: 13px 14px; font-family: var(--sans); }
    .fcard.blocking { border-left-color: var(--accent); }
    .fcard.suppressed { border-left-color: var(--good); }
    .fcard-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    .fcard-badges { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
    .fcard-rule { font-weight: 600; font-size: 14px; margin-bottom: 3px; }
    .fcard-meta { font-size: 12.5px; color: var(--ink-2); margin: 5px 0; }
    .fcard-note { font-size: 12.5px; color: var(--ink-2); padding-top: 7px; margin-top: 7px; border-top: 1px solid var(--line); }

    @media (max-width: 960px) {
      .search { width: 100%; }
      .desktop-tbl { display: none; }
      .cards-view { display: flex; }
      .hero { align-items: flex-start; }
      .gate-badge { width: 100%; text-align: center; }
    }

    .pselect { position: relative; width: 100%; }
    .select-trigger {
      width: 100%; height: 38px; display: inline-flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px;
      padding: 0 10px 0 11px; font-family: var(--sans); font-size: 13.5px; color: var(--ink); text-align: left; cursor: pointer;
    }
    .select-trigger[data-state='open'] { border-color: var(--accent); }
    .select-trigger > .st-val { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 0; }
    .select-chevron { display: inline-flex; flex-shrink: 0; color: var(--muted); transition: transform 0.12s; }
    .select-trigger[data-state='open'] .select-chevron { transform: rotate(180deg); color: var(--accent); }
    .pselect-menu {
      display: none; position: absolute; left: 0; right: 0; top: calc(100% + 4px); max-height: 260px; overflow-y: auto; z-index: 160;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 6px;
      box-shadow: 0 14px 30px -6px rgba(16, 15, 15, 0.18), 0 4px 10px -2px rgba(16, 15, 15, 0.08); padding: 4px;
    }
    .pselect-menu.open { display: block; }
    .menu-item { width: 100%; border: 0; background: transparent; display: flex; align-items: flex-start; gap: 10px; min-height: 38px; padding: 8px 10px 8px 8px; border-radius: 4px; font-family: var(--sans); font-size: 13px; color: var(--ink); text-align: left; cursor: pointer; }
    .menu-item:hover, .menu-item.hl { background: var(--accent-wash); }
    .menu-item[aria-selected='true'] { color: var(--accent); font-weight: 500; }
    .menu-check { width: 14px; height: 18px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; color: var(--accent); }
    .menu-check svg { opacity: 0; }
    .menu-item[aria-selected='true'] .menu-check svg { opacity: 1; }
    .menu-txt { display: block; min-width: 0; }
    .menu-lbl { display: block; }
    .menu-hint { display: block; font-size: 11px; color: var(--muted); margin-top: 2px; }

    .modal-bg { display: none; position: fixed; inset: 0; background: rgba(16,15,15,0.42); z-index: 100; align-items: center; justify-content: center; padding: 14px; overflow-y: auto; }
    .modal-bg.open { display: flex; }
    .modal { width: 540px; max-width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-top: 3px solid var(--accent); border-radius: 6px; padding: clamp(16px, 2.5vw, 22px); box-shadow: 0 18px 40px -10px rgba(16,15,15,0.25); }
    .modal h3 { font-family: var(--serif); font-size: 1.38rem; font-weight: 600; margin: 0 0 4px; }
    .modal .m-sub { font-family: var(--mono); font-size: 11.5px; color: var(--muted); margin: 0 0 14px; }
    .m-field { margin-bottom: 12px; }
    .m-field label { display: block; font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); margin-bottom: 4px; }
    .m-field input[type='text'], .m-field input[type='date'], .m-field textarea { width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px; padding: 8px 10px; font-family: var(--sans); font-size: 13.5px; color: var(--ink); }
    .m-field input[type='text'], .m-field input[type='date'] { height: 38px; padding: 0 10px; }
    .m-field textarea { min-height: 70px; resize: vertical; }
    .m-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
    .m-err { color: var(--accent); font-family: var(--sans); font-size: 12.5px; margin-top: 6px; display: none; }
    footer { margin: 36px 0 24px; border-top: 1px solid var(--line-2); padding-top: 14px; font-family: var(--mono); font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
    @page { size: A4 landscape; margin: 0; }
    @media print {
      html, body { background: #fffcf0 !important; color: #100f0f !important; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; overflow: visible !important; font-size: 14px !important; }
      .wrap { padding: 0 12mm !important; }
      main.wrap { padding-top: 6mm !important; padding-bottom: 10mm !important; }
      .kpis { grid-template-columns: repeat(6, minmax(0, 1fr)) !important; break-inside: avoid; }
      .summary-card, .code-box { break-inside: avoid; }
      .toolbar, .story-bar, .clear-btn, .modal-bg, .cards-view, #reset-btn, #md-btn, #pdf-btn, #dl-vex, .topbar a.btn { display: none !important; }
      .desktop-tbl { display: block !important; overflow: visible !important; }
      table { font-size: 11.5px !important; }
      th:last-child, td:last-child { display: none !important; }
      thead { display: table-header-group; }
      tr { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <div class="brand">vex<em>gate</em> · Live Interactive Demo</div>
      <div class="meta">
        <span>Zero-install · zero-egress sandbox</span>
        <button id="md-btn" class="btn ghost sm" type="button">Download Markdown (.md)</button>
        <button id="pdf-btn" class="btn ghost sm" type="button">Save PDF</button>
        <button id="reset-btn" class="btn ghost sm" type="button">Reset Demo</button>
        <a class="btn sm" href="https://github.com/systemsinproduction/vexgate" target="_blank" rel="noopener noreferrer">GitHub Repo →</a>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="hero">
      <div>
        <p class="kicker">Interactive 3-Day Walkthrough · Trivy + Semgrep + OpenVEX v0.2.0</p>
        <h1>Rescans never overwrite <em>human decisions</em>.</h1>
        <p class="sub">
          Click <b>Day 1</b>, <b>Day 5</b>, and <b>Day 14</b> below—or hit <b>Decide</b> on any row to watch
          the CI gate, <code>.vexgate/decisions.yaml</code>, and OpenVEX JSON update live in your browser.
        </p>
      </div>
      <div id="gate-badge" class="gate-badge"></div>
    </section>

    <div class="story-bar">
      <div class="story-acts" id="story-acts">
        <button type="button" class="act-btn" data-act="day1">Day 1 · Initial Scan</button>
        <button type="button" class="act-btn" data-act="day5">Day 5 · Reviewed &amp; Fixed</button>
        <button type="button" class="act-btn active" data-act="day14">Day 14 · Regression Caught</button>
      </div>
      <p id="story-blurb" class="story-blurb"></p>
    </div>

    <div id="kpis" class="kpis"></div>
    <section id="summary" class="summary-card"></section>

    <div class="toolbar">
      <div id="tabs" class="tabs"></div>
      <input id="search" class="search" placeholder="Filter CVE, GHSA, package, file, ID…" />
    </div>

    <div class="tbl-wrap desktop-tbl">
      <table>
        <thead>
          <tr><th>Outcome</th><th>Severity</th><th>Advisory / Rule</th><th>File &amp; Package</th><th>Decision &amp; Context</th><th>Decision</th></tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div id="cards" class="cards-view"></div>

    <div class="split-code">
      <div class="code-box">
        <div class="code-head">
          <span>Live .vexgate/decisions.yaml (Committed to Git)</span>
          <span style="color:var(--muted)">updates when you set a decision above</span>
        </div>
        <pre id="yaml-preview"></pre>
      </div>
      <div class="code-box">
        <div class="code-head">
          <span>Auto-Generated OpenVEX v0.2.0 (vex.json)</span>
          <button id="dl-vex" class="btn ghost sm" type="button">Download vex.json</button>
        </div>
        <pre id="vex-preview"></pre>
      </div>
    </div>

    <footer>
      <span>vexgate v__VERSION__ · Apache-2.0 · Run locally: <code>pip install vexgate &amp;&amp; vexgate demo</code></span>
      <span id="asof-meta"></span>
    </footer>
  </main>

  <div id="modal-bg" class="modal-bg">
    <div class="modal" id="modal-box">
      <h3 id="m-title">Set Decision</h3>
      <p id="m-sub" class="m-sub"></p>
      <div class="m-field"><label>Decision Status</label><input type="hidden" id="m-status" value="not_affected" /><div class="pselect" data-select="m-status"></div></div>
      <div class="m-field" id="m-just-wrap"><label>Why isn't this repo affected? (OpenVEX reason)</label><input type="hidden" id="m-just" value="vulnerable_code_not_in_execute_path" /><div class="pselect" data-select="m-just"></div></div>
      <div class="m-field" id="m-exp-wrap" style="display:none"><label>Review Deadline (YYYY-MM-DD · required)</label><input id="m-exp" type="date" /></div>
      <div class="m-field"><label>Reason (Saved to .vexgate/decisions.yaml)</label><textarea id="m-reason"></textarea></div>
      <div class="m-field"><label>Owner (optional)</label><input id="m-owner" type="text" placeholder="@handle or team" /></div>
      <div id="m-err" class="m-err"></div>
      <div class="m-actions">
        <button id="m-del" class="btn ghost" style="margin-right:auto;display:none" type="button">Remove</button>
        <button id="m-cancel" class="btn ghost" type="button">Cancel</button>
        <button id="m-save" class="btn" type="button">Save Decision (Live)</button>
      </div>
    </div>
  </div>

  <script>
    const DATA = __DATA_JS__;
    const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
    const OUT_ORD = { REGRESSED: 0, EXPIRED: 1, NEW: 2, OPEN: 3, SUPPRESSED: 4 };
    const JUST_HINTS = {
      component_not_present: 'Vulnerable component is not included in the built artifact',
      vulnerable_code_not_present: 'Affected file/function is stripped or not compiled in',
      vulnerable_code_not_in_execute_path: 'Code exists in dependency (e.g. build-only) but never runs in production',
      vulnerable_code_cannot_be_controlled_by_adversary: 'Untrusted input cannot reach the vulnerable parameter',
      inline_mitigations_already_exist: 'App wrapper, WAF, or config blocks exploitation',
    };
    const SELECT_CONFIGS = {
      'm-status': [
        { value: 'not_affected', label: 'not_affected', hint: 'Does not affect us — stays silent on future scans (OpenVEX)' },
        { value: 'accepted_risk', label: 'accepted_risk', hint: 'Accept temporarily — deadline required, blocks CI when past due' },
        { value: 'under_investigation', label: 'under_investigation', hint: 'Still checking — deadline required, blocks CI when past due' },
        { value: 'fixed', label: 'fixed', hint: 'Marked resolved — blocks build as REGRESSED if scanner still sees it' },
      ],
      'm-just': DATA.justifications.map(j => ({ value: j, label: j, hint: JUST_HINTS[j] || '' })),
    };
    const CHEVRON_SVG = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>`;
    const CHECK_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>`;

    let currentActKey = 'day14';
    let decisionsMap = {};
    let REPORT = null;
    let activeTab = 'ALL';
    let activeSeverity = '';
    let activePackage = '';
    let modalItem = null;

    function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c])); }
    function safeHttpUrl(raw) { const u = String(raw || '').trim(); return /^https?:\\/\\//i.test(u) ? u : ''; }
    function yamlQuote(s) { return String(s || '').replace(/[\\r\\n]+/g, ' ').replace(/\\\\/g, '\\\\\\\\').replace(/"/g, '\\\\"'); }
    function plusDaysIso(baseIso, days) {
      const dt = new Date(baseIso + 'T00:00:00Z');
      dt.setUTCDate(dt.getUTCDate() + days);
      return dt.toISOString().slice(0, 10);
    }
    function advisoryMeta(ruleId, helpUri, category) {
      const id = String(ruleId || '').trim();
      let url = safeHttpUrl(helpUri);
      let kind = category === 'sast' ? 'SAST Rule' : 'Code Rule';
      if (/^CVE-\\d{4}-\\d+$/i.test(id)) { kind = 'CVE'; if (!url) url = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id.toUpperCase())}`; }
      else if (/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(id)) { kind = 'GitHub Advisory'; if (!url) url = `https://github.com/advisories/${encodeURIComponent(id)}`; }
      else if (/^(AVD-)?DS-\\d+$/i.test(id)) { kind = 'Dockerfile Check'; if (!url) url = `https://avd.aquasec.com/misconfig/${encodeURIComponent(id.replace(/^AVD-/i,'').toLowerCase())}`; }
      return { url, kind };
    }
    function renderRuleBadge(ruleId, helpUri, category) {
      const { url, kind } = advisoryMeta(ruleId, helpUri, category);
      const idHtml = url ? `<a class="rule-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open official advisory"><code>${esc(ruleId)}</code><span class="ext-ico" aria-hidden="true">↗</span></a>` : `<code>${esc(ruleId)}</code>`;
      return `<div class="rule-head">${idHtml}<span class="kind-tag">${esc(kind)}</span></div>`;
    }

    function closeAllSelects(ex=null) {
      document.querySelectorAll('.pselect').forEach(w => {
        if (ex && w.dataset.select === ex) return;
        w.querySelector('.select-trigger').dataset.state = 'closed';
        w.querySelector('.pselect-menu').classList.remove('open');
      });
    }
    function setSelectValue(id, val) {
      const h = document.getElementById(id), opts = SELECT_CONFIGS[id] || [];
      const f = opts.find(o => o.value === String(val)) || opts[0];
      if (!f || !h) return;
      h.value = f.value;
      const w = document.querySelector(`.pselect[data-select="${id}"]`);
      w.querySelector('.st-val').textContent = f.label;
      w.querySelectorAll('.menu-item').forEach(el => el.setAttribute('aria-selected', el.dataset.value === f.value ? 'true' : 'false'));
      if (id === 'm-status') syncModalFields();
    }
    function initSelects() {
      Object.entries(SELECT_CONFIGS).forEach(([id, opts]) => {
        const w = document.querySelector(`.pselect[data-select="${id}"]`);
        const h = document.getElementById(id);
        const cur = opts.find(o => o.value === h.value) || opts[0];
        w.innerHTML = `<button type="button" class="select-trigger" data-state="closed"><span class="st-val">${esc(cur.label)}</span><span class="select-chevron">${CHEVRON_SVG}</span></button><div class="pselect-menu">${opts.map(o => `<button type="button" class="menu-item" data-value="${esc(o.value)}" aria-selected="${o.value===cur.value?'true':'false'}"><span class="menu-check">${CHECK_SVG}</span><span class="menu-txt"><span class="menu-lbl">${esc(o.label)}</span>${o.hint?`<span class="menu-hint">${esc(o.hint)}</span>`:''}</span></button>`).join('')}</div>`;
        const tr = w.querySelector('.select-trigger'), mn = w.querySelector('.pselect-menu');
        tr.onclick = e => { e.stopPropagation(); const open = mn.classList.contains('open'); closeAllSelects(id); tr.dataset.state = open ? 'closed' : 'open'; mn.classList.toggle('open', !open); };
        w.querySelectorAll('.menu-item').forEach(it => it.onclick = e => { e.stopPropagation(); setSelectValue(id, it.dataset.value); closeAllSelects(); });
      });
      document.addEventListener('click', () => closeAllSelects());
      document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
          if (document.querySelector('.pselect-menu.open')) closeAllSelects();
          else closeModal();
        }
      });
    }

    function decidedAfterFixed(decidedAt, fixedAt) {
      if (!decidedAt || !fixedAt) return false;
      return new Date(decidedAt) > new Date(fixedAt);
    }

    function evaluateClient() {
      const act = DATA.acts[currentActKey];
      const known = (act.state && act.state.findings) || {};
      const today = act.as_of;
      const seen = new Set();
      const items = [];
      for (const f of act.findings) {
        const key = f.track_id || f.fingerprint;
        seen.add(key);
        const dec = decisionsMap[f.fingerprint] || null;
        const prev = known[key] || null;
        const wasFixed = prev && (prev.status === 'fixed' || prev.status === 'regressed');
        const markedFixed = dec && dec.status === 'fixed';
        if (wasFixed || markedFixed) {
          const canSuppress = dec && dec.status !== 'fixed' && (dec.allow_regression || decidedAfterFixed(dec.decided_at, prev && prev.fixed_at));
          if (!canSuppress) {
            items.push({ finding: f, outcome: 'REGRESSED', blocking: true, decision: dec, note: `Previously resolved (${(prev&&prev.fixed_at)||'earlier'}) and reappeared in this scan.` });
            continue;
          }
        }
        if (dec && dec.status !== 'fixed') {
          if (dec.expires_on && dec.expires_on < today) {
            const days = Math.round((new Date(today + 'T00:00:00Z') - new Date(dec.expires_on + 'T00:00:00Z')) / 86400000);
            items.push({ finding: f, outcome: 'EXPIRED', blocking: true, decision: dec, note: `Decision (${dec.status}) expired on ${dec.expires_on} (${days}d overdue).` });
          } else {
            const j = dec.justification ? ` [${dec.justification}]` : '';
            const ex = dec.expires_on ? ` until ${dec.expires_on}` : '';
            items.push({ finding: f, outcome: 'SUPPRESSED', blocking: false, decision: dec, note: `${dec.status}${j}${ex}: ${dec.reason}` });
          }
          continue;
        }
        const blk = (SEV_RANK[f.severity] || 0) >= 3 || f.severity === 'UNKNOWN';
        if (!prev) items.push({ finding: f, outcome: 'NEW', blocking: blk, decision: null, note: blk ? 'New finding — needs a decision.' : 'New finding below HIGH.' });
        else items.push({ finding: f, outcome: 'OPEN', blocking: blk, decision: null, note: 'Still open — needs a decision.' });
      }
      items.sort((a,b) => (OUT_ORD[a.outcome]-OUT_ORD[b.outcome]) || ((b.blocking?1:0)-(a.blocking?1:0)) || ((SEV_RANK[b.finding.severity]||0)-(SEV_RANK[a.finding.severity]||0)));
      const fixed = Object.entries(known).filter(([k, r]) => r.status === 'active' && !seen.has(k)).map(([, r]) => r);
      const counts = { REGRESSED:0, EXPIRED:0, NEW:0, OPEN:0, SUPPRESSED:0, FIXED:fixed.length, BLOCKING:0 };
      for (const it of items) { counts[it.outcome]++; if (it.blocking) counts.BLOCKING++; }
      REPORT = { passed: counts.BLOCKING === 0, counts, items, fixed_items: fixed, as_of: today };
    }

    function buildYaml() {
      const list = Object.values(decisionsMap).sort((a,b) => a.fingerprint.localeCompare(b.fingerprint));
      if (!list.length) return '# .vexgate/decisions.yaml\\nschema_version: 1\\ndecisions: []  # Click Decide on any finding above!';
      let out = '# .vexgate/decisions.yaml (commit to Git)\\nschema_version: 1\\ndecisions:\\n';
      for (const d of list) {
        out += `  - fingerprint: ${d.fingerprint}\\n    status: ${d.status}\\n    rule_id: ${d.rule_id}\\n    target: ${d.target}\\n`;
        if (d.package) out += `    package: ${d.package}\\n`;
        if (d.justification) out += `    justification: ${d.justification}\\n`;
        if (d.expires_on) out += `    expires_on: "${yamlQuote(d.expires_on)}"\\n`;
        out += `    reason: "${yamlQuote(d.reason)}"\\n`;
        if (d.owner) out += `    owner: "${yamlQuote(d.owner)}"\\n`;
        if (d.decided_at) out += `    decided_at: "${yamlQuote(d.decided_at)}"\\n`;
      }
      return out;
    }

    function buildVex() {
      const act = DATA.acts[currentActKey];
      const byFp = Object.fromEntries(act.findings.map(f => [f.fingerprint, f]));
      const nowTs = `${REPORT.as_of}T12:00:00Z`;
      const stmts = Object.values(decisionsMap)
        .filter(d => /^(CVE-|GHSA-)/i.test(d.rule_id || ''))
        .sort((a,b) => a.fingerprint.localeCompare(b.fingerprint))
        .map(d => {
          const f = byFp[d.fingerprint] || {};
          const prod = f.purl ? [{ '@id': f.purl }] : [{ '@id': 'pkg:generic/demo-api-service' }];
          const ts = d.decided_at && d.decided_at.includes('T') ? d.decided_at : nowTs;
          if (d.status === 'not_affected') return { vulnerability: { name: d.rule_id }, products: prod, status: 'not_affected', ...(d.justification ? { justification: d.justification } : {}), impact_statement: d.reason, timestamp: ts };
          if (d.status === 'accepted_risk') return { vulnerability: { name: d.rule_id }, products: prod, status: 'affected', action_statement: `Risk accepted (review due ${d.expires_on}): ${d.reason}`, action_statement_timestamp: ts, timestamp: ts };
          return { vulnerability: { name: d.rule_id }, products: prod, status: d.status, status_notes: d.reason, timestamp: ts };
        });
      return {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': `urn:uuid:00000000-0000-4000-8000-${REPORT.as_of.replace(/-/g, '')}0001`,
        author: 'security@example.com',
        timestamp: nowTs,
        version: 1,
        tooling: `vexgate/${DATA.version}`,
        statements: stmts,
      };
    }

    function loadAct(key) {
      currentActKey = key;
      activeTab = 'ALL';
      activeSeverity = '';
      activePackage = '';
      decisionsMap = {};
      for (const d of DATA.acts[key].initial_decisions) decisionsMap[d.fingerprint] = { ...d };
      document.querySelectorAll('.act-btn').forEach(b => b.classList.toggle('active', b.dataset.act === key));
      document.getElementById('story-blurb').textContent = DATA.acts[key].blurb;
      recomputeAndRender();
    }

    function renderSummary() {
      const items = REPORT.items || [];
      const c = REPORT.counts;
      const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      const pkgMap = new Map();
      for (const it of items) {
        const s = it.finding.severity;
        if (s in sevCounts) sevCounts[s]++;
        const k = it.finding.package || it.finding.location || 'unknown';
        pkgMap.set(k, (pkgMap.get(k) || 0) + 1);
      }
      const topPkgs = [...pkgMap.entries()].sort((a,b) => b[1]-a[1] || a[0].localeCompare(b[0]));
      const verdict = REPORT.passed
        ? `<strong>CI passes cleanly.</strong> 0 blocking findings across <strong>${items.length}</strong> alerts (${c.SUPPRESSED} approved in Git, ${c.FIXED} fixed since baseline).`
        : `<strong>CI is blocked by ${c.BLOCKING} finding${c.BLOCKING===1?'':'s'}</strong> (${c.REGRESSED} regressed, ${c.EXPIRED} expired, ${c.NEW} new). Click any chip below to filter or hit <b>Decide</b> on a row.`;
      const sevChips = ['CRITICAL','HIGH','MEDIUM','LOW'].filter(s => sevCounts[s]>0).map(s => `<button type="button" class="qchip ${activeSeverity===s?'active':''}" data-sev="${s}">${s} (${sevCounts[s]})</button>`).join('');
      const pkgChips = topPkgs.slice(0, 6).map(([n,cnt]) => `<button type="button" class="qchip ${activePackage===n?'active':''}" data-pkg="${esc(n)}">${esc(n)} (${cnt})</button>`).join('');
      const hasF = activeTab !== 'ALL' || activeSeverity || activePackage || (document.getElementById('search').value||'').trim();
      const card = document.getElementById('summary');
      card.className = 'summary-card ' + (REPORT.passed ? 'pass' : 'fail');
      card.innerHTML = `<div class="summary-head"><p class="summary-verdict">${verdict}</p><span class="summary-title">At-a-Glance Summary</span></div><div class="summary-rows"><div class="chip-group"><span class="chip-lbl">Severity</span>${sevChips}</div><div class="chip-group"><span class="chip-lbl">Packages / Files</span>${pkgChips}</div>${hasF?'<button type="button" class="clear-btn" data-action="clear-filters">Clear filters ×</button>':''}</div>`;
    }

    function recomputeAndRender() {
      evaluateClient();
      const c = REPORT.counts;
      const gb = document.getElementById('gate-badge');
      gb.className = 'gate-badge ' + (REPORT.passed ? 'pass' : 'fail');
      gb.textContent = REPORT.passed ? 'GATE PASSED · 0 BLOCKING' : `GATE BLOCKED · ${c.BLOCKING} BLOCKING`;
      document.getElementById('asof-meta').textContent = `Simulated CI date: ${REPORT.as_of} (UTC)`;
      document.getElementById('kpis').innerHTML = `
        <div class="kpi ${c.REGRESSED?'alert':''}"><div class="k">Regressed</div><div class="v">${c.REGRESSED}</div><div class="n">Fixed earlier, came back</div></div>
        <div class="kpi ${c.EXPIRED?'alert':''}"><div class="k">Expired</div><div class="v">${c.EXPIRED}</div><div class="n">Review deadline past due</div></div>
        <div class="kpi ${c.NEW?'alert':''}"><div class="k">New</div><div class="v">${c.NEW}</div><div class="n">First time seen in scan</div></div>
        <div class="kpi"><div class="k">Open</div><div class="v">${c.OPEN}</div><div class="n">Still needs a decision</div></div>
        <div class="kpi good"><div class="k">Fixed</div><div class="v">${c.FIXED}</div><div class="n">Resolved since baseline</div></div>
        <div class="kpi good"><div class="k">Suppressed</div><div class="v">${c.SUPPRESSED}</div><div class="n">Approved in Git (VEX)</div></div>
      `;
      renderSummary();
      const tabs = [['ALL',`All (${REPORT.items.length})`],['BLOCKING',`Blocking (${c.BLOCKING})`],['REGRESSED',`Regressed (${c.REGRESSED})`],['EXPIRED',`Expired (${c.EXPIRED})`],['NEW',`New (${c.NEW})`],['OPEN',`Open (${c.OPEN})`],['SUPPRESSED',`Suppressed (${c.SUPPRESSED})`]];
      document.getElementById('tabs').innerHTML = tabs.map(([k,l]) => `<button type="button" class="tab ${activeTab===k?'active':''}" data-tab="${k}">${l}</button>`).join('');
      renderTable();
      document.getElementById('yaml-preview').textContent = buildYaml();
      document.getElementById('vex-preview').textContent = JSON.stringify(buildVex(), null, 2);
    }

    function renderTable() {
      const q = (document.getElementById('search').value || '').toLowerCase().trim();
      let rows = REPORT.items;
      if (activeTab === 'BLOCKING') rows = rows.filter(x => x.blocking);
      else if (activeTab !== 'ALL') rows = rows.filter(x => x.outcome === activeTab);
      if (activeSeverity) rows = rows.filter(x => x.finding.severity === activeSeverity);
      if (activePackage) rows = rows.filter(x => (x.finding.package || x.finding.location || 'unknown') === activePackage);
      if (q) rows = rows.filter(x => `${x.finding.rule_id} ${x.finding.title} ${x.finding.location} ${x.finding.package} ${x.finding.fingerprint} ${x.outcome} ${x.note}`.toLowerCase().includes(q));
      if (!rows.length) {
        document.getElementById('rows').innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:22px;font-family:var(--mono);font-size:12px">No findings match this filter.</td></tr>`;
        document.getElementById('cards').innerHTML = `<div class="fcard" style="text-align:center;color:var(--muted);font-family:var(--mono);font-size:12px">No findings match this filter.</div>`;
        return;
      }
      document.getElementById('rows').innerHTML = rows.map(it => {
        const f = it.finding;
        const pkg = f.package ? `<div class="note">pkg: <code>${esc(f.package)}</code>${f.installed_version?` @ ${esc(f.installed_version)}`:''}${f.fixed_version?` → fix: <b>${esc(f.fixed_version)}</b>`:''}</div>` : '';
        return `<tr>
          <td><span class="pill ${it.outcome.toLowerCase()}">${it.outcome}</span>${it.blocking?'<div class="fp" style="color:var(--accent);margin-top:3px">blocks CI</div>':''}</td>
          <td><span class="pill ${f.severity.toLowerCase()}">${f.severity}</span><div class="fp" style="margin-top:3px">${esc(f.scanner)}</div></td>
          <td>${renderRuleBadge(f.rule_id, f.help_uri, f.category)}<div class="note">${esc(f.title)}</div><div class="fp">${esc(f.fingerprint)}</div></td>
          <td><code>${esc(f.location)}</code>${pkg}</td>
          <td><div>${esc(it.note)}</div></td>
          <td><button type="button" class="btn ghost sm" data-decide-fp="${esc(f.fingerprint)}">${it.decision?'Edit decision':'Decide'}</button></td>
        </tr>`;
      }).join('');
      document.getElementById('cards').innerHTML = rows.map(it => {
        const f = it.finding;
        const cls = it.blocking ? 'blocking' : (it.outcome==='SUPPRESSED' ? 'suppressed' : '');
        return `<div class="fcard ${cls}">
          <div class="fcard-top"><div class="fcard-badges"><span class="pill ${it.outcome.toLowerCase()}">${it.outcome}</span><span class="pill ${f.severity.toLowerCase()}">${f.severity}</span><span class="fp">${esc(f.scanner)}</span></div><button type="button" class="btn ghost sm" data-decide-fp="${esc(f.fingerprint)}">${it.decision?'Edit decision':'Decide'}</button></div>
          <div class="fcard-rule">${renderRuleBadge(f.rule_id, f.help_uri, f.category)}</div><div class="note">${esc(f.title)}</div>
          <div class="fcard-meta"><code>${esc(f.location)}</code>${f.package?` · pkg <code>${esc(f.package)}</code>`:''}</div>
          <div class="fcard-note">${esc(it.note)}</div>
        </div>`;
      }).join('');
    }

    // Same rule as the CLI: approving code needs a deadline, because other files can make it unsafe.
    function needsExpiry(st) {
      return st === 'accepted_risk' || st === 'under_investigation' || (st === 'not_affected' && !!modalItem && modalItem.finding.category === 'sast');
    }
    function syncModalFields() {
      const st = document.getElementById('m-status').value;
      document.getElementById('m-just-wrap').style.display = st === 'not_affected' ? '' : 'none';
      document.getElementById('m-exp-wrap').style.display = needsExpiry(st) ? '' : 'none';
    }
    function openModal(fp) {
      modalItem = REPORT.items.find(x => x.finding.fingerprint === fp);
      if (!modalItem) return;
      const f = modalItem.finding, d = modalItem.decision;
      document.getElementById('m-title').textContent = d ? `Edit decision · ${f.rule_id}` : `Set decision · ${f.rule_id}`;
      document.getElementById('m-sub').textContent = `${f.fingerprint} · ${f.location}${f.package?' ('+f.package+')':''}`;
      setSelectValue('m-status', d ? d.status : 'not_affected');
      setSelectValue('m-just', (d && d.justification) || 'vulnerable_code_not_in_execute_path');
      document.getElementById('m-exp').value = (d && d.expires_on && d.expires_on >= REPORT.as_of) ? d.expires_on : plusDaysIso(REPORT.as_of, 30);
      document.getElementById('m-reason').value = (d && d.reason) || '';
      document.getElementById('m-owner').value = (d && d.owner) || '@you';
      document.getElementById('m-del').style.display = d ? '' : 'none';
      document.getElementById('m-err').style.display = 'none';
      closeAllSelects(); syncModalFields();
      document.getElementById('modal-bg').classList.add('open');
    }
    function closeModal() { closeAllSelects(); document.getElementById('modal-bg').classList.remove('open'); modalItem = null; }
    function saveDecision() {
      const st = document.getElementById('m-status').value;
      const reason = document.getElementById('m-reason').value.trim();
      const exp = document.getElementById('m-exp').value;
      const err = document.getElementById('m-err');
      if (!reason) { err.textContent = 'Please enter a short reason for Git audit trail.'; err.style.display = 'block'; return; }
      if (needsExpiry(st) && !exp) { err.textContent = `${st} requires a review deadline date.`; err.style.display = 'block'; return; }
      decisionsMap[modalItem.finding.fingerprint] = {
        fingerprint: modalItem.finding.fingerprint, status: st, rule_id: modalItem.finding.rule_id,
        target: modalItem.finding.location, package: modalItem.finding.package || '',
        justification: st === 'not_affected' ? document.getElementById('m-just').value : '',
        expires_on: needsExpiry(st) ? exp : null,
        reason, owner: document.getElementById('m-owner').value.trim(), decided_at: `${REPORT.as_of}T16:00:00Z`,
      };
      closeModal(); recomputeAndRender();
    }
    function deleteDecision() { delete decisionsMap[modalItem.finding.fingerprint]; closeModal(); recomputeAndRender(); }
    function downloadVex() {
      const blob = new Blob([JSON.stringify(buildVex(), null, 2) + '\\n'], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = 'vex.json'; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function downloadMarkdown() {
      const BT = String.fromCharCode(96);
      const mdCell = s => String(s ?? '').replace(/[\\r\\n\\t]+/g, ' ').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\\|/g, '\\\\|').replace(/`/g, "'").trim();
      const code = s => BT + mdCell(s) + BT;
      const c = REPORT.counts;
      const lines = [
        `# vexgate Security Report — Demo (${REPORT.passed ? 'PASS' : 'FAIL (BLOCKED)'})`,
        '',
        '| Regressed | Expired | New | Open | Fixed | Suppressed | Blocking |',
        '|---:|---:|---:|---:|---:|---:|---:|',
        `| **${c.REGRESSED}** | **${c.EXPIRED}** | **${c.NEW}** | ${c.OPEN} | ${c.FIXED} | ${c.SUPPRESSED} | **${c.BLOCKING}** |`,
        '',
        '| Outcome | Severity | Advisory / Rule | File & Package | Fingerprint | Decision / Context |',
        '|---|---|---|---|---|---|',
        ...REPORT.items.map(it => `| **${mdCell(it.outcome)}** | ${mdCell(it.finding.severity)} | ${code(it.finding.rule_id)} | ${code(it.finding.location)}${it.finding.package ? ` (${code(it.finding.package)})` : ''} | ${code(it.finding.fingerprint)} | ${mdCell(it.note)} |`),
        '',
      ];
      const blob = new Blob([lines.join('\\n')], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = 'vexgate-demo-report.md'; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function bindEvents() {
      document.getElementById('md-btn').addEventListener('click', downloadMarkdown);
      document.getElementById('pdf-btn').addEventListener('click', () => window.print());
      document.getElementById('reset-btn').addEventListener('click', () => loadAct(currentActKey));
      document.getElementById('dl-vex').addEventListener('click', downloadVex);
      document.getElementById('search').addEventListener('input', () => { renderSummary(); renderTable(); });
      document.getElementById('story-acts').addEventListener('click', e => { const b = e.target.closest('[data-act]'); if (b) loadAct(b.dataset.act); });
      document.getElementById('tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) { activeTab = b.dataset.tab; recomputeAndRender(); } });
      document.getElementById('summary').addEventListener('click', e => {
        const s = e.target.closest('[data-sev]'); if (s) { activeSeverity = activeSeverity===s.dataset.sev?'':s.dataset.sev; recomputeAndRender(); return; }
        const p = e.target.closest('[data-pkg]'); if (p) { activePackage = activePackage===p.dataset.pkg?'':p.dataset.pkg; recomputeAndRender(); return; }
        if (e.target.closest('[data-action="clear-filters"]')) { activeTab='ALL'; activeSeverity=''; activePackage=''; document.getElementById('search').value=''; recomputeAndRender(); }
      });
      const onDec = e => { const b = e.target.closest('[data-decide-fp]'); if (b) openModal(b.dataset.decideFp); };
      document.getElementById('rows').addEventListener('click', onDec);
      document.getElementById('cards').addEventListener('click', onDec);
      document.getElementById('modal-bg').addEventListener('click', e => { if (e.target === e.currentTarget) closeModal(); });
      document.getElementById('modal-box').addEventListener('click', e => e.stopPropagation());
      document.getElementById('m-cancel').addEventListener('click', closeModal);
      document.getElementById('m-save').addEventListener('click', saveDecision);
      document.getElementById('m-del').addEventListener('click', deleteDecision);
    }

    initSelects();
    bindEvents();
    loadAct('day14');
  </script>
</body>
</html>
"""


def render_demo_html(data: dict) -> str:
    data_js = _safe_json_for_script(data)
    values = {"__DATA_JS__": data_js, "__VERSION__": data["version"]}
    return re.sub(r"__(?:DATA_JS|VERSION)__", lambda m: values[m.group(0)], _DEMO_TEMPLATE)


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "docs" / "index.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_demo_html(build_demo_payload()), encoding="utf-8")
    print(f"Wrote interactive browser demo -> {out} ({out.stat().st_size // 1024} KB)")
