"""Zero-egress warm-paper editorial Decision Desk UI & standalone offline HTML report renderer."""
from __future__ import annotations

import json
import re
from typing import Any

from vexgate import __version__
from vexgate.config import PolicyConfig
from vexgate.models import GateReport, OPENVEX_JUSTIFICATIONS


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> embedding (escapes <, >, &, U+2028, U+2029)."""
    raw = json.dumps(obj, ensure_ascii=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


_STATIC_META_CSP = (
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; '
    'font-src \'none\'; img-src data:; connect-src \'none\'; base-uri \'none\'; form-action \'none\'" />'
)


_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  __META_CSP__
  <title>vexgate · Security Decision Memory &amp; Regression Gate</title>
  <link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='6' fill='%23fffcf0' stroke='%23af3029' stroke-width='2'/><path d='M9 11 L16 22 L23 11' fill='none' stroke='%23af3029' stroke-width='2.8' stroke-linecap='round' stroke-linejoin='round'/></svg>" />
  <style>
    :root {
      --paper: #fffcf0;
      --paper-2: #f2f0e5;
      --line: #e6e4d9;
      --line-2: #dad8ce;
      --muted: #6f6e69;
      --ink-2: #403e3c;
      --ink: #100f0f;
      --accent: #af3029;
      --accent-wash: rgba(175, 48, 41, 0.09);
      --accent-line: rgba(175, 48, 41, 0.36);
      --accent-fill: #f9eee2;
      --warn: #8a6400;
      --warn-wash: rgba(173, 131, 1, 0.14);
      --good: #4f6a08;
      --good-wash: rgba(102, 128, 11, 0.11);
      --serif: 'Iowan Old Style', 'Palatino Linotype', 'Book Antiqua', Georgia, serif;
      --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      --mono: ui-monospace, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace;
    }
    * { box-sizing: border-box; }
    html, body { overflow-x: hidden; }
    body {
      margin: 0; background: var(--paper); color: var(--ink);
      font-family: var(--serif); font-size: 17px; line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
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

    .kpis { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0 20px; margin: 14px 0 18px; }
    @media (max-width: 1020px) { .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px 16px; } }
    @media (max-width: 540px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 12px; } }
    .kpi { border-top: 2px solid var(--ink); padding: 10px 0 12px; }
    .kpi.alert { border-top-color: var(--accent); }
    .kpi.warn { border-top-color: var(--warn); }
    .kpi.good { border-top-color: var(--good); }
    .kpi .k { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
    .kpi .v { font-family: var(--serif); font-size: clamp(1.7rem, 2.4vw, 2.15rem); font-weight: 600; line-height: 1.1; margin: 4px 0 3px; }
    .kpi.alert .v { color: var(--accent); }
    .kpi.warn .v { color: var(--warn); }
    .kpi.good .v { color: var(--good); }
    .kpi .n { font-family: var(--mono); font-size: 11px; color: var(--muted); }

    /* Executive Summary Strip */
    .summary-card {
      background: var(--paper-2); border: 1px solid var(--line-2); border-left: 3px solid var(--ink);
      border-radius: 0 5px 5px 0; padding: 13px 16px; margin: 0 0 14px; font-family: var(--sans);
    }
    .summary-card.fail { border-left-color: var(--accent); background: #faf5ea; }
    .summary-card.pass { border-left-color: var(--good); background: #f6f7ec; }
    .summary-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 9px; }
    .summary-title { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
    .summary-verdict { font-size: 14px; color: var(--ink); margin: 0; line-height: 1.45; }
    .summary-verdict strong { font-weight: 600; }
    .summary-rows { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 18px; padding-top: 9px; border-top: 1px solid var(--line); }
    .chip-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .chip-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); margin-right: 2px; }
    .qchip {
      font-family: var(--mono); font-size: 11px; padding: 3.5px 9px; border-radius: 999px;
      border: 1px solid var(--line-2); background: var(--paper); color: var(--ink-2);
      cursor: pointer; display: inline-flex; align-items: center; gap: 5px; transition: all 0.12s;
    }
    .qchip:hover { border-color: var(--ink); color: var(--ink); }
    .qchip.active { border-color: var(--accent); background: var(--accent); color: var(--paper); font-weight: 500; }
    .qchip.sev-critical:not(.active), .qchip.sev-high:not(.active) { border-color: var(--accent-line); color: var(--accent); }
    .qchip.sev-medium:not(.active) { border-color: rgba(138,100,0,0.35); color: var(--warn); }
    .clear-btn {
      font-family: var(--mono); font-size: 11px; background: transparent; border: 0;
      color: var(--accent); cursor: pointer; padding: 3px 6px; text-decoration: underline; margin-left: auto;
    }

    /* Bulk selection bar */
    .bulk-bar {
      display: none; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
      margin: 0 0 12px; padding: 10px 14px; background: var(--accent-fill);
      border: 1px solid var(--accent-line); border-radius: 5px; font-family: var(--sans); font-size: 13.5px;
    }
    .bulk-bar.open { display: flex; }
    .bulk-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .bulk-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .chk { width: 15px; height: 15px; accent-color: var(--accent); cursor: pointer; vertical-align: middle; }

    .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin: 0 0 14px; padding: 11px 14px; background: var(--paper-2); border: 1px solid var(--line-2); border-radius: 5px; }
    .tabs { display: flex; gap: 6px; flex-wrap: wrap; }
    .tab { font-family: var(--mono); font-size: 11.5px; padding: 5px 10px; border-radius: 999px; border: 1px solid var(--line-2); background: var(--paper); color: var(--ink-2); cursor: pointer; }
    .tab.active { border-color: var(--accent); background: var(--accent-wash); color: var(--accent); font-weight: 500; }
    .search { height: 36px; width: 300px; max-width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px; padding: 0 11px; font-family: var(--sans); font-size: 13.5px; color: var(--ink); }
    .search:focus { outline: 2px solid var(--accent-line); border-color: var(--accent); }

    .btn { height: 36px; font-family: var(--mono); font-size: 12px; padding: 0 13px; border-radius: 4px; border: 1px solid var(--accent); background: var(--accent); color: var(--paper); cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px; white-space: nowrap; }
    .btn:hover { opacity: 0.9; }
    .btn.ghost { background: var(--paper); color: var(--ink); border-color: var(--line-2); }
    .btn.ghost:hover { border-color: var(--ink); }
    .btn.sm { height: 30px; padding: 0 10px; font-size: 11px; }
    .btn:disabled { opacity: 0.42; cursor: not-allowed; }

    .tbl-wrap { border: 1px solid var(--line-2); border-radius: 5px; background: var(--paper); overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-family: var(--sans); font-size: 13.5px; }
    th, td { text-align: left; padding: 11px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
    th { font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); background: var(--paper-2); font-weight: 500; }
    tr:last-child td { border-bottom: 0; }
    tr:hover td { background: rgba(242, 240, 229, 0.42); }
    tr.selected td { background: rgba(175, 48, 41, 0.045); }
    code { font-family: var(--mono); font-size: 11.5px; background: var(--paper-2); border: 1px solid var(--line); padding: 1px 5px; border-radius: 3px; color: var(--ink); word-break: break-word; }

    .rule-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .rule-link { display: inline-flex; align-items: center; gap: 4px; text-decoration: none; color: inherit; }
    .rule-link code { border-color: var(--line-2); transition: border-color 0.12s, color 0.12s, background 0.12s; }
    .rule-link:hover code { border-color: var(--accent); color: var(--accent); background: var(--accent-wash); }
    .ext-ico { font-family: var(--mono); font-size: 11px; color: var(--muted); }
    .rule-link:hover .ext-ico { color: var(--accent); }
    .kind-tag { font-family: var(--mono); font-size: 10px; color: var(--muted); padding: 1px 6px; border-radius: 3px; background: var(--paper-2); border: 1px solid var(--line); white-space: nowrap; }

    .pill { display: inline-flex; align-items: center; font-family: var(--mono); font-size: 10.5px; font-weight: 500; padding: 2.5px 8px; border-radius: 999px; white-space: nowrap; }
    .pill.regressed, .pill.critical { background: var(--accent); color: var(--paper); }
    .pill.expired, .pill.high { background: var(--accent-wash); color: var(--accent); }
    .pill.new, .pill.medium, .pill.expiring { background: var(--warn-wash); color: var(--warn); }
    .pill.open, .pill.low, .pill.unknown { background: var(--paper-2); color: var(--ink-2); }
    .pill.suppressed, .pill.fixed { background: var(--good-wash); color: var(--good); }

    .note { font-size: 12.5px; color: var(--ink-2); margin-top: 3px; }
    .fp { font-family: var(--mono); font-size: 11px; color: var(--muted); }
    .sec { margin-top: 28px; border-top: 1px solid var(--ink); padding-top: 14px; }
    .sec h2 { font-family: var(--serif); font-size: 1.4rem; font-weight: 520; margin: 0 0 12px; }

    .pager {
      display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
      margin-top: 12px; padding: 10px 14px; background: var(--paper-2);
      border: 1px solid var(--line-2); border-radius: 5px; font-family: var(--mono); font-size: 11.5px; color: var(--muted);
    }
    .pager-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .pager-size { display: inline-flex; align-items: center; gap: 7px; }
    .pager-size .pselect { width: 92px; }
    .pager-size .select-trigger { height: 30px; font-size: 11.5px; font-family: var(--mono); padding: 0 8px; }
    .pager-size .menu-item { min-height: 30px; padding: 5px 8px; font-family: var(--mono); font-size: 11.5px; }
    .pager-btns { display: inline-flex; align-items: center; gap: 4px; flex-wrap: wrap; }
    .pg-btn {
      min-width: 30px; height: 30px; padding: 0 8px; border-radius: 4px;
      border: 1px solid var(--line-2); background: var(--paper); color: var(--ink);
      font-family: var(--mono); font-size: 11.5px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
    }
    .pg-btn:hover:not(:disabled) { border-color: var(--ink); }
    .pg-btn.active { border-color: var(--accent); background: var(--accent); color: var(--paper); font-weight: 500; }
    .pg-btn:disabled { opacity: 0.4; cursor: not-allowed; }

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
      th, td { padding: 8px 9px; font-size: 12.5px; }
    }

    /* Editorial accessible custom Select dropdowns */
    .pselect { position: relative; width: 100%; }
    .select-trigger {
      width: 100%; height: 38px;
      display: inline-flex; align-items: center; justify-content: space-between; gap: 8px;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px;
      padding: 0 10px 0 11px; font-family: var(--sans); font-size: 13.5px; color: var(--ink);
      text-align: left; cursor: pointer; transition: border-color 0.12s cubic-bezier(0.2, 0, 0, 1);
    }
    .select-trigger:hover { border-color: var(--muted); }
    .select-trigger:focus-visible { outline: 2px solid var(--accent-line); border-color: var(--accent); }
    .select-trigger[data-state='open'] { border-color: var(--accent); }
    .select-trigger > .st-val { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 0; }
    .select-chevron { display: inline-flex; flex-shrink: 0; color: var(--muted); transition: transform 0.12s cubic-bezier(0.2, 0, 0, 1); }
    .select-trigger[data-state='open'] .select-chevron { transform: rotate(180deg); color: var(--accent); }
    .pselect-menu {
      display: none; position: absolute; left: 0; right: 0; top: calc(100% + 4px);
      max-height: 270px; overflow-y: auto; z-index: 160;
      background: var(--paper); border: 1px solid var(--line-2); border-radius: 6px;
      box-shadow: 0 14px 30px -6px rgba(16, 15, 15, 0.18), 0 4px 10px -2px rgba(16, 15, 15, 0.08);
      padding: 4px; animation: menu-in 0.12s cubic-bezier(0.2, 0, 0, 1);
    }
    .pselect-menu.up { top: auto; bottom: calc(100% + 4px); }
    .pselect-menu.open { display: block; }
    @keyframes menu-in { from { opacity: 0; transform: translateY(-2px); } to { opacity: 1; transform: none; } }
    .menu-item {
      width: 100%; border: 0; background: transparent;
      display: flex; align-items: flex-start; gap: 10px;
      min-height: 38px; padding: 8px 10px 8px 8px; border-radius: 4px;
      font-family: var(--sans); font-size: 13px; line-height: 1.3;
      color: var(--ink); text-align: left; cursor: pointer; outline: none;
    }
    .menu-item:hover, .menu-item.hl { background: var(--accent-wash); }
    .menu-item[aria-selected='true'] { color: var(--accent); font-weight: 500; }
    .menu-check { width: 14px; height: 18px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; color: var(--accent); }
    .menu-check svg { opacity: 0; }
    .menu-item[aria-selected='true'] .menu-check svg { opacity: 1; }
    .menu-txt { display: block; min-width: 0; }
    .menu-lbl { display: block; }
    .menu-hint { display: block; font-size: 11px; font-weight: 400; color: var(--muted); margin-top: 2px; line-height: 1.35; }

    .modal-bg { display: none; position: fixed; inset: 0; background: rgba(16,15,15,0.42); z-index: 100; align-items: center; justify-content: center; padding: 14px; overflow-y: auto; }
    .modal-bg.open { display: flex; }
    .modal { width: 540px; max-width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-top: 3px solid var(--accent); border-radius: 6px; padding: clamp(16px, 2.5vw, 22px); box-shadow: 0 18px 40px -10px rgba(16,15,15,0.25); }
    .modal h3 { font-family: var(--serif); font-size: 1.38rem; font-weight: 600; margin: 0 0 4px; }
    .modal .m-sub { font-family: var(--mono); font-size: 11.5px; color: var(--muted); margin: 0 0 14px; word-break: break-word; }
    .m-field { margin-bottom: 12px; }
    .m-field label { display: block; font-family: var(--mono); font-size: 10.5px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); margin-bottom: 4px; }
    .m-field input[type='text'], .m-field input[type='date'], .m-field textarea {
      width: 100%; background: var(--paper); border: 1px solid var(--line-2); border-radius: 4px;
      padding: 8px 10px; font-family: var(--sans); font-size: 13.5px; color: var(--ink);
    }
    .m-field input[type='text'], .m-field input[type='date'] { height: 38px; padding: 0 10px; }
    .m-field input:focus, .m-field textarea:focus { outline: 2px solid var(--accent-line); border-color: var(--accent); }
    .m-field textarea { min-height: 74px; resize: vertical; }
    .m-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
    @media (max-width: 520px) { .m-actions .btn { flex: 1; } }
    .m-err { color: var(--accent); font-family: var(--sans); font-size: 12.5px; margin-top: 6px; display: none; }

    footer { margin: 40px 0 28px; border-top: 1px solid var(--line-2); padding-top: 14px; font-family: var(--mono); font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px; }

    /* Full-bleed warm-paper editorial PDF / Print styling */
    @page { size: A4 landscape; margin: 0; }
    @media print {
      html, body {
        background: #fffcf0 !important;
        color: #100f0f !important;
        -webkit-print-color-adjust: exact !important;
        print-color-adjust: exact !important;
        overflow: visible !important;
        font-size: 14px !important;
      }
      .topbar { background: #fffcf0 !important; border-bottom: 1px solid #dad8ce !important; padding: 10px 0 !important; }
      .wrap { padding: 0 12mm !important; }
      main.wrap { padding-top: 6mm !important; padding-bottom: 10mm !important; }
      .hero { padding: 4mm 0 4mm !important; }
      .kpis { grid-template-columns: repeat(6, minmax(0, 1fr)) !important; margin: 10px 0 12px !important; break-inside: avoid; page-break-inside: avoid; }
      .summary-card { break-inside: avoid; page-break-inside: avoid; margin-bottom: 12px !important; }
      .toolbar, .pager, .bulk-bar, .clear-btn, .modal-bg, .cards-view,
      #vex-btn, #cdx-btn, #md-btn, #pdf-btn, #act-th, #sel-th, td[data-act-col], td[data-sel-col] { display: none !important; }
      .desktop-tbl { display: block !important; overflow: visible !important; border-color: #dad8ce !important; }
      table { font-size: 11.5px !important; }
      th, td { padding: 7px 9px !important; }
      thead { display: table-header-group; }
      tr { break-inside: avoid; page-break-inside: avoid; }
      a.rule-link { color: #100f0f !important; text-decoration: none !important; }
      .ext-ico { display: none !important; }
      footer { margin: 14px 0 0 !important; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="wrap topbar-inner">
      <div class="brand">vex<em>gate</em> · Decision Memory &amp; Regression Gate</div>
      <div class="meta">
        <span id="repo-meta"></span>
        <button id="md-btn" class="btn ghost sm" type="button">Download Markdown (.md)</button>
        <button id="pdf-btn" class="btn ghost sm" type="button">Save PDF</button>
        <button id="vex-btn" class="btn ghost sm" style="display:none" type="button">OpenVEX (.json)</button>
        <button id="cdx-btn" class="btn ghost sm" style="display:none" type="button">CycloneDX VEX</button>
      </div>
    </div>
  </header>

  <main class="wrap">
    <section class="hero">
      <div>
        <p class="kicker">Git-Tracked Security Decisions · OpenVEX &amp; CycloneDX VEX · Zero-Egress CI</p>
        <h1>Rescans never overwrite <em>human decisions</em>.</h1>
        <p class="sub">
          Review alerts from Trivy, Grype, OSV-Scanner, npm audit, pip-audit, Semgrep, or Gitleaks and record decisions in <code>.vexgate/decisions.yaml</code>.
          Fixed issues that sneak back automatically block CI as <b>REGRESSED</b>.
        </p>
      </div>
      <div id="gate-badge" class="gate-badge"></div>
    </section>

    <div id="kpis" class="kpis"></div>
    <section id="summary" class="summary-card"></section>

    <div id="bulk-bar" class="bulk-bar">
      <div class="bulk-left">
        <strong id="bulk-count">0 selected</strong>
        <button id="bulk-all-btn" class="btn ghost sm" type="button">Select all matching</button>
        <button id="bulk-clear-btn" class="btn ghost sm" type="button">Clear selection</button>
      </div>
      <div class="bulk-right">
        <button id="bulk-decide-btn" class="btn sm" type="button">Set Bulk Decision</button>
      </div>
    </div>

    <div class="toolbar">
      <div id="tabs" class="tabs"></div>
      <input id="search" class="search" placeholder="Filter CVE, GHSA, package, file, ID…" />
    </div>

    <div class="tbl-wrap desktop-tbl">
      <table>
        <thead>
          <tr>
            <th id="sel-th" style="width:34px;display:none"><input id="sel-page" class="chk" type="checkbox" aria-label="Select visible page" /></th>
            <th>Outcome</th>
            <th>Severity</th>
            <th>Advisory / Rule</th>
            <th>File &amp; Package</th>
            <th>Decision &amp; Context</th>
            <th id="act-th">Decision</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div id="cards" class="cards-view"></div>

    <div id="pager" class="pager" style="display:none">
      <div id="pager-info"></div>
      <div class="pager-right">
        <div class="pager-size">
          <span>Per page</span>
          <input type="hidden" id="page-size" value="15" />
          <div class="pselect" data-select="page-size" data-direction="up"></div>
        </div>
        <div id="pager-btns" class="pager-btns"></div>
      </div>
    </div>

    <section id="fixed-sec" class="sec" style="display:none">
      <h2>Resolved Since Baseline (Locked Against Regression)</h2>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th>Status</th>
              <th>Severity</th>
              <th>Advisory / Rule</th>
              <th>File &amp; Package</th>
              <th>Fingerprint</th>
            </tr>
          </thead>
          <tbody id="fixed-rows"></tbody>
        </table>
      </div>
    </section>

    <footer>
      <span>vexgate v__VERSION__ · Apache-2.0 · Zero-Egress Git Decision Memory</span>
      <span id="eval-meta"></span>
    </footer>
  </main>

  <div id="modal-bg" class="modal-bg">
    <div class="modal" id="modal-box">
      <h3 id="m-title">Set Decision</h3>
      <p id="m-sub" class="m-sub"></p>
      <div class="m-field">
        <label>Decision Status</label>
        <input type="hidden" id="m-status" value="not_affected" />
        <div class="pselect" data-select="m-status"></div>
      </div>
      <div class="m-field" id="m-just-wrap">
        <label>Why isn't this repo affected? (OpenVEX reason)</label>
        <input type="hidden" id="m-just" value="vulnerable_code_not_in_execute_path" />
        <div class="pselect" data-select="m-just"></div>
      </div>
      <div class="m-field" id="m-exp-wrap" style="display:none">
        <label>Review Deadline (YYYY-MM-DD · required)</label>
        <input id="m-exp" type="date" />
      </div>
      <div class="m-field">
        <label>Reason (Saved to .vexgate/decisions.yaml)</label>
        <textarea id="m-reason" placeholder="Explain in plain English why this is not affected or why it can wait…"></textarea>
      </div>
      <div class="m-field">
        <label id="m-owner-lbl">Owner (optional)</label>
        <input id="m-owner" type="text" placeholder="@handle or team name" />
      </div>
      <div id="m-err" class="m-err"></div>
      <div class="m-actions">
        <button id="m-del" class="btn ghost" style="margin-right:auto;display:none" type="button">Remove Decision</button>
        <button id="m-cancel" class="btn ghost" type="button">Cancel</button>
        <button id="m-save" class="btn" type="button">Save to .vexgate/decisions.yaml</button>
      </div>
    </div>
  </div>

  <script__SCRIPT_NONCE_ATTR__>
    const INTERACTIVE = __MODE_JS__;
    const REPO_LABEL = __REPO_JS__;
    const CSRF_TOKEN = __CSRF_JS__;
    const JUSTIFICATIONS = __JUSTIFICATIONS_JS__;
    const POLICY = __POLICY_JS__;
    let REPORT = __PAYLOAD_JS__;
    let activeTab = 'ALL';
    let activeSeverity = '';
    let activeCategory = '';
    let activePackage = '';
    let currentPage = 1;
    let pageSize = 15;
    let isPrinting = false;
    let modalMode = 'single'; // 'single' | 'bulk'
    let modalItem = null;
    const selectedFps = new Set();

    const JUST_HINTS = {
      component_not_present: 'Vulnerable component is not included in the built artifact',
      vulnerable_code_not_present: 'Affected file/function is stripped or not compiled in',
      vulnerable_code_not_in_execute_path: 'Code exists in dependency (e.g. build-only) but never runs in production',
      vulnerable_code_cannot_be_controlled_by_adversary: 'Untrusted input cannot reach the vulnerable parameter',
      inline_mitigations_already_exist: 'App wrapper, WAF, or config blocks exploitation',
    };

    const SELECT_CONFIGS = {
      'm-status': [
        { value: 'not_affected', label: 'not_affected', hint: 'Does not affect us — stays silent on future scans (OpenVEX / CycloneDX)' },
        { value: 'accepted_risk', label: 'accepted_risk', hint: 'Accept temporarily — deadline required, blocks CI when past due' },
        { value: 'under_investigation', label: 'under_investigation', hint: 'Still checking — deadline required, blocks CI when past due' },
        { value: 'fixed', label: 'fixed', hint: 'Marked resolved — blocks build as REGRESSED if scanner still sees it' },
        { value: 'rotated', label: 'rotated', hint: 'Secrets only — the credential was revoked, so the leaked value is dead' },
      ],
      'm-just': JUSTIFICATIONS.map(j => ({ value: j, label: j, hint: JUST_HINTS[j] || '' })),
      'page-size': [
        { value: '15', label: '15' },
        { value: '30', label: '30' },
        { value: '50', label: '50' },
        { value: '0', label: 'All' },
      ],
    };

    const CAT_LABELS = { vuln: 'Vuln', misconfig: 'IaC', secret: 'Secret', sast: 'SAST' };
    const CHEVRON_SVG = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>`;
    const CHECK_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>`;

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    function safeHttpUrl(raw) {
      const u = String(raw || '').trim();
      return /^https?:\\/\\//i.test(u) ? u : '';
    }

    function advisoryMeta(ruleId, helpUri, category) {
      const id = String(ruleId || '').trim();
      let url = safeHttpUrl(helpUri);
      let kind = CAT_LABELS[category] || 'Code Rule';
      if (/^CVE-\\d{4}-\\d+$/i.test(id)) {
        kind = 'CVE';
        if (!url) url = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id.toUpperCase())}`;
      } else if (/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(id)) {
        kind = 'GitHub Advisory';
        if (!url) url = `https://github.com/advisories/${encodeURIComponent(id)}`;
      } else if (/^(AVD-)?DS-\\d+$/i.test(id)) {
        kind = 'Dockerfile Check';
        const slug = id.replace(/^AVD-/i, '').toLowerCase();
        if (!url) url = `https://avd.aquasec.com/misconfig/${encodeURIComponent(slug)}`;
      } else if (category === 'secret') {
        kind = 'Secret';
      } else if (category === 'misconfig') {
        kind = 'IaC Check';
      } else if (category === 'sast') {
        kind = 'SAST Rule';
      }
      return { url, kind };
    }

    function renderRuleBadge(ruleId, helpUri, category) {
      const { url, kind } = advisoryMeta(ruleId, helpUri, category);
      const idHtml = url
        ? `<a class="rule-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open official advisory in a new tab"><code>${esc(ruleId)}</code><span class="ext-ico" aria-hidden="true">↗</span></a>`
        : `<code>${esc(ruleId)}</code>`;
      return `<div class="rule-head">${idHtml}<span class="kind-tag">${esc(kind)}</span></div>`;
    }

    function closeAllSelects(exceptId = null) {
      document.querySelectorAll('.pselect').forEach(wrap => {
        if (exceptId && wrap.dataset.select === exceptId) return;
        const btn = wrap.querySelector('.select-trigger');
        const menu = wrap.querySelector('.pselect-menu');
        if (btn) { btn.dataset.state = 'closed'; btn.setAttribute('aria-expanded', 'false'); }
        if (menu) menu.classList.remove('open');
      });
    }

    function setSelectValue(id, val) {
      const hidden = document.getElementById(id);
      const opts = SELECT_CONFIGS[id] || [];
      const found = opts.find(o => o.value === String(val)) || opts[0];
      if (!found || !hidden) return;
      hidden.value = found.value;
      const wrap = document.querySelector(`.pselect[data-select="${id}"]`);
      if (!wrap) return;
      const valEl = wrap.querySelector('.st-val');
      if (valEl) valEl.textContent = found.label;
      wrap.querySelectorAll('.menu-item').forEach(item => {
        item.setAttribute('aria-selected', item.dataset.value === found.value ? 'true' : 'false');
      });
      if (id === 'm-status') syncModalFields();
      if (id === 'page-size') {
        pageSize = parseInt(found.value, 10) || 0;
        currentPage = 1;
        renderTable();
      }
    }

    function initSelects() {
      Object.entries(SELECT_CONFIGS).forEach(([id, opts]) => {
        const wrap = document.querySelector(`.pselect[data-select="${id}"]`);
        const hidden = document.getElementById(id);
        if (!wrap || !hidden) return;
        const current = opts.find(o => o.value === hidden.value) || opts[0];
        const upCls = wrap.dataset.direction === 'up' ? ' up' : '';
        wrap.innerHTML = `
          <button type="button" class="select-trigger" data-state="closed" aria-haspopup="listbox" aria-expanded="false">
            <span class="st-val">${esc(current.label)}</span>
            <span class="select-chevron">${CHEVRON_SVG}</span>
          </button>
          <div class="pselect-menu${upCls}" role="listbox">
            ${opts.map(o => `
              <button type="button" class="menu-item" role="option" data-value="${esc(o.value)}" aria-selected="${o.value === current.value ? 'true' : 'false'}">
                <span class="menu-check">${CHECK_SVG}</span>
                <span class="menu-txt">
                  <span class="menu-lbl">${esc(o.label)}</span>
                  ${o.hint ? `<span class="menu-hint">${esc(o.hint)}</span>` : ''}
                </span>
              </button>
            `).join('')}
          </div>
        `;
        const trigger = wrap.querySelector('.select-trigger');
        const menu = wrap.querySelector('.pselect-menu');
        const items = [...wrap.querySelectorAll('.menu-item')];
        let hlIdx = opts.findIndex(o => o.value === current.value);

        const highlight = (idx) => {
          hlIdx = (idx + items.length) % items.length;
          items.forEach((el, i) => el.classList.toggle('hl', i === hlIdx));
        };
        const openMenu = () => {
          closeAllSelects(id);
          trigger.dataset.state = 'open';
          trigger.setAttribute('aria-expanded', 'true');
          menu.classList.add('open');
          highlight(opts.findIndex(o => o.value === hidden.value));
        };
        const closeMenu = (refocus = false) => {
          trigger.dataset.state = 'closed';
          trigger.setAttribute('aria-expanded', 'false');
          menu.classList.remove('open');
          if (refocus) trigger.focus();
        };

        trigger.addEventListener('click', (e) => {
          e.stopPropagation();
          if (menu.classList.contains('open')) closeMenu(false);
          else openMenu();
        });
        trigger.addEventListener('keydown', (e) => {
          if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            if (!menu.classList.contains('open')) { openMenu(); return; }
            if (e.key === 'ArrowDown') highlight(hlIdx + 1);
            else if (e.key === 'ArrowUp') highlight(hlIdx - 1);
            else { setSelectValue(id, items[hlIdx].dataset.value); closeMenu(true); }
          } else if (e.key === 'Escape') {
            closeMenu(true);
          }
        });
        items.forEach((item, i) => {
          item.addEventListener('mouseenter', () => highlight(i));
          item.addEventListener('click', (e) => {
            e.stopPropagation();
            setSelectValue(id, item.dataset.value);
            closeMenu(true);
          });
        });
      });
      document.addEventListener('click', () => closeAllSelects());
      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          if (document.querySelector('.pselect-menu.open')) closeAllSelects();
          else closeModal();
        }
      });
    }

    function updateBulkBar() {
      const bar = document.getElementById('bulk-bar');
      if (!INTERACTIVE || selectedFps.size === 0) {
        bar.classList.remove('open');
        return;
      }
      bar.classList.add('open');
      const totalMatching = filteredRows().length;
      document.getElementById('bulk-count').textContent = `${selectedFps.size} finding${selectedFps.size === 1 ? '' : 's'} selected`;
      document.getElementById('bulk-all-btn').textContent = `Select all matching (${totalMatching})`;
    }

    function renderSummary() {
      const items = REPORT.items || [];
      const c = REPORT.counts;
      const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
      const catCounts = { vuln: 0, misconfig: 0, secret: 0, sast: 0 };
      const blkSev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      const pkgMap = new Map();
      const blkPkgMap = new Map();

      for (const it of items) {
        const s = it.finding.severity || 'UNKNOWN';
        sevCounts[s] = (sevCounts[s] || 0) + 1;
        const cat = it.finding.category || 'vuln';
        if (cat in catCounts) catCounts[cat]++;
        if (it.blocking && s in blkSev) blkSev[s]++;
        const key = it.finding.package || it.finding.location || 'unknown';
        pkgMap.set(key, (pkgMap.get(key) || 0) + 1);
        if (it.blocking) blkPkgMap.set(key, (blkPkgMap.get(key) || 0) + 1);
      }

      const topPkgs = [...pkgMap.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      let verdictHtml = '';
      if (!items.length) {
        verdictHtml = `<strong>Clean scan.</strong> No active alerts were found in this workspace.`;
      } else if (REPORT.passed) {
        const expWarn = c.EXPIRING_SOON ? ` <strong>${c.EXPIRING_SOON} decision${c.EXPIRING_SOON === 1 ? '' : 's'} expiring within ${REPORT.warn_expiring_days}d.</strong>` : '';
        verdictHtml = `<strong>CI passes cleanly.</strong> 0 blocking findings across <strong>${items.length}</strong> total alerts (${c.SUPPRESSED} approved in Git, ${c.FIXED} resolved since baseline).${expWarn}`;
      } else {
        const parts = [];
        if (blkSev.CRITICAL) parts.push(`${blkSev.CRITICAL} Critical`);
        if (blkSev.HIGH) parts.push(`${blkSev.HIGH} High`);
        if (blkSev.MEDIUM) parts.push(`${blkSev.MEDIUM} Medium`);
        if (blkSev.LOW) parts.push(`${blkSev.LOW} Low`);
        const detail = parts.length ? ` (${parts.join(', ')})` : '';
        let hotspot = '';
        if (topPkgs.length && topPkgs[0][1] > 1) {
          const [topName, topTotal] = topPkgs[0];
          const topBlk = blkPkgMap.get(topName) || 0;
          hotspot = ` Top hotspot: <code>${esc(topName)}</code> accounts for <strong>${topTotal} of ${items.length}</strong> alerts${topBlk ? ` (${topBlk} blocking)` : ''}.`;
        }
        const expWarn = c.EXPIRING_SOON ? ` <strong>${c.EXPIRING_SOON} expiring soon.</strong>` : '';
        verdictHtml = `<strong>CI is blocked by ${c.BLOCKING} finding${c.BLOCKING === 1 ? '' : 's'}</strong>${detail}.${hotspot}${expWarn} Click any chip below to focus.`;
      }

      const sevChips = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        .filter(s => sevCounts[s] > 0)
        .map(s => `<button type="button" class="qchip sev-${s.toLowerCase()} ${activeSeverity === s ? 'active' : ''}" data-sev="${s}">${s} (${sevCounts[s]})</button>`)
        .join('');

      const catChips = ['vuln', 'misconfig', 'secret', 'sast']
        .filter(k => catCounts[k] > 0)
        .map(k => `<button type="button" class="qchip ${activeCategory === k ? 'active' : ''}" data-cat="${k}">${CAT_LABELS[k]} (${catCounts[k]})</button>`)
        .join('');

      const pkgChips = topPkgs.slice(0, 6)
        .map(([name, cnt]) => `<button type="button" class="qchip ${activePackage === name ? 'active' : ''}" data-pkg="${esc(name)}">${esc(name)} (${cnt})</button>`)
        .join('');

      const hasFilter = activeTab !== 'ALL' || activeSeverity || activeCategory || activePackage || (document.getElementById('search').value || '').trim();
      const card = document.getElementById('summary');
      card.className = 'summary-card ' + (REPORT.passed ? 'pass' : 'fail');
      card.innerHTML = `
        <div class="summary-head">
          <p class="summary-verdict">${verdictHtml}</p>
          <span class="summary-title">At-a-Glance Summary</span>
        </div>
        ${(sevChips || catChips || pkgChips) ? `
        <div class="summary-rows">
          ${sevChips ? `<div class="chip-group"><span class="chip-lbl">Severity</span>${sevChips}</div>` : ''}
          ${catChips ? `<div class="chip-group"><span class="chip-lbl">Category</span>${catChips}</div>` : ''}
          ${pkgChips ? `<div class="chip-group"><span class="chip-lbl">Top Hotspots</span>${pkgChips}</div>` : ''}
          ${hasFilter ? `<button type="button" class="clear-btn" data-action="clear-filters">Clear filters ×</button>` : ''}
        </div>` : ''}
      `;
    }

    function renderAll() {
      const c = REPORT.counts;
      document.getElementById('repo-meta').textContent = `Workspace: ${REPO_LABEL} · Scanners: ${(REPORT.scanners || []).join(', ') || 'none'} · Fail on >= ${REPORT.fail_on}`;
      document.getElementById('eval-meta').textContent = `Evaluated: ${REPORT.evaluated_at}`;
      if (INTERACTIVE) {
        document.getElementById('vex-btn').style.display = '';
        document.getElementById('cdx-btn').style.display = '';
        document.getElementById('sel-th').style.display = '';
      }
      document.getElementById('act-th').style.display = INTERACTIVE ? '' : 'none';
      document.getElementById('m-owner-lbl').textContent = POLICY && POLICY.require_owner ? 'Owner (required by policy)' : 'Owner (optional)';

      const gb = document.getElementById('gate-badge');
      gb.className = 'gate-badge ' + (REPORT.passed ? 'pass' : 'fail');
      gb.textContent = REPORT.passed ? 'GATE PASSED · 0 BLOCKING' : `GATE BLOCKED · ${c.BLOCKING} BLOCKING`;

      document.getElementById('kpis').innerHTML = `
        <div class="kpi ${c.REGRESSED ? 'alert' : ''}"><div class="k">Regressed</div><div class="v">${c.REGRESSED}</div><div class="n">Fixed earlier, came back</div></div>
        <div class="kpi ${c.EXPIRED ? 'alert' : ''}"><div class="k">Expired</div><div class="v">${c.EXPIRED}</div><div class="n">Review deadline past due</div></div>
        <div class="kpi ${c.NEW ? 'alert' : ''}"><div class="k">New</div><div class="v">${c.NEW}</div><div class="n">First time seen in scan</div></div>
        <div class="kpi ${c.OPEN ? 'warn' : ''}"><div class="k">Open</div><div class="v">${c.OPEN}</div><div class="n">Still needs a decision</div></div>
        <div class="kpi good"><div class="k">Fixed</div><div class="v">${c.FIXED}</div><div class="n">Resolved since baseline</div></div>
        <div class="kpi good"><div class="k">Suppressed</div><div class="v">${c.SUPPRESSED}</div><div class="n">${c.EXPIRING_SOON ? `${c.EXPIRING_SOON} expiring soon` : 'Approved in Git (VEX)'}</div></div>
      `;

      renderSummary();

      const tabs = [
        ['ALL', `All (${REPORT.items.length})`],
        ['BLOCKING', `Blocking (${c.BLOCKING})`],
        ['REGRESSED', `Regressed (${c.REGRESSED})`],
        ['EXPIRED', `Expired (${c.EXPIRED})`],
        ['NEW', `New (${c.NEW})`],
        ['OPEN', `Open (${c.OPEN})`],
        ['SUPPRESSED', `Suppressed (${c.SUPPRESSED})`],
      ];
      document.getElementById('tabs').innerHTML = tabs.map(([k, lbl]) =>
        `<button type="button" class="tab ${activeTab === k ? 'active' : ''}" data-tab="${k}">${lbl}</button>`
      ).join('');

      renderTable();

      const fsec = document.getElementById('fixed-sec');
      if (REPORT.fixed_items && REPORT.fixed_items.length) {
        fsec.style.display = '';
        document.getElementById('fixed-rows').innerHTML = REPORT.fixed_items.map(fx => `
          <tr>
            <td><span class="pill fixed">FIXED</span></td>
            <td><span class="pill ${esc((fx.severity || 'unknown').toLowerCase())}">${esc(fx.severity)}</span></td>
            <td>${renderRuleBadge(fx.rule_id, fx.help_uri || '', fx.category || 'vuln')}<div class="note">${esc(fx.title || '')}</div></td>
            <td><code>${esc(fx.location)}</code>${fx.package ? ` <span class="fp">(${esc(fx.package)})</span>` : ''}</td>
            <td><code>${esc(fx.fingerprint)}</code></td>
          </tr>
        `).join('');
      } else {
        fsec.style.display = 'none';
      }
    }

    function filteredRows() {
      const q = (document.getElementById('search').value || '').toLowerCase().trim();
      let rows = REPORT.items || [];
      if (activeTab === 'BLOCKING') rows = rows.filter(x => x.blocking);
      else if (activeTab !== 'ALL') rows = rows.filter(x => x.outcome === activeTab);
      if (activeSeverity) rows = rows.filter(x => x.finding.severity === activeSeverity);
      if (activeCategory) rows = rows.filter(x => (x.finding.category || 'vuln') === activeCategory);
      if (activePackage) rows = rows.filter(x => (x.finding.package || x.finding.location || 'unknown') === activePackage);
      if (q) {
        rows = rows.filter(x => {
          const f = x.finding;
          return `${f.rule_id} ${f.title} ${f.location} ${f.package} ${f.fingerprint} ${f.severity} ${f.category} ${x.outcome} ${x.note}`.toLowerCase().includes(q);
        });
      }
      return rows;
    }

    function renderPager(total) {
      const pager = document.getElementById('pager');
      if (!total) { pager.style.display = 'none'; return; }
      const effSize = pageSize > 0 ? pageSize : total;
      const totalPages = Math.max(1, Math.ceil(total / effSize));
      if (currentPage > totalPages) currentPage = totalPages;
      const start = (currentPage - 1) * effSize + 1;
      const end = Math.min(total, currentPage * effSize);

      pager.style.display = '';
      document.getElementById('pager-info').textContent = `Showing ${start}–${end} of ${total} finding${total === 1 ? '' : 's'}`;
      if (totalPages <= 1) { document.getElementById('pager-btns').innerHTML = ''; return; }

      const btns = [];
      btns.push(`<button type="button" class="pg-btn" data-page="${currentPage - 1}" ${currentPage <= 1 ? 'disabled' : ''}>← Prev</button>`);
      const pages = new Set([1, totalPages, currentPage - 1, currentPage, currentPage + 1]);
      const sorted = [...pages].filter(p => p >= 1 && p <= totalPages).sort((a, b) => a - b);
      let prev = 0;
      for (const p of sorted) {
        if (prev && p - prev > 1) btns.push(`<span style="padding:0 4px">…</span>`);
        btns.push(`<button type="button" class="pg-btn ${p === currentPage ? 'active' : ''}" data-page="${p}">${p}</button>`);
        prev = p;
      }
      btns.push(`<button type="button" class="pg-btn" data-page="${currentPage + 1}" ${currentPage >= totalPages ? 'disabled' : ''}>Next →</button>`);
      document.getElementById('pager-btns').innerHTML = btns.join('');
    }

    function renderTable() {
      const all = filteredRows();
      const total = all.length;
      const colSpan = INTERACTIVE ? 7 : 5;
      if (!total) {
        document.getElementById('rows').innerHTML = `<tr><td colspan="${colSpan}" style="text-align:center;color:var(--muted);padding:24px;font-family:var(--mono);font-size:12px">No findings match this filter.</td></tr>`;
        document.getElementById('cards').innerHTML = `<div class="fcard" style="text-align:center;color:var(--muted);font-family:var(--mono);font-size:12px">No findings match this filter.</div>`;
        renderPager(0);
        updateBulkBar();
        return;
      }

      const effSize = (isPrinting || pageSize <= 0) ? total : pageSize;
      const totalPages = Math.max(1, Math.ceil(total / effSize));
      if (currentPage > totalPages) currentPage = totalPages;
      const startIdx = isPrinting ? 0 : (currentPage - 1) * effSize;
      const rows = all.slice(startIdx, startIdx + effSize);

      if (INTERACTIVE) {
        const allPageSelected = rows.length > 0 && rows.every(it => selectedFps.has(it.finding.fingerprint));
        document.getElementById('sel-page').checked = allPageSelected;
      }

      document.getElementById('rows').innerHTML = rows.map(it => {
        const f = it.finding;
        const checked = selectedFps.has(f.fingerprint);
        const selCell = INTERACTIVE ? `<td data-sel-col="1"><input class="chk" type="checkbox" data-sel-fp="${esc(f.fingerprint)}" ${checked ? 'checked' : ''} aria-label="Select finding" /></td>` : '';
        const pkg = f.package ? `<div class="note">pkg: <code>${esc(f.package)}</code>${f.installed_version ? ` @ ${esc(f.installed_version)}` : ''}${f.fixed_version ? ` → fix: <b>${esc(f.fixed_version)}</b>` : ''}</div>` : '';
        const line = f.line ? `:${f.line}` : '';
        const decMeta = it.decision ? `<div class="fp">owner: ${esc(it.decision.owner || 'unassigned')} · decided: ${esc(it.decision.decided_at || '–')}${it.decision.expires_on ? ` · deadline: ${esc(it.decision.expires_on)}` : ''}</div>` : '';
        const expBadge = it.expiring_soon ? `<div style="margin-top:4px"><span class="pill expiring">EXPIRES IN ${it.days_remaining}D</span></div>` : '';
        const act = INTERACTIVE ? `<td data-act-col="1"><button type="button" class="btn ghost sm" data-decide-fp="${esc(f.fingerprint)}">${it.decision ? 'Edit decision' : 'Decide'}</button></td>` : '';
        return `
          <tr class="${checked ? 'selected' : ''}">
            ${selCell}
            <td><span class="pill ${esc(it.outcome.toLowerCase())}">${esc(it.outcome)}</span>${it.blocking ? '<div class="fp" style="color:var(--accent);margin-top:3px">blocks CI</div>' : ''}${expBadge}</td>
            <td><span class="pill ${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span><div class="fp" style="margin-top:3px">${esc(f.scanner)}</div></td>
            <td>${renderRuleBadge(f.rule_id, f.help_uri, f.category)}<div class="note">${esc(f.title)}</div><div class="fp">${esc(f.fingerprint)}</div></td>
            <td><code>${esc(f.location)}${line}</code>${pkg}</td>
            <td><div>${esc(it.note)}</div>${decMeta}</td>
            ${act}
          </tr>`;
      }).join('');

      document.getElementById('cards').innerHTML = rows.map(it => {
        const f = it.finding;
        const checked = selectedFps.has(f.fingerprint);
        const line = f.line ? `:${f.line}` : '';
        const cls = it.blocking ? 'blocking' : (it.outcome === 'SUPPRESSED' ? 'suppressed' : '');
        const selBox = INTERACTIVE ? `<input class="chk" type="checkbox" data-sel-fp="${esc(f.fingerprint)}" ${checked ? 'checked' : ''} aria-label="Select finding" />` : '';
        const act = INTERACTIVE ? `<button type="button" class="btn ghost sm" data-decide-fp="${esc(f.fingerprint)}">${it.decision ? 'Edit decision' : 'Decide'}</button>` : '';
        const decMeta = it.decision ? `<div class="fp" style="margin-top:4px">owner: ${esc(it.decision.owner || 'unassigned')} · decided: ${esc(it.decision.decided_at || '–')}${it.decision.expires_on ? ` · deadline: ${esc(it.decision.expires_on)}` : ''}</div>` : '';
        const expPill = it.expiring_soon ? `<span class="pill expiring">EXPIRES IN ${it.days_remaining}D</span>` : '';
        return `
          <div class="fcard ${cls}">
            <div class="fcard-top">
              <div class="fcard-badges">
                ${selBox}
                <span class="pill ${esc(it.outcome.toLowerCase())}">${esc(it.outcome)}</span>
                <span class="pill ${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span>
                ${expPill}
                <span class="fp">${esc(f.scanner)}</span>
              </div>
              ${act}
            </div>
            <div class="fcard-rule">${renderRuleBadge(f.rule_id, f.help_uri, f.category)}</div>
            <div class="note">${esc(f.title)}</div>
            <div class="fcard-meta">
              <code>${esc(f.location)}${line}</code>
              ${f.package ? ` · pkg <code>${esc(f.package)}</code>${f.fixed_version ? ` → fix <b>${esc(f.fixed_version)}</b>` : ''}` : ''}
            </div>
            <div class="fp">${esc(f.fingerprint)}</div>
            <div class="fcard-note">${esc(it.note)}${decMeta}</div>
          </div>`;
      }).join('');

      renderPager(total);
      updateBulkBar();
    }

    // Approving code needs a deadline: changes in other files can make it unsafe unnoticed.
    function needsExpiry(st) {
      if (st === 'accepted_risk' || st === 'under_investigation') return true;
      if (st !== 'not_affected') return false;
      const picked = modalMode === 'bulk' ? (REPORT.items || []).filter(x => selectedFps.has(x.finding.fingerprint)) : (modalItem ? [modalItem] : []);
      return picked.some(x => x.finding.category === 'sast');
    }

    function syncModalFields() {
      const st = document.getElementById('m-status').value;
      document.getElementById('m-just-wrap').style.display = st === 'not_affected' ? '' : 'none';
      document.getElementById('m-exp-wrap').style.display = needsExpiry(st) ? '' : 'none';
    }

    function defaultExpiryIso() {
      const d = new Date(Date.now() + 14 * 86400000);
      return d.toISOString().slice(0, 10);
    }

    function openModal(fp) {
      modalMode = 'single';
      modalItem = (REPORT.items || []).find(x => x.finding.fingerprint === fp);
      if (!modalItem) return;
      const f = modalItem.finding;
      const d = modalItem.decision;
      document.getElementById('m-title').textContent = d ? `Edit decision · ${f.rule_id}` : `Set decision · ${f.rule_id}`;
      document.getElementById('m-sub').textContent = `${f.fingerprint} · ${f.location}${f.package ? ' (' + f.package + ')' : ''}`;
      setSelectValue('m-status', d ? d.status : 'not_affected');
      setSelectValue('m-just', (d && d.justification) || 'vulnerable_code_not_in_execute_path');
      document.getElementById('m-exp').value = (d && d.expires_on) || defaultExpiryIso();
      document.getElementById('m-reason').value = (d && d.reason) || '';
      document.getElementById('m-owner').value = (d && d.owner) || '';
      document.getElementById('m-del').style.display = d ? '' : 'none';
      document.getElementById('m-save').textContent = 'Save to .vexgate/decisions.yaml';
      document.getElementById('m-err').style.display = 'none';
      closeAllSelects();
      syncModalFields();
      document.getElementById('modal-bg').classList.add('open');
    }

    function openBulkModal() {
      if (!selectedFps.size) return;
      modalMode = 'bulk';
      modalItem = null;
      document.getElementById('m-title').textContent = `Set bulk decision (${selectedFps.size} findings)`;
      document.getElementById('m-sub').textContent = `Applies one validated decision atomically to ${selectedFps.size} selected finding${selectedFps.size === 1 ? '' : 's'}.`;
      setSelectValue('m-status', 'not_affected');
      setSelectValue('m-just', 'vulnerable_code_not_in_execute_path');
      document.getElementById('m-exp').value = defaultExpiryIso();
      document.getElementById('m-reason').value = '';
      document.getElementById('m-owner').value = '';
      document.getElementById('m-del').style.display = 'none';
      document.getElementById('m-save').textContent = `Save ${selectedFps.size} Decisions`;
      document.getElementById('m-err').style.display = 'none';
      closeAllSelects();
      syncModalFields();
      document.getElementById('modal-bg').classList.add('open');
    }

    function closeModal() { closeAllSelects(); document.getElementById('modal-bg').classList.remove('open'); modalItem = null; }

    async function saveDecision() {
      const errEl = document.getElementById('m-err');
      const saveBtn = document.getElementById('m-save');
      errEl.style.display = 'none';
      const st = document.getElementById('m-status').value;
      const base = {
        status: st,
        justification: st === 'not_affected' ? document.getElementById('m-just').value : '',
        expires_on: needsExpiry(st) ? (document.getElementById('m-exp').value || null) : null,
        reason: document.getElementById('m-reason').value.trim(),
        owner: document.getElementById('m-owner').value.trim(),
      };

      let url = '/api/decide';
      let payload = null;
      if (modalMode === 'bulk') {
        url = '/api/decide/bulk';
        payload = { ...base, fingerprints: [...selectedFps] };
      } else {
        if (!modalItem) return;
        payload = {
          ...base,
          fingerprint: modalItem.finding.fingerprint,
          rule_id: modalItem.finding.rule_id,
          target: modalItem.finding.location,
          package: modalItem.finding.package || '',
        };
      }

      saveBtn.disabled = true;
      try {
        const r = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Vexgate-Token': CSRF_TOKEN },
          body: JSON.stringify(payload),
        });
        const data = await r.json();
        if (!r.ok) {
          errEl.textContent = data.error || 'Failed to save decision';
          errEl.style.display = 'block';
          return;
        }
        REPORT = data.report;
        if (modalMode === 'bulk') selectedFps.clear();
        closeModal();
        renderAll();
      } catch (err) {
        errEl.textContent = `Request failed: ${err && err.message ? err.message : 'server unreachable'}`;
        errEl.style.display = 'block';
      } finally {
        saveBtn.disabled = false;
      }
    }

    async function deleteDecision() {
      if (!modalItem) return;
      const errEl = document.getElementById('m-err');
      const delBtn = document.getElementById('m-del');
      errEl.style.display = 'none';
      delBtn.disabled = true;
      try {
        const r = await fetch('/api/decide/' + encodeURIComponent((modalItem.decision || modalItem.finding).fingerprint), {
          method: 'DELETE',
          headers: { 'X-Vexgate-Token': CSRF_TOKEN },
        });
        const data = await r.json();
        if (!r.ok) {
          errEl.textContent = data.error || 'Failed to remove decision';
          errEl.style.display = 'block';
          return;
        }
        REPORT = data.report;
        closeModal();
        renderAll();
      } catch (err) {
        errEl.textContent = `Request failed: ${err && err.message ? err.message : 'server unreachable'}`;
        errEl.style.display = 'block';
      } finally {
        delBtn.disabled = false;
      }
    }

    function mdCell(s) {
      return String(s ?? '')
        .replace(/[\\r\\n\\t]+/g, ' ')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/\\|/g, '\\\\|')
        .replace(/`/g, "'")
        .trim();
    }

    function buildClientMarkdown() {
      const BT = String.fromCharCode(96);
      const code = s => BT + mdCell(s) + BT;
      const c = REPORT.counts;
      const status = REPORT.passed ? 'PASS' : 'FAIL (BLOCKED)';
      const lines = [
        `# vexgate Security Report — ${mdCell(REPO_LABEL)} (**${status}**)`,
        '',
        `- Evaluated: ${code(REPORT.evaluated_at)} · Scanners: ${code((REPORT.scanners || []).join(', ') || 'none')} · Fail threshold: ${code('>= ' + REPORT.fail_on)}`,
        '',
        '| Regressed | Expired | New | Open | Fixed | Suppressed | Expiring Soon | Blocking |',
        '|---:|---:|---:|---:|---:|---:|---:|---:|',
        `| **${c.REGRESSED}** | **${c.EXPIRED}** | **${c.NEW}** | ${c.OPEN} | ${c.FIXED} | ${c.SUPPRESSED} | ${c.EXPIRING_SOON || 0} | **${c.BLOCKING}** |`,
        '',
      ];
      const rows = filteredRows();
      if (rows.length) {
        lines.push(`## Findings (${rows.length})`);
        lines.push('| Outcome | Severity | Advisory / Rule | File & Package | Fingerprint | Decision / Context |');
        lines.push('|---|---|---|---|---|---|');
        for (const it of rows) {
          const f = it.finding;
          const loc = code(f.location) + (f.package ? ` (${code(f.package)})` : '');
          lines.push(`| **${mdCell(it.outcome)}** | ${mdCell(f.severity)} | ${code(f.rule_id)} | ${loc} | ${code(f.fingerprint)} | ${mdCell(it.note)} |`);
        }
        lines.push('');
      }
      if (REPORT.fixed_items && REPORT.fixed_items.length) {
        lines.push(`## Resolved Since Baseline (${REPORT.fixed_items.length})`);
        for (const fx of REPORT.fixed_items) {
          lines.push(`- ${code(fx.rule_id)} in ${code(fx.location)} (${code(fx.fingerprint)})`);
        }
        lines.push('');
      }
      return lines.join('\\n');
    }

    function downloadMarkdown() {
      if (INTERACTIVE && activeTab === 'ALL' && !activeSeverity && !activeCategory && !activePackage && !(document.getElementById('search').value || '').trim()) {
        window.location.href = '/api/markdown';
        return;
      }
      const blob = new Blob([buildClientMarkdown()], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vexgate-${String(REPO_LABEL || 'report').replace(/[^a-zA-Z0-9._-]+/g, '-')}.md`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function printPdf() {
      isPrinting = true;
      renderTable();
      window.print();
    }

    function bindEvents() {
      document.getElementById('vex-btn').addEventListener('click', () => { window.location.href = '/api/openvex'; });
      document.getElementById('cdx-btn').addEventListener('click', () => { window.location.href = '/api/cyclonedx'; });
      document.getElementById('md-btn').addEventListener('click', downloadMarkdown);
      document.getElementById('pdf-btn').addEventListener('click', printPdf);
      window.addEventListener('beforeprint', () => { isPrinting = true; renderTable(); });
      window.addEventListener('afterprint', () => { isPrinting = false; renderTable(); });

      document.getElementById('search').addEventListener('input', () => { currentPage = 1; renderSummary(); renderTable(); });
      document.getElementById('modal-bg').addEventListener('click', (e) => { if (e.target === e.currentTarget) closeModal(); });
      document.getElementById('modal-box').addEventListener('click', (e) => e.stopPropagation());
      document.getElementById('m-cancel').addEventListener('click', closeModal);
      document.getElementById('m-save').addEventListener('click', saveDecision);
      document.getElementById('m-del').addEventListener('click', deleteDecision);

      document.getElementById('bulk-decide-btn').addEventListener('click', openBulkModal);
      document.getElementById('bulk-clear-btn').addEventListener('click', () => { selectedFps.clear(); renderTable(); });
      document.getElementById('bulk-all-btn').addEventListener('click', () => {
        for (const it of filteredRows()) selectedFps.add(it.finding.fingerprint);
        renderTable();
      });
      document.getElementById('sel-page').addEventListener('change', (e) => {
        const all = filteredRows();
        const effSize = pageSize > 0 ? pageSize : all.length;
        const startIdx = (currentPage - 1) * effSize;
        const visible = all.slice(startIdx, startIdx + effSize);
        for (const it of visible) {
          if (e.target.checked) selectedFps.add(it.finding.fingerprint);
          else selectedFps.delete(it.finding.fingerprint);
        }
        renderTable();
      });

      document.getElementById('tabs').addEventListener('click', (e) => {
        const btn = e.target.closest('[data-tab]');
        if (!btn) return;
        activeTab = btn.dataset.tab;
        currentPage = 1;
        renderAll();
      });

      document.getElementById('summary').addEventListener('click', (e) => {
        const sevBtn = e.target.closest('[data-sev]');
        if (sevBtn) { activeSeverity = activeSeverity === sevBtn.dataset.sev ? '' : sevBtn.dataset.sev; currentPage = 1; renderAll(); return; }
        const catBtn = e.target.closest('[data-cat]');
        if (catBtn) { activeCategory = activeCategory === catBtn.dataset.cat ? '' : catBtn.dataset.cat; currentPage = 1; renderAll(); return; }
        const pkgBtn = e.target.closest('[data-pkg]');
        if (pkgBtn) { activePackage = activePackage === pkgBtn.dataset.pkg ? '' : pkgBtn.dataset.pkg; currentPage = 1; renderAll(); return; }
        if (e.target.closest('[data-action="clear-filters"]')) {
          activeTab = 'ALL'; activeSeverity = ''; activeCategory = ''; activePackage = '';
          document.getElementById('search').value = ''; currentPage = 1; renderAll();
        }
      });

      document.getElementById('pager-btns').addEventListener('click', (e) => {
        const btn = e.target.closest('[data-page]');
        if (!btn || btn.disabled) return;
        currentPage = parseInt(btn.dataset.page, 10) || 1;
        renderTable();
      });

      const handleBodyClick = (e) => {
        const btn = e.target.closest('[data-decide-fp]');
        if (btn) { openModal(btn.dataset.decideFp); return; }
        const chk = e.target.closest('[data-sel-fp]');
        if (chk) {
          if (chk.checked) selectedFps.add(chk.dataset.selFp);
          else selectedFps.delete(chk.dataset.selFp);
          renderTable();
        }
      };
      document.getElementById('rows').addEventListener('click', handleBodyClick);
      document.getElementById('cards').addEventListener('click', handleBodyClick);
    }

    initSelects();
    bindEvents();
    renderAll();
  </script>
</body>
</html>
"""

_PLACEHOLDER_RE = re.compile(
    r"__(META_CSP|SCRIPT_NONCE_ATTR|MODE_JS|REPO_JS|CSRF_JS|JUSTIFICATIONS_JS|POLICY_JS|PAYLOAD_JS|VERSION)__"
)


def render_html(
    report: GateReport,
    *,
    interactive: bool = False,
    repo_label: str = ".",
    csrf_token: str = "",
    script_nonce: str = "",
    policy: PolicyConfig | None = None,
) -> str:
    """Render a self-contained zero-egress warm-paper HTML page using single-pass substitution."""
    replacements = {
        "__META_CSP__": "" if interactive else _STATIC_META_CSP,
        "__SCRIPT_NONCE_ATTR__": f' nonce="{script_nonce}"' if (interactive and script_nonce) else "",
        "__MODE_JS__": "true" if interactive else "false",
        "__REPO_JS__": _safe_json_for_script(repo_label),
        "__CSRF_JS__": _safe_json_for_script(csrf_token if interactive else ""),
        "__JUSTIFICATIONS_JS__": _safe_json_for_script(list(OPENVEX_JUSTIFICATIONS)),
        "__POLICY_JS__": _safe_json_for_script(policy.to_dict() if policy else PolicyConfig().to_dict()),
        "__PAYLOAD_JS__": _safe_json_for_script(report.to_dict()),
        "__VERSION__": __version__,
    }
    return _PLACEHOLDER_RE.sub(lambda m: replacements[m.group(0)], _HTML_TEMPLATE)
