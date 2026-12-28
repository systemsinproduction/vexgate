"""Command-line interface for vexgate."""
from __future__ import annotations

import argparse
from datetime import date
import json
from pathlib import Path
import re
import shlex
import shutil
# Used strictly with shell=False for opt-in `vexgate attest --exec`.
import subprocess  # nosec B404
import sys

_STRICT_IMAGE_DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")

from vexgate import __version__
from vexgate.cyclonedx import build_cyclonedx_vex, write_cyclonedx_vex
from vexgate.demo_fixtures import write_demo_scans
from vexgate.engine import evaluate_gate, render_markdown
from vexgate.models import (
    Decision,
    DecisionStatus,
    GateReport,
    OPENVEX_JUSTIFICATIONS,
    Severity,
    format_location,
)
from vexgate.openvex import build_openvex, write_openvex
from vexgate.parsers import ScanLoad, load_scan_set
from vexgate.store import DecisionStore, _atomic_write_text, is_legacy_fingerprint, parse_iso_date, usable_records
from vexgate.ui_assets import render_html
from vexgate.ui_server import serve_ui


def _print_table(report: GateReport) -> None:
    c = report.counts()
    banner = "PASS" if report.passed else "FAIL (BLOCKED)"
    print(f"\nvexgate {__version__} — {banner}  (fail-on >= {report.fail_on.value})")
    print(
        f"  REGRESSED: {c['REGRESSED']}  |  EXPIRED: {c['EXPIRED']}  |  NEW: {c['NEW']}  |  "
        f"OPEN: {c['OPEN']}  |  FIXED: {c['FIXED']}  |  SUPPRESSED: {c['SUPPRESSED']}  |  "
        f"EXPIRING SOON: {c['EXPIRING_SOON']}  |  BLOCKING: {c['BLOCKING']}"
    )
    if report.items:
        print("\nFindings:")
        for it in report.items:
            f = it.finding
            blk = " [BLOCKS CI]" if it.blocking else (" [EXPIRING SOON]" if it.expiring_soon else "")
            pkg = f" ({f.package})" if f.package else ""
            print(f"  {it.outcome.value:10s} {f.severity.value:8s} {f.rule_id:24s} {f.fingerprint}  {f.location}{pkg}{blk}")
            if it.note:
                print(f"             -> {it.note}")
    if report.fixed_items:
        print(f"\nResolved since baseline ({len(report.fixed_items)} — locked against regression):")
        for fx in report.fixed_items:
            print(f"  FIXED      {fx.get('severity','UNKNOWN'):8s} {fx['rule_id']:24s} {fx['fingerprint']}  {fx['location']}")
    print()


def _resolve_strip_prefixes(store: DecisionStore, cli_prefixes: list[str] | None) -> tuple[str, ...]:
    pol = store.load_policy()
    if cli_prefixes:
        return tuple(cli_prefixes)
    return pol.strip_path_prefixes


def _load_scans(store: DecisionStore, args: argparse.Namespace) -> ScanLoad:
    """Load the scan files named on the command line and report anything that weakens matching."""
    loaded = load_scan_set(
        args.scans,
        strip_prefixes=_resolve_strip_prefixes(store, args.strip_prefix),
        root=store.root,
        known_aliases=store.alias_map(),
    )
    for note in loaded.warnings:
        print(f"vexgate warning: {note}", file=sys.stderr)
    return loaded


def _warn_legacy(store: DecisionStore, decisions: dict[str, Decision]) -> None:
    old = sum(is_legacy_fingerprint(k) for k in [*decisions, *(store.load_state().get("findings") or {})])
    if old:
        print(
            f"vexgate warning: ignoring {old} vg1_ entr{'y' if old == 1 else 'ies'} from vexgate 0.1.0, whose fingerprints "
            "could match more than one finding. Run `vexgate validate` for how to clean up.",
            file=sys.stderr,
        )


def cmd_init(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    d = store.init()
    print(f"Initialized vexgate store in {d}")
    print(f"  - {store.decisions_path}  (commit to Git: human security decisions)")
    print(f"  - {store.state_path}      (commit to Git: scan state memory for regression detection)")
    print(f"  - {store.gitignore_path}  (keeps local last_scan.json cache out of Git)")
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    store.init()
    loaded = _load_scans(store, args)
    decisions = store.load_decisions(extra_findings=loaded.findings)
    _warn_legacy(store, decisions)
    store.update_state_from_scan(
        loaded.findings,
        coverage=loaded.coverage,
        decisions=decisions,
        prune_missing_scanners=args.prune_missing_scanners,
    )
    store.save_last_scan(loaded.findings, loaded.coverage)
    print(f"Updated baseline state in {store.state_path} with {len(loaded.findings)} active findings.")
    print("Note: .vexgate/decisions.yaml was untouched (rescans never overwrite human decisions).")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    policy = store.load_policy()
    fail_on = Severity.parse_threshold(args.fail_on) if args.fail_on else policy.fail_on
    warn_days = args.warn_expiring_days if args.warn_expiring_days is not None else policy.warn_expiring_days
    if warn_days < 0:
        raise ValueError("--warn-expiring-days must be >= 0.")
    as_of = parse_iso_date(args.as_of) if args.as_of else None

    loaded = _load_scans(store, args)
    findings = loaded.findings
    if args.save_last_scan:
        store.save_last_scan(findings, loaded.coverage)

    decisions = store.load_decisions(policy=policy, extra_findings=findings, as_of=as_of)
    state = store.load_state()
    _warn_legacy(store, decisions)

    report = evaluate_gate(
        findings,
        decisions,
        state,
        fail_on=fail_on,
        allow_existing_open=args.allow_existing_open,
        as_of=as_of,
        warn_expiring_days=warn_days,
        coverage=loaded.coverage,
        prune_missing_scanners=args.prune_missing_scanners,
        block_unknown_severity=policy.block_unknown_severity,
    )

    if args.update_state:
        store.update_state_from_scan(
            findings,
            coverage=loaded.coverage,
            decisions=decisions,
            prune_missing_scanners=args.prune_missing_scanners,
        )

    if args.html:
        html = render_html(report, interactive=False, repo_label=Path(args.root).resolve().name)
        _atomic_write_text(Path(args.html), html)
    if args.markdown_out:
        _atomic_write_text(Path(args.markdown_out), render_markdown(report))

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.markdown:
        print(render_markdown(report))
    else:
        _print_table(report)

    return 0 if report.passed else 1


def cmd_decide(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    store.init()
    policy = store.load_policy()
    fingerprint = args.fingerprint.strip()
    if is_legacy_fingerprint(fingerprint):
        raise ValueError(f"{fingerprint} is a vexgate 0.1.0 fingerprint and no longer matches anything. Re-run `vexgate check`.")
    last_by_fp = {f.fingerprint: f for f in store.load_last_scan()}
    meta = usable_records(store.load_state()).get(fingerprint) or {}
    lf = last_by_fp.get(fingerprint)
    if not lf and not meta and not (args.rule_id and args.target):
        raise ValueError(
            f"{fingerprint} is not in state.json or the last saved scan, so the decision would not say what it is about. "
            "Run `vexgate check --save-last-scan <scan files>` first, or pass --rule-id and --target."
        )

    status = DecisionStatus(args.status.strip().lower())
    dec = Decision(
        fingerprint=fingerprint,
        status=status,
        reason=args.reason.strip(),
        rule_id=args.rule_id or (lf.rule_id if lf else meta.get("rule_id", "")),
        target=args.target or (
            lf.location if lf else format_location(str(meta.get("artifact") or ""), str(meta.get("target") or ""))
        ),
        package=args.package or (lf.package if lf else meta.get("package", "")),
        category=lf.category.value if lf else meta.get("category", ""),
        justification=args.justification or "",
        expires_on=args.expires,
        owner=args.owner or "",
        allow_regression=bool(args.allow_regression),
    )
    sev = lf.severity if lf else (Severity.parse(meta.get("severity")) if meta.get("severity") else None)
    saved = store.upsert_decision(dec, policy=policy, severity=sev)
    print(f"Saved decision for {saved.fingerprint} ({saved.status.value}) -> {store.decisions_path}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    as_of = parse_iso_date(args.as_of) if args.as_of else None
    result = store.validate_workspace(as_of=as_of)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["valid"]:
            print(
                f"vexgate validate: OK ({result['decisions_count']} decisions, "
                f"{result['state_findings_count']} state entries)"
            )
        else:
            print("vexgate validate: FAILED", file=sys.stderr)
            for err in result["errors"]:
                print(f"  ERROR: {err}", file=sys.stderr)
        for warn in result["warnings"]:
            print(f"  WARN:  {warn}")
    return 0 if result["valid"] else 2


def cmd_prune(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    if args.older_than_days < 0:
        raise ValueError("--older-than-days must be >= 0.")
    as_of = parse_iso_date(args.as_of) if args.as_of else None
    result = store.prune_decisions(older_than_days=args.older_than_days, apply=args.apply, as_of=as_of)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        mode = "APPLIED" if args.apply else "DRY-RUN"
        print(f"vexgate prune ({mode}): {result['pruned_count']} candidate(s), {result['remaining_count']} kept")
        for c in result["candidates"]:
            print(f"  - {c['fingerprint']} ({c['rule_id'] or c['status']}): {c['reason']}")
        if not args.apply and result["candidates"]:
            print("Re-run with --apply to remove these entries from .vexgate/decisions.yaml.")
    return 0


def cmd_export_vex(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    decisions = store.load_decisions()
    state = store.load_state()
    last_scan = store.load_last_scan()
    fmt = args.format.strip().lower()
    notes: list[str] = []

    if fmt == "cyclonedx":
        doc = build_cyclonedx_vex(
            decisions,
            state,
            author=args.author,
            product_id=args.product_id,
            doc_id=args.doc_id,
            include_all=args.include_all,
            last_scan=last_scan,
            scope=args.scope,
            notes=notes,
        )
        if args.output:
            p = write_cyclonedx_vex(doc, args.output)
            print(f"Wrote CycloneDX VEX 1.5 ({len(doc['vulnerabilities'])} vulnerabilities) -> {p}")
        else:
            print(json.dumps(doc, indent=2))
    else:
        doc = build_openvex(
            decisions,
            state,
            author=args.author,
            product_id=args.product_id,
            doc_id=args.doc_id,
            include_all=args.include_all,
            last_scan=last_scan,
            scope=args.scope,
            notes=notes,
        )
        if args.output:
            p = write_openvex(doc, args.output)
            print(f"Wrote OpenVEX v0.2.0 ({len(doc['statements'])} statements) -> {p}")
        else:
            print(json.dumps(doc, indent=2))
    if not (doc.get("statements") or doc.get("vulnerabilities")):
        if fmt == "cyclonedx":
            notes.append("the CycloneDX VEX export contains no vulnerabilities yet. There is nothing to attest yet.")
        else:
            notes.append("the export contains no statements, and OpenVEX requires at least one. There is nothing to attest yet.")
    for note in notes:
        print(f"vexgate warning: {note}", file=sys.stderr)
    return 0


def cmd_attest(args: argparse.Namespace) -> int:
    vex_path = Path(args.vex_file)
    if not vex_path.is_file():
        raise FileNotFoundError(f"VEX file not found: {vex_path}")
    raw = json.loads(vex_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid VEX JSON in {vex_path}: expected JSON object.")

    fmt = args.format
    if not fmt:
        if raw.get("bomFormat") == "CycloneDX":
            fmt = "cyclonedx"
        elif "openvex" in str(raw.get("@context") or "").lower():
            fmt = "openvex"
        else:
            raise ValueError(f"Could not detect VEX format in {vex_path}; pass --format openvex|cyclonedx.")

    image = args.image.strip()
    if not image or image.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in image):
        raise ValueError(
            f"Invalid image reference '{args.image}': must be non-empty, cannot start with '-', and cannot contain whitespace or control characters."
        )
    if not args.allow_tag:
        if not _STRICT_IMAGE_DIGEST_RE.match(image):
            raise ValueError(
                f"Image reference '{image}' must be pinned by a valid @sha256:<64 lowercase hex> digest "
                "(or pass --allow-tag explicitly)."
            )
    elif "@sha256:" in image and not _STRICT_IMAGE_DIGEST_RE.match(image):
        raise ValueError(
            f"Image reference '{image}' has a malformed @sha256 digest (expected 64 lowercase hex characters)."
        )

    cosign_type = "openvex" if fmt == "openvex" else "cyclonedx"
    resolved_vex = str(vex_path.resolve())
    argv = ["cosign", "attest", "--predicate", resolved_vex, "--type", cosign_type, "--", image]
    if not args.exec:
        print("Ready to attest (pass --exec to invoke cosign directly):")
        print("  " + " ".join(shlex.quote(a) for a in argv))
        return 0

    cosign_bin = shutil.which("cosign")
    if not cosign_bin:
        raise FileNotFoundError("cosign binary not found on PATH. Install cosign or omit --exec.")
    exec_argv = [cosign_bin, *argv[1:]]
    # Invokes the resolved cosign binary directly with shell=False.
    proc = subprocess.run(exec_argv, shell=False, check=False)  # nosec B603
    return int(proc.returncode)


def cmd_report(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    policy = store.load_policy()
    fail_on = Severity.parse_threshold(args.fail_on) if args.fail_on else policy.fail_on
    warn_days = args.warn_expiring_days if args.warn_expiring_days is not None else policy.warn_expiring_days
    if warn_days < 0:
        raise ValueError("--warn-expiring-days must be >= 0.")
    as_of = parse_iso_date(args.as_of) if args.as_of else None
    if args.scans:
        loaded = _load_scans(store, args)
        findings, coverage = loaded.findings, loaded.coverage
    else:
        findings, coverage = store.load_last_scan(), store.load_last_coverage()

    report = evaluate_gate(
        findings,
        store.load_decisions(policy=policy, extra_findings=findings, as_of=as_of),
        store.load_state(),
        fail_on=fail_on,
        allow_existing_open=args.allow_existing_open,
        as_of=as_of,
        warn_expiring_days=warn_days,
        coverage=coverage,
        block_unknown_severity=policy.block_unknown_severity,
    )
    html = render_html(report, interactive=False, repo_label=Path(args.root).resolve().name)
    out = Path(args.output)
    _atomic_write_text(out, html)
    print(f"Wrote standalone editorial HTML report -> {out}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    store = DecisionStore(args.root)
    store.init()
    policy = store.load_policy()
    fail_on = Severity.parse_threshold(args.fail_on) if args.fail_on else policy.fail_on
    warn_days = args.warn_expiring_days if args.warn_expiring_days is not None else policy.warn_expiring_days
    if warn_days < 0:
        raise ValueError("--warn-expiring-days must be >= 0.")
    if args.scans:
        loaded = _load_scans(store, args)
        findings, coverage = loaded.findings, loaded.coverage
        store.save_last_scan(findings, coverage)
    else:
        findings, coverage = store.load_last_scan(), store.load_last_coverage()
    serve_ui(
        store,
        findings,
        fail_on=fail_on,
        allow_existing_open=args.allow_existing_open,
        as_of=parse_iso_date(args.as_of) if args.as_of else None,
        warn_expiring_days=warn_days,
        coverage=coverage,
        host=args.host,
        port=args.port,
        allow_remote=args.allow_remote,
        public_host=args.public_host,
        repo_label=args.label,
    )
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    demo_root = Path(args.dir).resolve()
    # Always reset .vexgate/ inside the demo workspace so re-runs never accumulate stale decisions
    demo_store_dir = demo_root / ".vexgate"
    if demo_store_dir.exists():
        shutil.rmtree(demo_store_dir)

    scans = write_demo_scans(demo_root / "scans")
    store = DecisionStore(demo_root)
    store.init()

    print("=== ACT 1 (Day 1): Initial Trivy + Semgrep baseline ===")
    day1 = load_scan_set([scans["day1_trivy"], scans["day1_semgrep"]])
    f_day1 = day1.findings
    store.update_state_from_scan(f_day1, timestamp="2026-12-01T10:00:00Z", coverage=day1.coverage)
    by_rule = {f.rule_id: f for f in f_day1}
    print(f"Recorded {len(f_day1)} findings into {store.state_path}")

    print("\n=== ACT 2 (Day 5): Team fixes OpenSSL & SQLi, sets Requests not_affected & urllib3 accepted until 2026-12-10 ===")
    req_f = by_rule["CVE-2024-35195"]
    url_f = by_rule["CVE-2024-37891"]
    store.upsert_decision(
        Decision(
            fingerprint=req_f.fingerprint,
            status=DecisionStatus.NOT_AFFECTED,
            rule_id=req_f.rule_id,
            target=req_f.location,
            package=req_f.package,
            category=req_f.category.value,
            justification="vulnerable_code_not_in_execute_path",
            reason="All outbound requests enforce verify=True via shared HTTP client wrapper.",
            owner="@security-team",
            decided_at="2026-12-05T12:00:00Z",
        ),
        as_of=date(2026, 12, 5),
    )
    store.upsert_decision(
        Decision(
            fingerprint=url_f.fingerprint,
            status=DecisionStatus.ACCEPTED_RISK,
            rule_id=url_f.rule_id,
            target=url_f.location,
            package=url_f.package,
            category=url_f.category.value,
            expires_on="2026-12-10",
            reason="No outbound HTTP proxy used; upgrading urllib3 in next sprint.",
            owner="@platform",
            decided_at="2026-12-05T12:00:00Z",
        ),
        as_of=date(2026, 12, 5),
    )
    day5 = load_scan_set([scans["day5_trivy"], scans["day5_semgrep"]])
    rep5 = evaluate_gate(
        day5.findings,
        store.load_decisions(as_of=date(2026, 12, 5)),
        store.load_state(),
        as_of=date(2026, 12, 5),
        coverage=day5.coverage,
    )
    _print_table(rep5)
    store.update_state_from_scan(day5.findings, timestamp="2026-12-05T15:00:00Z", coverage=day5.coverage)

    print("=== ACT 3 (Day 14): Base image accidentally reverts OpenSSL + urllib3 acceptance expired + 1 new CVE ===")
    day14 = load_scan_set([scans["day14_trivy"], scans["day5_semgrep"]])
    f_day14 = day14.findings
    store.save_last_scan(f_day14, day14.coverage)
    rep14 = evaluate_gate(
        f_day14,
        store.load_decisions(as_of=date(2026, 12, 14)),
        store.load_state(),
        as_of=date(2026, 12, 14),
        coverage=day14.coverage,
    )
    _print_table(rep14)

    vex_path = write_openvex(
        build_openvex(store.load_decisions(as_of=date(2026, 12, 14)), store.load_state(), last_scan=f_day14, as_of=date(2026, 12, 14)),
        demo_root / "vex.json",
    )
    html_path = demo_root / "report.html"
    _atomic_write_text(html_path, render_html(rep14, interactive=False, repo_label="demo-api-service"))
    print(f"Generated OpenVEX v0.2.0 -> {vex_path}")
    print(f"Generated HTML report    -> {html_path}")
    print(f"Launch interactive UI    -> vexgate --root {demo_root} ui --as-of 2026-12-14 --label demo-api-service")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vexgate",
        description="Git-native decision memory, OpenVEX/CycloneDX VEX generator, and fail-closed regression gate for SARIF, Trivy, Grype, OSV-Scanner, npm audit, and pip-audit.",
    )
    p.add_argument("--version", action="version", version=f"vexgate {__version__}")
    p.add_argument("--root", default=".", help="Repository root containing .vexgate/ (default: current directory)")
    sub = p.add_subparsers(dest="command", required=True)

    sp_init = sub.add_parser("init", help="Initialize .vexgate/decisions.yaml, state.json, and .gitignore")
    sp_init.set_defaults(func=cmd_init)

    sp_base = sub.add_parser("baseline", help="Record a clean scan into .vexgate/state.json without touching decisions.yaml")
    sp_base.add_argument("scans", nargs="+", help="One or more scan files. Use FILE::TARGET to say what was scanned (image name, folder or lockfile)")
    sp_base.add_argument("--strip-prefix", action="append", default=[], help="Strip leading path prefix (e.g. src/)")
    sp_base.add_argument("--prune-missing-scanners", action="store_true", help="Mark findings from scanners not in this run as fixed")
    sp_base.set_defaults(func=cmd_baseline)

    sp_chk = sub.add_parser("check", help="Evaluate scans against decision memory & regression gate (exits 1 if blocked)")
    sp_chk.add_argument("scans", nargs="+", help="One or more scan files. Use FILE::TARGET to say what was scanned (image name, folder or lockfile)")
    sp_chk.add_argument("--fail-on", default=None, help="Minimum severity to block on for unreviewed findings (CRITICAL|HIGH|MEDIUM|LOW)")
    sp_chk.add_argument("--allow-existing-open", action="store_true", help="Do not block on pre-existing OPEN findings (still blocks REGRESSED, EXPIRED, NEW)")
    sp_chk.add_argument("--update-state", action="store_true", help="Update .vexgate/state.json after evaluating (use on main branch)")
    sp_chk.add_argument("--save-last-scan", action="store_true", help="Also cache raw scan findings in .vexgate/last_scan.json")
    sp_chk.add_argument("--prune-missing-scanners", action="store_true", help="Mark findings from scanners not in this run as fixed")
    sp_chk.add_argument("--warn-expiring-days", type=int, default=None, help="Warn on decisions expiring within N days (default: 7, 0 disables)")
    sp_chk.add_argument("--strip-prefix", action="append", default=[], help="Strip leading path prefix (e.g. src/)")
    sp_chk.add_argument("--markdown", action="store_true", help="Print GitHub PR comment Markdown summary")
    sp_chk.add_argument("--markdown-out", help="Also write the Markdown summary to this path")
    sp_chk.add_argument("--json", action="store_true", help="Print full GateReport JSON")
    sp_chk.add_argument("--html", help="Also write a standalone offline HTML report to this path")
    sp_chk.add_argument("--as-of", help="Evaluate expiry dates as of YYYY-MM-DD (default: UTC today)")
    sp_chk.set_defaults(func=cmd_check)

    sp_dec = sub.add_parser("decide", help="Record a human security decision in .vexgate/decisions.yaml")
    sp_dec.add_argument("fingerprint", help="Finding fingerprint (e.g. vg2_a1b2c3d4e5f60718)")
    sp_dec.add_argument("--status", required=True, choices=[s.value for s in DecisionStatus])
    sp_dec.add_argument("--reason", required=True, help="Human rationale committed to Git")
    sp_dec.add_argument("--justification", choices=list(OPENVEX_JUSTIFICATIONS), help="OpenVEX justification (for not_affected; omitted from VEX exports when not given)")
    sp_dec.add_argument("--expires", help="Review deadline YYYY-MM-DD (required for accepted_risk, under_investigation, and not_affected on code findings)")
    sp_dec.add_argument("--owner", default="", help="Owner handle or team")
    sp_dec.add_argument("--allow-regression", action="store_true", help="Explicitly allow suppressing a previously fixed finding")
    sp_dec.add_argument("--rule-id", default="")
    sp_dec.add_argument("--target", default="")
    sp_dec.add_argument("--package", default="")
    sp_dec.set_defaults(func=cmd_decide)

    sp_val = sub.add_parser("validate", help="Validate .vexgate/config.yaml, decisions.yaml, and state.json (zero scans needed)")
    sp_val.add_argument("--as-of", help="Check expiry warnings as of YYYY-MM-DD (default: UTC today)")
    sp_val.add_argument("--json", action="store_true", help="Output validation result as JSON")
    sp_val.set_defaults(func=cmd_validate)

    sp_prn = sub.add_parser("prune", help="Find or remove stale decisions for long-fixed or untracked findings")
    sp_prn.add_argument("--older-than-days", type=int, default=30, help="Prune decisions fixed more than N days ago (default: 30)")
    sp_prn.add_argument("--apply", action="store_true", help="Actually write pruned .vexgate/decisions.yaml (default is dry-run)")
    sp_prn.add_argument("--as-of", help="Evaluate age as of YYYY-MM-DD (default: UTC today)")
    sp_prn.add_argument("--json", action="store_true", help="Output prune report as JSON")
    sp_prn.set_defaults(func=cmd_prune)

    sp_vex = sub.add_parser("export-vex", help="Export .vexgate/decisions.yaml as OpenVEX v0.2.0 or CycloneDX VEX 1.5 JSON")
    sp_vex.add_argument("--format", default="openvex", choices=["openvex", "cyclonedx"], help="VEX output format (default: openvex)")
    sp_vex.add_argument("-o", "--output", help="Output file path (prints to stdout if omitted)")
    sp_vex.add_argument("--author", default="vexgate", help="VEX author string")
    sp_vex.add_argument("--product-id", default=None, help="Product PURL (emits OpenVEX subcomponents when finding has a package PURL)")
    sp_vex.add_argument("--scope", default=None, help="Only export decisions about this image or folder (e.g. ghcr.io/org/api or web)")
    sp_vex.add_argument("--doc-id", default=None, help="Optional explicit document @id / serialNumber")
    sp_vex.add_argument("--include-all", action="store_true", help="Also include non-CVE SAST/misconfig/secret decisions")
    sp_vex.set_defaults(func=cmd_export_vex)

    sp_att = sub.add_parser("attest", help="Print (or with --exec, run) a cosign attest command for an OpenVEX/CycloneDX file")
    sp_att.add_argument("vex_file", help="Path to generated OpenVEX or CycloneDX VEX JSON file")
    sp_att.add_argument("--image", required=True, help="Container image reference pinned by @sha256:<digest>")
    sp_att.add_argument("--format", choices=["openvex", "cyclonedx"], default=None, help="VEX format (auto-detected if omitted)")
    sp_att.add_argument("--allow-tag", action="store_true", help="Allow mutable tag reference instead of @sha256: digest")
    sp_att.add_argument("--exec", action="store_true", help="Execute cosign directly via subprocess (shell=False)")
    sp_att.set_defaults(func=cmd_attest)

    sp_rep = sub.add_parser("report", help="Generate a standalone zero-egress offline HTML report")
    sp_rep.add_argument("scans", nargs="*", help="Scan files (defaults to last saved scan)")
    sp_rep.add_argument("-o", "--output", default="vexgate-report.html", help="Output HTML file path")
    sp_rep.add_argument("--fail-on", default=None)
    sp_rep.add_argument("--allow-existing-open", action="store_true")
    sp_rep.add_argument("--warn-expiring-days", type=int, default=None)
    sp_rep.add_argument("--strip-prefix", action="append", default=[])
    sp_rep.add_argument("--as-of")
    sp_rep.set_defaults(func=cmd_report)

    sp_ui = sub.add_parser("ui", help="Launch local zero-egress Decision Desk UI to edit .vexgate/decisions.yaml")
    sp_ui.add_argument("scans", nargs="*", help="Scan files (defaults to last saved scan)")
    sp_ui.add_argument("--host", default="127.0.0.1", help="Loopback bind address (default: 127.0.0.1)")
    sp_ui.add_argument("--port", type=int, default=8787, help="Local port (default: 8787)")
    sp_ui.add_argument("--allow-remote", action="store_true", help="Explicitly permit binding --host outside loopback")
    sp_ui.add_argument("--public-host", default=None, help="Allowed external Host header when using --allow-remote")
    sp_ui.add_argument("--label", default=None, help="Optional workspace label displayed in the UI header")
    sp_ui.add_argument("--fail-on", default=None)
    sp_ui.add_argument("--allow-existing-open", action="store_true")
    sp_ui.add_argument("--warn-expiring-days", type=int, default=None)
    sp_ui.add_argument("--strip-prefix", action="append", default=[])
    sp_ui.add_argument("--as-of")
    sp_ui.set_defaults(func=cmd_ui)

    sp_demo = sub.add_parser("demo", help="Run a realistic 3-day demo showing REGRESSED + EXPIRED + OpenVEX in action")
    sp_demo.add_argument("--dir", default=".vexgate-demo", help="Directory for demo workspace (default: .vexgate-demo)")
    sp_demo.set_defaults(func=cmd_demo)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"vexgate error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
