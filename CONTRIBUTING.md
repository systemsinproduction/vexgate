# Contributing to vexgate

Thank you for helping improve `vexgate`!

## Local Setup

`vexgate` targets Python `>=3.11` and intentionally keeps runtime dependencies limited to `PyYAML` plus the Python standard library.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v -W error
```

## Codebase Layout

| Module | Responsibility |
|---|---|
| `src/vexgate/models.py` | Frozen/typed data structures (`Finding`, `FindingCategory`, `Decision`, `GateReport`, `Severity`, `FindingOutcome`) |
| `src/vexgate/config.py` | Fail-closed `.vexgate/config.yaml` policy guardrails (`require_owner`, `max_expiry_days`, `strip_path_prefixes`) |
| `src/vexgate/parsers.py` | SARIF 2.1.0, Trivy, Grype, OSV-Scanner, `npm audit`, `pip-audit` parsers + `vg2_` finding identity and scan coverage |
| `src/vexgate/context.py` | Finds the function around a code finding (`ast` for Python, a small lexer for brace languages, whole file otherwise) |
| `src/vexgate/store.py` | Strict read+write validation, atomic Git-tracked `.vexgate/` persistence, workspace validation, and stale decision pruning |
| `src/vexgate/engine.py` | Fail-closed UTC regression & expiry gate state machine + sticky PR Markdown renderer |
| `src/vexgate/openvex.py` | Spec-compliant OpenVEX v0.2.0 JSON generator (`subcomponents`, dedup, `urn:uuid:`) |
| `src/vexgate/cyclonedx.py` | Spec-compliant CycloneDX VEX 1.5 JSON generator |
| `src/vexgate/ui_assets.py` | Zero-egress warm-paper HTML/CSS/JS renderer (Summary Strip, Bulk Triage, Pagination, MD & PDF export) |
| `src/vexgate/ui_server.py` | Loopback/IPv6 HTTP server with `threading.Lock`, CSRF, `Host`/`Origin` anti-rebinding, and per-response CSP `nonce` |
| `src/vexgate/cli.py` | `vexgate` CLI (`init`, `baseline`, `check`, `decide`, `validate`, `prune`, `export-vex`, `attest`, `report`, `ui`, `demo`) |
| `scripts/build_demo_site.py` | Builds the zero-server, zero-egress interactive browser demo at `docs/index.html` |

## Guidelines

1. **Keep the dependency footprint minimal:** Runtime dependencies MUST stay limited to `PyYAML` + stdlib.
2. **Zero egress:** Never introduce external CDN scripts, fonts, or telemetry calls.
3. **Never overwrite human decisions:** Automated scan commands (`baseline`, `check`) may update `state.json`, never `decisions.yaml`.
4. **Fail closed:** Ambiguous thresholds, invalid YAML/config, expired deadlines, and reappearing fixed findings must block CI by default.
5. **Identity errs on the side of asking again:** If two findings could share a fingerprint, that is a security bug. Asking for one review too many is not. Add a case to `tests/test_finding_identity.py`.
6. **Add tests:** Include unit tests in `tests/` for every parser, gate-engine, CLI, or security change, and rebuild `docs/index.html` (`python scripts/build_demo_site.py`) if UI rendering changes.
