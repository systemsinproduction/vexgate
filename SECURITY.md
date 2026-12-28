# Security Policy

## Design & Security Guarantees

`vexgate` is built to sit inside CI/CD pipelines and security engineering workflows with a minimal, auditable attack surface:

1. **True zero telemetry & zero network egress:** CLI execution, `vexgate ui`, and standalone offline HTML reports make **zero** outbound network requests (no telemetry, no external fonts, no CDN assets).
2. **Single vetted runtime dependency:** Only `PyYAML>=6.0.2,<7.0` is used at runtime, exclusively via `yaml.safe_load` and `yaml.safe_dump` (never arbitrary object deserialization). All other features — including CycloneDX VEX 1.5, policy config, and all 6 native scan parsers — use Python 3.11+ stdlib only. CI audits installed packages against OSV.dev on every push.
3. **Fail-closed validation & regression locks:**
   - `.vexgate/decisions.yaml` and `.vexgate/config.yaml` are strictly validated on **both read and write**; unknown keys, missing review deadlines (`accepted_risk` / `under_investigation` / code approvals), duplicate fingerprints, or invalid CLI flags exit `2`.
   - Stale pre-fix decisions left in `decisions.yaml` cannot silence a `REGRESSED` finding unless a new decision is recorded strictly after `fixed_at` (or `allow_regression: true` is explicitly set in a PR-reviewed change).
   - One decision applies to one finding. A fingerprint includes the image or project path, code approvals include the enclosing function, and identical findings are numbered. History in `state.json` follows exact matches, the same function signature, or the same named resource, never a position in a file. A decision whose readable `rule_id`, `package` or `target` contradicts the finding is ignored.
   - Reports that do not say what they scanned are rejected instead of guessed (`FILE::TARGET`), and unknown severities block by default.
   - Keep `state.json` out of reach of pull requests: the example workflow loads it from a `vexgate-state` branch and discards any copy in the PR.
   - Pair `.vexgate/decisions.yaml`, `.vexgate/config.yaml` and `.github/workflows/` with `.github/CODEOWNERS` and required branch protection reviews to prevent self-approval of security exceptions.
4. **Hardened local Decision Desk (`vexgate ui`):**
   - Binds strictly to loopback (`127.0.0.1`, `localhost`, `::1` with IPv6 `AF_INET6`) unless `--allow-remote` (plus `--public-host` for wildcard binds) is explicitly passed.
   - Enforces `Host` header validation against DNS-rebinding attacks on every request.
   - Protects all mutating endpoints (`POST /api/decide`, `POST /api/decide/bulk`, `DELETE /api/decide/<fp>`) with a per-launch 256-bit CSRF token (`X-Vexgate-Token` checked via `secrets.compare_digest`), `Origin` validation, `Content-Type: application/json` enforcement, a `64 KB` body cap, `threading.Lock` write serialization, and server-side finding metadata lookup.
   - Serves a fresh per-response 128-bit CSP `nonce` (`script-src 'nonce-...'`, **zero** `script-src 'unsafe-inline'`, `font-src 'none'`), zero inline `onclick=`/`oninput=` handlers, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
5. **Untrusted scan & CI safety:**
   - Scan files are capped at `100 MB`; reference URLs are restricted to `http(s)://` in both Python and JS; details are only read from SARIF message text for Trivy, Grype and OSV-Scanner, whose messages follow a fixed format; PR Markdown output escapes HTML/table metacharacters.
   - `action.yml` installs into an isolated `$RUNNER_TEMP/vexgate-venv`, passes all inputs via `env:` with `set -f`, terminates flags with `--` before scan file paths, and posts optional sticky PR comments via JSON stdin file (never shell interpolation).
   - All `.vexgate/` and VEX/HTML writes use atomic same-directory temp file + `fsync` + `os.replace`.

## Known Limits

- A code approval cannot notice changes outside the approved function (a caller, a constant, another file). That is why it always expires.
- Secret fingerprints are plain hashes unless `VEXGATE_SECRET_KEY` is set, so a weak password could be confirmed by guessing.
- Some reports do not say what they covered (see the README). Scanning less than before with those tools can mark findings as fixed too early; when they return they block as `REGRESSED`.
- SARIF files name their own scanner. Only feed vexgate files your CI produced.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) tab on the repository, or email `hello@systemsinproduction.dev` with reproduction steps. We aim to acknowledge reports within 48 hours.
