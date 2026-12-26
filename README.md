# vexgate

**Remember security decisions in Git, block CI when a fixed CVE comes back, and export OpenVEX / CycloneDX VEX automatically.**

Works with **Trivy**, **Grype**, **OSV-Scanner**, **`npm audit`**, **`pip-audit`**, **Semgrep**, **Gitleaks**, **Checkov**, **CodeQL**, and any **SARIF 2.1.0** scanner — with **zero server, zero database, zero telemetry/network egress, and one Python dependency (`PyYAML`)**.

> **Try it in your browser (zero install, zero network calls):** [https://systemsinproduction.github.io/vexgate/](https://systemsinproduction.github.io/vexgate/) (or open [docs/index.html](docs/index.html)). Switch between **Day 1**, **Day 5**, and **Day 14**, set decisions live, and watch `.vexgate/decisions.yaml` and OpenVEX v0.2.0 JSON update in real time.

![vexgate Decision Desk catching a REGRESSED Critical CVE and EXPIRED acceptance](docs/assets/vexgate-desk.png)

---

## Why this exists

Free security scanners are stateless — they forget everything your team decided last week:

1. **Alert fatigue:** Every pull request repeats the same false positives or build-only CVEs your team already reviewed.
2. **Silent regressions:** You fix a critical OpenSSL CVE on Tuesday. Two weeks later a base-image revert brings it back, and nothing screams *"this was already fixed!"*
3. **Why ignore files aren't enough:** While Trivy's `.trivyignore.yaml` supports optional `expired_at` dates, it silently fails open on typos (`expiredAt`), only works for Trivy, has **no regression detection (`REGRESSED`)**, **no multi-scanner deduplication**, **no policy TTL guardrails**, **no OpenVEX/CycloneDX VEX export**, and **no visual bulk Decision Desk**.
4. **Private-repo paywalls:** GitHub's native SARIF triage tab costs \$49/active committer/month on private repos, and DefectDojo requires hosting Django + Postgres + Redis + Celery.

`vexgate` solves all four by storing human decisions in Git:

- **`.vexgate/decisions.yaml`** — PR-reviewed human decisions (**rescans never overwrite it**; strictly validated on both read and write).
- **`.vexgate/state.json`** — per-scanner baseline & fix memory so resolved findings trigger **`REGRESSED`** if they ever return.
- **`.vexgate/config.yaml`** *(optional)* — policy guardrails (`require_owner`, `max_expiry_days` per severity, `warn_expiring_days`, `strip_path_prefixes`).

---

## Key Features

- **Cross-scanner deduplication (`vg1_` fingerprints):** Trivy JSON, Trivy SARIF, Grype JSON (with `GHSA` → `CVE` alias matching), OSV-Scanner, `npm audit`, and `pip-audit` all hash to the same canonical `vg1_<12 hex>` ID.
  - **Stability guarantee:** Survives minor/patch bumps (`2.31.0 → 2.31.1`) and mutable container image tags/SHAs (`trivy image app:<git-sha>` normalizes OS packages to `os:<distro>-<track>`), while strictly separating multi-secret lines in the same file, distinct K8s containers, and multi-major-version lockfile packages (`1.x` vs `5.x`).
- **Fail-closed regression & expiry gate:** Always blocks CI on **`REGRESSED`** (even if a stale pre-fix decision stayed in `decisions.yaml`) and **`EXPIRED`** (`accepted_risk` and `under_investigation` both require `expires_on`). Warns proactively with `--warn-expiring-days 7`.
- **Dual VEX Export + Cosign Helper:** Export **OpenVEX v0.2.0** (with `subcomponents` support for `trivy --vex`) or **CycloneDX VEX 1.5**, and generate safe digest-pinned `cosign attest` commands via `vexgate attest`.
- **Zero-Egress Decision Desk (`vexgate ui`):** At-a-glance summary strip, clickable Severity / Category / Hotspot chips, **Bulk Decision checkboxes**, clickable `CVE`/`GHSA`/`Dockerfile` links, pagination, **Download Markdown (`.md`)**, and full-bleed warm-paper **Save PDF**.

---

## Try it locally in 10 seconds

```bash
pip install -e .
vexgate demo
```

Then launch the local zero-egress Decision Desk on that 3-day demo:

```bash
vexgate --root .vexgate-demo ui --as-of 2026-12-14 --label demo-api-service
# Open http://127.0.0.1:8787
```

![vexgate Set Decision modal writing clean YAML decisions to Git](docs/assets/vexgate-triage.png)

---

## Everyday Workflow

```bash
# 1. Initialize .vexgate/ (decisions.yaml, state.json, and .vexgate/.gitignore)
vexgate init

# 2. Record your current main-branch scan baseline (never overwrites decisions.yaml)
vexgate baseline trivy.json semgrep.sarif

# 3. Review alerts & set single or bulk decisions in your browser (or via CLI)
vexgate ui trivy.json semgrep.sarif
vexgate decide vg1_a1b2c3d4e5f6 \
  --status not_affected \
  --justification vulnerable_code_not_in_execute_path \
  --reason "All outbound calls enforce verify=True in our shared HTTP client." \
  --owner @security-team

# 4. Lint .vexgate/ files on PRs without running scanners
vexgate validate

# 5. Run the fail-closed CI gate (exits 1 if blocked, 2 on invalid config)
vexgate check trivy.json semgrep.sarif --fail-on HIGH --warn-expiring-days 7 --markdown

# 6. Export OpenVEX v0.2.0 or CycloneDX VEX 1.5 + Cosign attestation helper
vexgate export-vex --format openvex -o vex.json --author security@example.com --product-id pkg:oci/app@sha256:...
vexgate export-vex --format cyclonedx -o vex.cdx.json --author security@example.com
vexgate attest vex.json --image ghcr.io/org/app@sha256:0123456789abcdef...

# 7. Clean up old decisions for issues fixed >30 days ago (dry-run by default)
vexgate prune --older-than-days 30
vexgate prune --older-than-days 30 --apply
```

---

## Policy Guardrails (`.vexgate/config.yaml`)

Commit an optional `.vexgate/config.yaml` to enforce org-wide rules (unknown keys fail closed with exit `2`):

```yaml
schema_version: 1
fail_on: HIGH
warn_expiring_days: 7
require_owner: true
max_expiry_days:
  CRITICAL: 14
  HIGH: 30
  MEDIUM: 90
  LOW: 180
strip_path_prefixes:
  - "src/"
```

---

## Governance (`CODEOWNERS` + Branch Protection)

Because decisions live in Git, standard GitHub/GitLab branch protection prevents developers from self-approving their own security exceptions. Add this to `.github/CODEOWNERS`:

```text
/.vexgate/decisions.yaml @your-org/security-team
/.vexgate/config.yaml    @your-org/security-team
```

Enable **Require review from Code Owners** on `main`. Any PR adding an exception or relaxing TTL policy automatically requires Security sign-off, while `.vexgate/state.json` stays synced automatically on `main`.

---

## Drop-In GitHub Action (Complete Free Stack)

See [examples/workflows/complete-free-stack.yml](examples/workflows/complete-free-stack.yml) for a full 100%-free-for-orgs workflow combining **Trivy + Semgrep + MIT Gitleaks → `vexgate`** (including sticky PR summary comments and automatic `main` state sync), or drop `vexgate` after any scanner:

```yaml
- name: Run Trivy
  uses: aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1 # v0.35.0
  with:
    image-ref: local/app:${{ github.sha }}
    format: json
    output: trivy.json
    exit-code: "0"

- name: Run vexgate Regression Gate
  id: vexgate
  uses: systemsinproduction/vexgate@v0.1.0
  with:
    scans: |
      trivy.json
      semgrep.sarif
    fail-on: "HIGH"
    warn-expiring-days: "7"
    post-pr-comment: "true"
    html-report: "vexgate-report.html"
```

---

## How the CI Gate Decides

| Outcome | What it means | CI Gate |
|---|---|---|
| **`REGRESSED`** | Previously resolved in `state.json` (or marked `fixed`) and reappeared (stale pre-fix decisions cannot silence it) | **Always blocks CI** |
| **`EXPIRED`** | `accepted_risk` or `under_investigation` passed its UTC `expires_on` date | **Always blocks CI** |
| **`NEW`** | Brand-new finding never seen before | Blocks if `severity >= --fail-on` |
| **`OPEN`** | Known finding that still needs a decision | Blocks if `severity >= --fail-on` (unless `--allow-existing-open`) |
| **`SUPPRESSED`** | Covered by valid `not_affected` or unexpired deadline decision (warns if expiring within `warn_expiring_days`) | Passes quietly |
| **`FIXED`** | Was active for a scanner that ran in this invocation, now gone | Celebrated & locked against comeback |

---

## Supported Scanners

- **SARIF 2.1.0** — Trivy, Grype, Semgrep, Gitleaks, Checkov, CodeQL, Bandit, OSV-Scanner, Prowler
- **Trivy JSON** — `trivy fs / image / config -f json` (Vulnerabilities, Misconfigurations, Secrets, & clean 0-finding reports)
- **Grype JSON** — `grype -o json` (directory & container image scans with `GHSA` → `CVE` alias normalization)
- **OSV-Scanner JSON** — `osv-scanner --format json`
- **`npm audit` JSON (v2)** — `npm audit --json`
- **`pip-audit` JSON** — `pip-audit --format json`

## Security

See [SECURITY.md](SECURITY.md) for our threat model, zero-egress CSP nonce / CSRF / DNS-rebinding protections on `vexgate ui`, and vulnerability disclosure process.

## License

Apache-2.0 — see [LICENSE](LICENSE).
