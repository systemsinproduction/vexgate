# vexgate

**Remember security decisions in Git, block CI when a fixed CVE comes back, and export OpenVEX / CycloneDX VEX automatically.**

Works with **Trivy**, **Grype**, **OSV-Scanner**, **`npm audit`**, **`pip-audit`**, **Semgrep**, **Gitleaks**, **Checkov**, **CodeQL**, and any **SARIF 2.1.0** scanner — with **zero server, zero database, zero telemetry/network egress, and one Python dependency (`PyYAML`)**.

> **Try it in your browser (zero install, zero network calls):** [https://systemsinproduction.github.io/vexgate/](https://systemsinproduction.github.io/vexgate/) (or open [docs/index.html](https://github.com/systemsinproduction/vexgate/blob/main/docs/index.html)). Switch between **Day 1**, **Day 5**, and **Day 14**, set decisions live, and watch `.vexgate/decisions.yaml` and OpenVEX v0.2.0 JSON update in real time.

![vexgate Decision Desk catching a REGRESSED Critical CVE and EXPIRED acceptance](https://raw.githubusercontent.com/systemsinproduction/vexgate/main/docs/assets/vexgate-desk.png)

---

## Why this exists

Free security scanners are stateless — they forget everything your team decided last week:

1. **Alert fatigue:** Every pull request repeats the same false positives or build-only CVEs your team already reviewed.
2. **Silent regressions:** You fix a critical OpenSSL CVE on Tuesday. Two weeks later a base-image revert brings it back, and nothing screams *"this was already fixed!"*
3. **Why ignore files aren't enough:** While Trivy's `.trivyignore.yaml` supports optional `expired_at` dates, it silently fails open on typos (`expiredAt`), only works for Trivy, has **no regression detection (`REGRESSED`)**, **no multi-scanner deduplication**, **no policy TTL guardrails**, **no OpenVEX/CycloneDX VEX export**, and **no visual bulk Decision Desk**.
4. **Private-repo paywalls:** GitHub's native SARIF triage tab costs \$49/active committer/month on private repos, and DefectDojo requires hosting Django + Postgres + Redis + Celery.

**When something else fits better:** if you can run a server and want portfolio-wide SBOM tracking, use [Dependency-Track](https://dependencytrack.org/). If you mainly want one Git file that generates suppression files for several scanners, look at [Vulnlog](https://github.com/vulnlog/vulnlog). `vexgate` is for blocking CI when something you already fixed comes back.

`vexgate` solves all four by storing human decisions in Git:

- **`.vexgate/decisions.yaml`** — PR-reviewed human decisions (**rescans never overwrite it**; strictly validated on both read and write).
- **`.vexgate/state.json`** — per-scanner baseline & fix memory so resolved findings trigger **`REGRESSED`** if they ever return.
- **`.vexgate/config.yaml`** *(optional)* — policy guardrails (`require_owner`, `max_expiry_days` per severity, `warn_expiring_days`, `strip_path_prefixes`).

---

## Key Features

- **One approval covers exactly one finding.** Each category has its own identity ([details](#what-an-approval-covers)), so approving a CVE in `web/` says nothing about `admin/`, and approving one `subprocess.run(cmd, shell=True)` says nothing about the next one.
- **Cross-scanner deduplication for vulnerabilities:** Trivy (JSON and SARIF), Grype JSON, OSV-Scanner, `npm audit`, and `pip-audit` agree on one ID per CVE, package and place. `GHSA` and `PYSEC` IDs are matched to their CVE; `npm audit` only reports `GHSA` IDs, so it needs one other scan to have seen the CVE. In nine digest-pinned public images, Trivy and Grype reported 2,359 vulnerability pairs with the same CVE, package, and version, and vexgate combined every pair ([benchmark](https://github.com/systemsinproduction/vexgate/blob/main/benchmarks/trivy-grype/README.md)).
- **Stable across routine changes:** patch releases (`2.31.0 → 2.31.1`), image tags, and unrelated edits to a file do not reopen decisions. A new major version does.
- **Fail-closed regression & expiry gate:** Always blocks CI on **`REGRESSED`** (even if a stale pre-fix decision stayed in `decisions.yaml`) and **`EXPIRED`** (`accepted_risk`, `under_investigation`, and any approval of a code finding require `expires_on`). Warns proactively with `--warn-expiring-days 7`.
- **Dual VEX Export + Cosign Helper:** Export **OpenVEX v0.2.0** (with `subcomponents` support for `trivy --vex`) or **CycloneDX VEX 1.5**, and generate safe digest-pinned `cosign attest` commands via `vexgate attest`.
- **Zero-Egress Decision Desk (`vexgate ui`):** At-a-glance summary strip, clickable Severity / Category / Hotspot chips, **Bulk Decision checkboxes**, clickable `CVE`/`GHSA`/`Dockerfile` links, pagination, **Download Markdown (`.md`)**, and full-bleed warm-paper **Save PDF**.

---

## Try it locally in 10 seconds

```bash
pip install vexgate
vexgate demo
```

Then launch the local zero-egress Decision Desk on that 3-day demo:

```bash
vexgate --root .vexgate-demo ui --as-of 2026-12-14 --label demo-api-service
# Open http://127.0.0.1:8787
```

![vexgate Set Decision modal writing clean YAML decisions to Git](https://raw.githubusercontent.com/systemsinproduction/vexgate/main/docs/assets/vexgate-triage.png)

---

## Everyday Workflow

```bash
# 1. Initialize .vexgate/ (decisions.yaml, state.json, and .vexgate/.gitignore)
vexgate init

# 2. Record your current main-branch scan baseline (never overwrites decisions.yaml)
vexgate baseline trivy.json semgrep.sarif

# 3. Review alerts & set single or bulk decisions in your browser (or via CLI)
vexgate ui trivy.json semgrep.sarif
vexgate decide vg2_a1b2c3d4e5f60718 \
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
vexgate export-vex --format cyclonedx -o vex.cdx.json --author security@example.com --scope ghcr.io/org/app
vexgate attest vex.json --image ghcr.io/org/app@sha256:0123456789abcdef...

# 7. Clean up old decisions for issues fixed >30 days ago (dry-run by default)
vexgate prune --older-than-days 30
vexgate prune --older-than-days 30 --apply
```

### Saying what was scanned: `FILE::TARGET`

Most reports say what they scanned. Where one does not, vexgate refuses to guess and asks you to add it:

```bash
vexgate check npm-web.json::web/package-lock.json npm-admin.json::admin/package-lock.json
vexgate check pip-audit.json::api/requirements.txt
vexgate check osv-image.json::ghcr.io/org/api   # OSV-Scanner image reports omit the image name
```

`npm audit` and `pip-audit` reports are recognised without it when saved next to their `package-lock.json` or `requirements.txt`. Prefer JSON over SARIF for Trivy and Grype: it says more about what was scanned. Grype SARIF of a subfolder, or without any results, needs a target (`grype.sarif::web`).

---

## What an Approval Covers

| Finding | Identity | Reopens when |
|---|---|---|
| **Vulnerability** | CVE + repo path or image name + package + major version | The package moves to a new major version, file or image |
| **Code (SAST)** | Rule + file + the whole enclosing function + the flagged line | Anything in that function changes, or the same line appears again |
| **Secret** | Rule + file + the secret's value | The value changes |
| **Misconfiguration** | Rule + file + resource + the offending block (image tags ignored) | The block changes or is copied |

- **Code:** run vexgate from the scanned checkout so it can read the source. Python, JavaScript/TypeScript, Java, Kotlin, Go, Rust, C/C++, C#, PHP, Swift, Scala, Groovy, Dart and Objective-C are matched per function; for other languages, and wherever the structure is unclear, the whole file counts. Changes outside that function (a constant, a caller, another file) cannot be detected, which is why these approvals always need a deadline.
- **Secrets:** deleting the line does not close a leaked secret, because it stays in Git history. Revoke it, then record `--status rotated`. When a scanner masks the value (Trivy always does, Gitleaks with `--redact`), vexgate reads it from the checkout and keeps only a hash. If it cannot, only the line number identifies the secret, and `rotated` is not accepted while the finding is still there. Set the `VEXGATE_SECRET_KEY` environment variable (the same value in CI and on laptops) to make secret fingerprints an HMAC, so nobody can use them to test guesses.
- **Advisories:** one that covers several CVEs (such as Amazon's ALAS) keeps its own ID, so deciding one CVE never decides the others.

---

## Policy Guardrails (`.vexgate/config.yaml`)

Commit an optional `.vexgate/config.yaml` to enforce org-wide rules (unknown keys fail closed with exit `2`):

```yaml
schema_version: 1
fail_on: HIGH
block_unknown_severity: true # default; findings without a severity block like serious ones
warn_expiring_days: 7
require_owner: true
max_expiry_days:
  CRITICAL: 14
  HIGH: 30
  MEDIUM: 90
  LOW: 180
strip_path_prefixes:
  - "workspace/"
```

`strip_path_prefixes` is for folders that scanners add, such as a container mount (`docker run -v $PWD:/workspace ... trivy fs /workspace`). If stripping would turn two real files into one path, vexgate stops with an error.

---

## Governance (`CODEOWNERS` + Branch Protection)

Because decisions live in Git, standard GitHub/GitLab branch protection prevents developers from self-approving their own security exceptions. Add this to `.github/CODEOWNERS`:

```text
/.vexgate/decisions.yaml @your-org/security-team
/.vexgate/config.yaml    @your-org/security-team
/.github/workflows/      @your-org/security-team
```

Enable **Require review from Code Owners** on `main`. Any PR adding an exception, relaxing policy, or editing the workflow that runs the gate then needs Security sign-off.

`state.json` is different: it is written by CI, and a PR that could edit it could erase the record of a fix. The [example workflow](https://github.com/systemsinproduction/vexgate/blob/main/examples/workflows/complete-free-stack.yml) keeps it on a separate `vexgate-state` branch that only pushes to `main` update, and the gate ignores any copy in the PR. This also works when `main` only accepts pull requests. To use the same memory locally:

```bash
git fetch origin vexgate-state && git show FETCH_HEAD:state.json > .vexgate/state.json
```

(Add `state.json` to `.vexgate/.gitignore` in that setup.) Without branch protection, committing `state.json` to `main` is fine too.

---

## Drop-In GitHub Action (Complete Free Stack)

See [examples/workflows/complete-free-stack.yml](https://github.com/systemsinproduction/vexgate/blob/main/examples/workflows/complete-free-stack.yml) for a full 100%-free-for-orgs workflow combining **Trivy + Semgrep + MIT Gitleaks → `vexgate`** (including sticky PR summary comments and automatic `main` state sync), or drop `vexgate` after any scanner:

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
  uses: systemsinproduction/vexgate@v0.2.0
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
| **`EXPIRED`** | A decision passed its UTC `expires_on` date, or approves code without one | **Always blocks CI** |
| **`NEW`** | Never seen before, or approved code that has changed since | Blocks if `severity >= --fail-on` |
| **`OPEN`** | Known finding that still needs a decision, or a deleted secret nobody has confirmed as rotated | Blocks if `severity >= --fail-on` (unless `--allow-existing-open`) |
| **`SUPPRESSED`** | Covered by a valid decision (warns if expiring within `warn_expiring_days`) | Passes quietly |
| **`FIXED`** | Was active, a scan looked in the same place again, and it is gone | Celebrated & locked against comeback |

Findings with `UNKNOWN` severity block like serious ones unless `block_unknown_severity: false`.

A scan only marks findings as fixed in what it covered: a Trivy scan of one image leaves other images, the filesystem, and other finding types alone. Some reports do not show their scope, and count as covering everything that scanner found before: SARIF from Semgrep, CodeQL and similar tools (except for rules that did not run), OSV-Scanner, and Trivy reports with no results at all. For those, scan the same things on every run or name the folder with `FILE::TARGET`. A SARIF file that says its run failed is rejected.

---

## Supported Scanners

- **SARIF 2.1.0** — Trivy, Grype, Semgrep, Gitleaks, Checkov, CodeQL, Bandit, OSV-Scanner, Prowler
- **Trivy JSON** — `trivy fs / image / config -f json` (Vulnerabilities, Misconfigurations, Secrets, & clean 0-finding reports)
- **Grype JSON** — `grype -o json` (directory & container image scans with `GHSA` → `CVE` alias normalization)
- **OSV-Scanner JSON** — `osv-scanner --format json`
- **`npm audit` JSON (v2)** — `npm audit --json` (save it next to `package-lock.json`, or use `FILE::TARGET`)
- **`pip-audit` JSON** — `pip-audit --format json` (save it next to `requirements.txt`, or use `FILE::TARGET`)

## Upgrading from 0.1.0

0.1.0 fingerprints (`vg1_…`) could match more than one finding, so an approval could silence something nobody had reviewed. Decisions and state recorded under them are ignored, with a warning:

1. Run `vexgate baseline <scans>` to rebuild `state.json`.
2. Review the findings again with `vexgate ui <scans>`.
3. Run `vexgate prune --apply` to delete the old entries.

## Security

See [SECURITY.md](https://github.com/systemsinproduction/vexgate/blob/main/SECURITY.md) for our threat model, zero-egress CSP nonce / CSRF / DNS-rebinding protections on `vexgate ui`, and vulnerability disclosure process.

## License

Apache-2.0 — see [LICENSE](https://github.com/systemsinproduction/vexgate/blob/main/LICENSE).
