# Do Trivy and Grype findings become one in vexgate?

Trivy and Grype often report the same vulnerability. If a tool treats the two reports as two findings, people review everything twice, and a decision made for one scanner does not count for the other. This benchmark checks how often vexgate gives both reports the same ID.

**Result: both scanners reported 2,359 of the same vulnerabilities in nine public container images, and vexgate 0.2.0 combined every pair into one finding.**

Measured on 2026-12-30 with Trivy 0.77.0, Grype 0.124.0, and their databases of that day.

| Image (linux/amd64) | Trivy | Grype | Reported by both | One finding |
| --- | ---: | ---: | ---: | ---: |
| `alpine:3.12.0` | 48 | 165 | 48 | 48 |
| `debian:11.0-slim` | 715 | 439 | 436 | 436 |
| `nginx:1.21.0-alpine` | 95 | 320 | 95 | 95 |
| `node:16.13.0-bullseye-slim` | 772 | 589 | 492 | 492 |
| `node:18.12.0-alpine3.16` | 94 | 268 | 93 | 93 |
| `python:3.9.0-alpine3.12` | 86 | 335 | 86 | 86 |
| `python:3.9.16-slim-bullseye` | 847 | 557 | 469 | 469 |
| `ruby:2.7.4-slim-bullseye` | 16,401 | 661 | 638 | 638 |
| `ubuntu:20.04` | 2 | 289 | 2 | 2 |
| **Total** | | | **2,359** | **2,359** |

## How it is counted

- "Reported by both" comes from the scanners' own JSON, without vexgate: the same CVE, the same package (ignoring spelling differences such as PyYAML and pyyaml), and the same installed version. Grype often leads with a GHSA number and names the CVE next to it. Both count.
- "One finding" means that vexgate gives the two reports the same ID, and that loading them together adds no second one.
- No two different CVEs or packages got the same ID.

## What it does not show

- **Most of these matches are the easy kind.** 2,182 of them are Debian, Alpine, and Ubuntu packages, which both scanners name in the same way. The other 177 are npm, Python, and Ruby packages. For 175 of those, Grype leads with a GHSA number, which vexgate has to match to the CVE.
- **It does not say which scanner is right.** What only one of them reports stays a finding of its own. Raw totals can differ a lot. In ruby:2.7.4-slim-bullseye, 15,366 of Trivy's 16,401 results are for linux-libc-dev, a package that Grype leaves out by default. In ubuntu:20.04, Grype also lists 287 vulnerabilities without a fix, which Trivy leaves out.
- **Only exact agreement counts as "both".** One more CVE is in both reports, but for different packages: CVE-2023-45853 in the Ruby image, where Trivy lists `zlib1g` and Grype only `zlib1g-dev`. vexgate keeps the two apart.
- Go and Java packages, folders, and SARIF reports are not part of this benchmark.

## Run it yourself

You need Docker, Python 3.11 or newer, and about 15 minutes.

```bash
pip install vexgate==0.2.0
cd benchmarks/trivy-grype
./scan.sh            # scans the images listed in images.txt
python3 compare.py   # prints the table above, and fails on any uncombined pair or ID collision
```

The images are fixed by their digest, but the scanners' databases change every day, so your numbers can differ from these. If the script lists a pair as not combined, please open an issue.
