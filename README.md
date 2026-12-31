# remedify

[![CI](https://github.com/higakikeita/remedify/actions/workflows/ci.yml/badge.svg)](https://github.com/higakikeita/remedify/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](remedify.py)
[![PyPI](https://img.shields.io/pypi/v/remedify.svg)](https://pypi.org/project/remedify/)

> **remedify decides the fix.**
> Detection is a solved problem — plenty of scanners tell you *what* is vulnerable and *which* version fixes it. The unsolved step is the decision after that: _what exactly do we change, on this OS, in this context — and what do we deliberately leave alone?_ remedify makes that decision deterministically, for whatever scanner you already run, and writes it down as a plan you can review, approve, execute, and verify.

![remedify demo](docs/remedify-demo.gif)

_90-second walkthrough: a Trivy/Sysdig finding → remedify → the exact `apt`/`dnf`/`apk` command → rescan & verify. Re-record with [`demo/demo.sh`](demo/demo.sh)._

After triage, every team hits the same wall: _"so what exact command do I run, on **this** OS, for each of these?"_ — and today the answer is "go read the Ubuntu / RHEL / Amazon Linux docs, package by package, by hand."

**remedify** owns that decision. It takes vulnerability scan results (Trivy, Grype, OSV-Scanner, or Sysdig — API, JSON, and CSV) and decides, per environment, the concrete remediation:

```
$ trivy rootfs --format json -o scan.json /
$ remedify scan.json
```

```markdown
## libssl3  `HIGH`
- Installed: `3.0.2-0ubuntu1.15` -> Fix: `3.0.2-0ubuntu1.18`
- CVEs: CVE-2024-5535, CVE-2024-6119
- **Vendor backport (Ubuntu)**: the fixed version is a distro backport — it will
  not match the upstream version number. Trust the vendor advisory below.

    apt-get install --only-upgrade libssl3=3.0.2-0ubuntu1.18

- ⚠️ Restart services that link against OpenSSL (nginx, sshd, etc.).
- Advisories: [Ubuntu USN](https://ubuntu.com/security/notices/USN-6986-1)
```

## Why remedify

- **It's its own category — not a scanner add-on.** Input is abstracted across Trivy, Grype, OSV-Scanner, and Sysdig (JSON / CSV / API), plus an MCP server: the scanner is interchangeable, the *decision* is the product. remedify is not "a Trivy tool".
- **Deterministic, never generative.** remedify never asks an AI to *invent* a fix. Every decision is derived from the scanner's fix version and distro packaging rules, so the same input always yields the same plan. AI's job is to *explain* the decision and wire it into your workflow — never to guess the patch. That division of labor is the durable differentiator, and why you can paste the output straight into a change ticket.
- **Built for the people who triage findings** — Security / SOC / vulnerability-management teams who need to hand developers or SREs the exact remediation, not another list of CVEs.
- **Scope, honestly.** copa patches container images in place; remedify decides how to patch *everything else* — hosts, VMs, and images alike — and stops at the decision. It never applies changes itself.

## The decision remedify makes

Vulnerability management is a chain: **detect → prioritize → decide → execute → verify**. Scanners own detection, risk platforms own prioritization, and configuration tools own execution. remedify owns the missing link — the decision — and closes the loop with verification:

| Decision | What remedify decides |
|---|---|
| What to change | The exact package and fixed version, consolidated per source package |
| How to change it here | The distro-correct command (`apt` / `dnf` / `apk` / `zypper`), or rebuild advice for images and language packages |
| What else it touches | Service restarts, reboot requirements, EOL / ESM constraints |
| What to leave alone | Findings with no fix (reported, never dropped) and already-triaged findings suppressed via OpenVEX / ignore-lists, with their reason |
| In what order | Severity plus runtime signals (KEV, exploit availability, package in use) |
| Whether it worked | Before/after verify diff, with a CI gate (`--fail-on`) |

The output is the decision record: Markdown for humans, shell / Ansible for execution, JSON for systems. Same input, same decision, every time — auditable in a change ticket and reproducible in CI.

Verification lives here too, not in a separate tool: remedify decided the fix, so remedify diffs the before/after scans and proves what closed (`--baseline`). What it does not do is explain *why* the residual findings remain — that is [WhyQ](https://github.com/higakikeita/whyq)'s job, and the verify report hands the residuals over to it explicitly (`explanation_handoff` in JSON).

## Quick start

```bash
pip install remedify          # from PyPI
# or zero-install: git clone https://github.com/higakikeita/remedify && cd remedify

# 1. From Trivy
trivy image --format json -o scan.json nginx:latest
python3 remedify.py scan.json                             # Markdown report
python3 remedify.py scan.json --format shell > fix.sh     # reviewable fix script
python3 remedify.py scan.json --min-severity HIGH --format json   # for CI/automation

# Silence findings you've already triaged (kept out of the plan, listed as
# Suppressed with a reason — never silently dropped):
python3 remedify.py scan.json --vex openvex.json          # OpenVEX not_affected/fixed
python3 remedify.py scan.json --ignore .remedifyignore    # CVE- or package-scoped

# 2. Straight from the Sysdig VM API (needs a Secure API token)
export SYSDIG_API_TOKEN=<token>
python3 remedify.py --from-sysdig --api-url https://us2.app.sysdig.com
python3 remedify.py --from-sysdig --api-url ... --limit 20   # 20 workloads, one report

# 2b. From Grype or OSV-Scanner
grype myapp:1.0 -o json | python3 remedify.py -
osv-scanner --format json -r . | python3 remedify.py -

# 3. From a Sysdig vulnerability report CSV export
python3 remedify.py report.csv --os ubuntu:22.04
```

## As a Trivy plugin

Run remedify directly from Trivy — findings flow straight into a remediation plan:

```bash
trivy plugin install github.com/higakikeita/remedify

# Trivy scans, then pipes the report to remedify (output-plugin mode):
trivy image --format json --output plugin=remedify nginx:latest

# pass remedify flags through --output-plugin-arg:
trivy image --format json --output plugin=remedify \
  --output-plugin-arg "--format=shell" nginx:latest > fix.sh

# or hand it a saved scan:
trivy remedify scan.json
```

Zero-dependency: the plugin is the same single Python file, so it installs on any platform without a build step.

No dependencies — any Python 3.9+ runs it as-is.

## As a GitHub Action

Drop remedify into CI: scan with Trivy, and the remediation plan lands as a
PR comment (updated in place on every push, not re-posted) and in the Job
Summary. Optionally gate the job on severity.

```yaml
name: vulnerability remediation plan
on: pull_request

permissions:
  contents: read
  pull-requests: write   # for the PR comment

jobs:
  remedify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Scan with Trivy
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: image
          image-ref: my-app:${{ github.sha }}
          format: json
          output: trivy.json
      - name: Remediation plan
        uses: higakikeita/remedify@v0.14.0
        with:
          scan-file: trivy.json
          min-severity: HIGH     # optional: filter fix steps
          fail-on: CRITICAL      # optional: fail the job on CRITICAL+
          # comment: "false"     # optional: Job Summary only, no PR comment
```

Inputs: `scan-file` (required; Trivy/Grype/OSV-Scanner/Sysdig, auto-detected),
`min-severity`, `fail-on`, `comment` (default `true`), `github-token`
(default `${{ github.token }}`). The plan is also available outside Actions
via `python3 remedify.py scan.json --format pr-comment`.

## Not on GitHub? SARIF, GitLab CI, pre-commit

remedify is vendor-neutral: the decision travels in standard formats.

- **SARIF 2.1.0**: `python3 remedify.py scan.json --format sarif > remedify.sarif`
  — read by GitHub Code Scanning, GitLab, Azure DevOps, and generic tooling.
  Fix commands, from/to versions, restart guidance, and no-fix/suppressed
  reasons ride along in result properties; suppressed findings carry a SARIF
  `suppressions` entry instead of disappearing.
- **CycloneDX VEX**: `python3 remedify.py scan.json --format cyclonedx-vex > remedify.vex.json`
  — the plan as exploitability statements for SBOM/VEX consumers
  (Dependency-Track, Trivy, GUAC). Fix steps stay `exploitable` with
  `response: ["update"]` and the exact command in `recommendation` until
  the fix actually lands; no-fix findings stay `in_triage` with their
  reason, and operator-suppressed findings are `not_affected` with the
  triage reason attached. See [docs/vex-output.md](docs/vex-output.md).
- **GitLab CI**: copy the job from [`templates/gitlab-ci.yml`](templates/gitlab-ci.yml)
  (Trivy scan → remedify → SARIF + Markdown artifacts).
- **pre-commit**: add the `remedify` hook from this repo
  (`.pre-commit-hooks.yaml`) and point it at your scan file, e.g. with
  `args: [--fail-on, CRITICAL]` as a commit-time gate.
- **Docker**: no Python on the box? Mount the directory holding your scan
  file and run the image (published to GHCR on release tags; until the first
  tagged publish, `docker build -t remedify .` from a clone works the same):

  ```bash
  docker run --rm -v "$PWD:/work" ghcr.io/higakikeita/remedify:latest scan.json
  docker run --rm -v "$PWD:/work" ghcr.io/higakikeita/remedify:latest \
      scan.json --format shell > fix.sh
  ```

## Why not just use copa?

[Copacetic](https://project-copacetic.github.io/copacetic/website/) is excellent — for **container images**. It patches an image directly by adding a patch layer, no rebuild needed. remedify covers what copa doesn't:

| | copa | remedify |
|---|---|---|
| Container images | ✅ patches directly | ✅ deterministic plan |
| **Hosts / VMs / bare metal** | ❌ | ✅ per-distro commands |
| Backport explanation (fixed version ≠ upstream) | ❌ | ✅ |
| Reboot / service-restart guidance | ❌ | ✅ |
| Language packages (Java/npm/Go…) | ❌ | ✅ update + rebuild steps |
| Ansible playbook / CI gate output | ❌ | ✅ |

They are complementary: containers with a registry workflow → copa; **hosts, language packages, and automation pipelines → remedify**.

## Features

- **Inputs** (auto-detected): Trivy JSON (`trivy image|fs|rootfs --format json`), **Sysdig scan-result JSON** (sysdig-cli-scanner / VM API), **Grype JSON**, **OSV-Scanner JSON**, **Sysdig vulnerability report CSV exports** (header names matched flexibly — pass `--os ubuntu:22.04` if your export lacks an OS column), **generic JSON** (any scanner converted to the [public schema](docs/generic-input.md)), or **live from the Sysdig VM API** (`--from-sysdig --api-url https://us2.app.sysdig.com` with `SYSDIG_API_TOKEN`; validated against a live tenant)
- **Sysdig numeric severity**: if a Sysdig finding carries only a *numeric* severity, remedify reports it as `UNKNOWN` and keeps the original number (`severity_raw`) instead of guessing the scale — the numeric mapping has not been verified against a real tenant, and a wrong guess could silently drop a true Critical. UNKNOWN findings are never filtered out by `--min-severity`, and `--fail-on` warns about them instead of passing silently.
- **Priority signals**: steps are sorted by severity + 🚨 CISA KEV (known exploited), public exploit available, and **package in use at runtime**, so you fix what attackers can actually reach first. KEV membership comes from a vendored offline snapshot of the CISA catalog (`kev_data.json`, refreshed weekly by CI), so **every** input format — Trivy, Grype, OSV-Scanner, generic — gets the same signal, not only scanners that flag KEV themselves; a scanner's own KEV flag is always respected
- **Application dependencies (lang-pkgs)**: Java/npm/pip/Go/Ruby/PHP/Rust/.NET findings get ecosystem-specific fix instructions (update pom.xml / `npm install pkg@ver` / etc. + rebuild) — the class of finding neither OS package managers nor copa can fix
- **Distro-aware commands**: apt (Ubuntu/Debian), dnf/yum (RHEL/Rocky/Alma/Amazon/Fedora), apk (Alpine), zypper (SUSE)
- **Consolidated steps**: binary packages from one source package (e.g. e2fsprogs + libcom-err2 + libext2fs2 + libss2) become **one** command, not four
- **"No fix available" section**: findings without a fixed version are reported with their vendor status (`affected`, `will_not_fix`, `end_of_life`) — never silently dropped
- **EOL awareness**: detects end-of-life distro versions and warns when fixes require ESM enrollment or an OS migration. In image context (`--context image`), an EOL OS — or findings with no fix in the current release — also gets a computed **base-image tag recommendation** (e.g. `ubuntu:22.04` → `ubuntu:24.04`, LTS only; `debian:11` → `debian:12`) from the vendored endoflife.date snapshot, in Markdown, PR comment, JSON (`base_image`), and the decision record. When the snapshot has no data for the OS, remedify says the recommendation was not computed instead of guessing
- **Manifest diff**: `--format manifest-diff` renders language-package fixes as unified diff against `package.json` / `requirements.txt` / `go.mod` / `pom.xml` / `Gemfile` / `composer.json` / `Cargo.toml` / `.csproj`. Pass the real file with `--manifest package.json` (repeatable) for an applyable diff; without it you get clearly labelled minimal fragments. OS packages and no-fix findings are listed as not-covered with reasons, never dropped — this is the foundation for PR-generating automation
- **Backport detection**: flags vendor backports (`~ubuntu`, `.el9`, `.amzn2`, `+esm`, `+deb`) and explains why the version won't match upstream
- **Operational hints**: kernel → reboot required; glibc → reboot recommended; OpenSSL → restart linked services
- **Advisory surfacing**: vendor sources first (USN, RHSA, ALAS, DSA), NVD as fallback, near-duplicates collapsed
- **Four output formats**: Markdown report, executable shell script, JSON, Ansible playbook
- **Zero dependencies**: single-file Python, stdlib only

## What you get

**1. A prioritized Markdown report** — consolidated steps instead of per-package noise:

```markdown
# Remediation plan: `prod-web-host (ubuntu 18.04)`

- **Remediation steps**: 1 (covering 4 packages)
- **No fix available**: 1 packages

> ⚠️ **EOL**: Ubuntu 18.04 standard repositories no longer receive security
> updates. Fixes for many CVEs require Ubuntu Pro (ESM).

## e2fsprogs (+3 related packages)  `MEDIUM`

- Packages: `e2fsprogs`, `libcom-err2`, `libext2fs2`, `libss2` (same source, one update)
- Installed: `1.44.1-1ubuntu1.1` -> Fix: `1.44.1-1ubuntu1.2`
- **Vendor backport (Ubuntu)**: fixed version won't match upstream — trust the advisory.

    apt-get install --only-upgrade e2fsprogs=1.44.1-1ubuntu1.2 libcom-err2=1.44.1-1ubuntu1.2 ...

- Advisories: [Ubuntu USN](https://ubuntu.com/security/notices/USN-4142-1)

## No fix available

- **bash** `LOW` (CVE-2019-18276) — No vendor fix released yet
```

**2. A reviewable shell script** (`--format shell`) — commented, `set -euo pipefail`, reboot reminder at the end:

```bash
#!/usr/bin/env bash
# Review before running. Run as root or with sudo.
apt-get update

# e2fsprogs, libcom-err2, ... 1.44.1-1ubuntu1.1 -> 1.44.1-1ubuntu1.2 [MEDIUM] CVE-2019-5094
#   NOTE: Ubuntu vendor backport — version differs from upstream
apt-get install --only-upgrade e2fsprogs=1.44.1-1ubuntu1.2 ...
```

The script is **fail-fast** (`set -euo pipefail`): the first failing command
stops it, and later steps are not attempted. That is deliberate — a
half-applied plan should not silently continue past an error. Fix or remove
the failing step, then re-run the script; steps that already succeeded are
safe to run again, because the pinned installs become no-ops.

Before applying anything, the script also runs a **fix-reachability
preflight**: every pinned fix version is checked against the configured
repositories (`apt-cache madison`, `dnf list --available`, `apk policy`,
`zypper search`), all unreachable pins are listed, and the script aborts
without changing the system if any check fails — repositories move on and
drop superseded versions, and a half-applied plan is worse than none.
Ansible output gets the same checks as tasks before the fix tasks. Pass
`--no-preflight` to skip the check (e.g. fixes staged in a local repo).

When a fix crosses a **major version boundary** (or a pre-1.0 minor
boundary, which semver treats as breaking), every output format flags it
with a warning to review the upstream changelog and test first — closing
the CVE should not silently break the workload.

**3. Machine-readable JSON** (`--format json`) — feed it to your ticketing system, chatbot, or AI agent.

**4. An Ansible playbook** (`--format ansible`) — the same plan as tasks you can review, commit, and run through your existing automation.

## Use from AI agents (MCP)

remedify ships an MCP server (`remedify_mcp.py`, zero dependencies) so AI
agents get **deterministic** remediation plans instead of generating their
own commands. Claude Desktop config:

```json
"mcpServers": {
  "remedify": {
    "command": "python3",
    "args": ["/path/to/remedify/remedify_mcp.py"],
    "env": { "SYSDIG_API_TOKEN": "..." }
  }
}
```

Tools: `generate_remediation_plan` (pass scan content) and
`fetch_sysdig_plan` (live from the Sysdig VM API, with fleet summary). The
agent reasons and talks; remedify computes the plan — same input, same
output, every time.

> Security note: MCP tool arguments are assembled by the agent, so the server
> never reads arbitrary local paths. `scan_content` is the recommended input.
> `scan_path` is disabled unless you set `REMEDIFY_MCP_ALLOWED_DIR`, and even
> then only reads files that resolve inside that directory.

## CLI reference

| Option | Values | Default | Purpose |
|---|---|---|---|
| `--format` | `markdown` `shell` `json` `ansible` `pr-comment` `sarif` `cyclonedx-vex` `manifest-diff` | `markdown` | Output format |
| `--manifest FILE` | path | | With `--format manifest-diff`: real manifest to diff against (repeatable); without it, labelled fragments are emitted |
| `--min-severity` | `LOW` `MEDIUM` `HIGH` `CRITICAL` | show all | Filter remediation steps (unfixed findings are **never** hidden) |
| `--fail-on` | `LOW` `MEDIUM` `HIGH` `CRITICAL` | | CI gate: exit with code 2 if any finding at or above this severity exists |
| `--vex FILE` | OpenVEX file | | Suppress findings marked `not_affected`/`fixed`; repeatable, suppressed findings are listed with their reason |
| `--ignore FILE` | `.remedifyignore` file | | Suppress by CVE- or package-scoped rules; repeatable, suppressed findings are listed with their reason |
| `--input` | `auto` `trivy` `grype` `osv` `sysdig-csv` `sysdig-json` | `auto` | Input format |
| `--context` | `auto` `host` `image` | `auto` | Patch in place (host) vs. rebuild advice (image) |
| `--baseline BEFORE` | file | | Verify mode: diff BEFORE vs. the after-scan and prove fixes landed |
| `--no-preflight` | | off | Skip the fix-reachability preflight in generated shell/Ansible (pinned versions verified reachable before applying) |
| `--check-eol` | | off | Use live endoflife.date data (network, cached ~24h) instead of the built-in table |
| `--os` | e.g. `ubuntu:22.04` | from input | OS override for inputs lacking OS metadata |
| `--from-sysdig` | | | Fetch runtime results from Sysdig VM API |
| `--limit` | N | 1 | With `--from-sysdig`: N most recent workloads in one report |
| `--api-url` / `--result-id` / `--filter` | | | Sysdig API endpoint / specific result / filter |
| `--insecure` / `--ca-bundle FILE` | | | Skip TLS verification (testing only) / CA bundle for a corporate proxy |
| `--dump FILE` | file | | Save the raw Sysdig API response JSON (debugging) |
| `--version` | | | Print version |

Input via file path or stdin (`-`).

## Supported distros

| Family | Package manager | Backport detection | EOL detection |
|---|---|---|---|
| Ubuntu / Debian | `apt` | ✅ (`~ubuntu`, `+deb`, `+esm`) | ✅ (ESM guidance) |
| RHEL / Rocky / Alma / Oracle / Fedora | `dnf` | ✅ (`.el9`) | ✅ |
| CentOS | `dnf` | ✅ | ✅ (migration guidance) |
| Amazon Linux | `yum` (AL2) / `dnf` | ✅ (`.amzn2`) | ✅ |
| Alpine / Wolfi / Chainguard | `apk` | — | ✅ Alpine; Wolfi/Chainguard are rolling (no EOL data — reported as unknown, not guessed) |
| SUSE / openSUSE Leap | `zypper` | — | ✅ |
| Photon OS | — (findings listed, no commands) | — | ✅ |
| Anything else | — | degrades gracefully: findings listed without commands | |

EOL detection reads a vendored [endoflife.date](https://endoflife.date)
snapshot (`eol_data.json`, 13 products, refreshed weekly by CI) — fully
offline at runtime. `--check-eol` switches to a live lookup.

Try it with the bundled examples:

```
python3 remedify.py examples/trivy-real-ubuntu1804.json   # real Trivy output: grouping + EOL + no-fix
python3 remedify.py examples/trivy-rhel.json --min-severity HIGH
python3 remedify.py examples/trivy-amazon2.json           # yum + ALAS advisories
python3 remedify.py examples/trivy-alpine.json            # apk
python3 remedify.py examples/trivy-centos7-eol.json       # EOL + will_not_fix / end_of_life
python3 remedify.py examples/sysdig-report.csv           # Sysdig CSV export
python3 remedify.py examples/sysdig-scan-result.json     # Sysdig scan JSON: OS + Java/npm (Spring4Shell)
python3 remedify.py examples/trivy-ubuntu.json --format shell > fix.sh
```

## Architecture

```
 scan results        parser          normalized        generators          renderers
┌────────────┐   ┌───────────┐   ┌──────────────┐   ┌──────────────┐   ┌────────────┐
│ Trivy JSON │──▶│  one per  │──▶│ Finding      │──▶│ apt / dnf /  │──▶│ markdown   │
│ Grype JSON │   │  scanner  │   │  pkg,        │   │ apk / zypper │   │ shell/json │
│ OSV/Sysdig │   │           │   │  fix ver,    │   │ + backport   │   │ ansible    │
└────────────┘   └───────────┘   │  CVEs, refs  │   │ + hints      │   │ sarif 🔜   │
                                 └──────────────┘   └──────────────┘   └────────────┘
```

Each stage is pluggable: new scanners are parsers, new distros are generators, new outputs are renderers.

## Roadmap

**Shipped**

- **Inputs**: Trivy, Grype, OSV-Scanner, and Sysdig (scan JSON, report CSV, and Vulnerability Management API)
- **Language packages**: pip/npm/Maven/Go/etc. findings surfaced as upgrade-and-rebuild steps (OS package managers can't fix them)
- **Outputs**: markdown, shell script, JSON, Ansible playbook
- **verify**: closed-loop before/after diff — proof a fix actually landed, with a CI gate (`--fail-on`)
- **Suppression**: OpenVEX (`--vex`) and ignore-lists (`--ignore`) keep already-triaged findings out of the plan — decided mechanically, never by an AI, and surfaced with their reason (never silently dropped)
- **EOL detection** and **prioritization** (in-use / exploitable / KEV)
- **MCP server** (`remedify_mcp.py`) so AI agents can call it
- **Trivy plugin**: `trivy remedify` / `--output plugin=remedify`

**Next**

- **Enrichment**: query vendor security data (Ubuntu OVAL/USN, Red Hat CSAF/errata, ALAS) for "not affected / needs-restart" precision
- **Integration**: GitHub Action, `--format sarif`
- **Windows**: KB articles / `winget` — see the [research notes](docs/windows-research.md)
- **Rewrite in Go** once the interface stabilizes (single static binary, same ecosystem as copa/trivy)

## Non-goals

- remedify does **not** apply patches. It makes the decision; a human (or your automation) executes it. Auto-apply is deliberately out of scope for v0.x.
- Not a scanner, and not a risk-prioritization platform. Bring your own detection (Trivy/Grype/Sysdig) and prioritization; remedify decides the fix.

## Documentation

- [Decision record](docs/decision-record.md) — the `decision_record` in `--format json`: decision_id, provenance, left-alone reasons, approval/execution/verify slots
- [Generic input schema](docs/generic-input.md) — feed remedify from any scanner by converting to documented JSON
- [CycloneDX VEX output](docs/vex-output.md) — `--format cyclonedx-vex`: state mapping, determinism, and how it relates to SARIF/JSON
- [Offline priority signals](docs/kev-epss.md) — vendored CISA KEV snapshot (all inputs, air-gap safe) and the EPSS design memo
- [Adding a scanner parser](docs/adding-a-scanner.md) — the normalized finding shape a new parser must produce
- [Windows remediation research notes](docs/windows-research.md) — how Windows patching maps onto remedify's concepts

## Status

Alpha — usable today, interfaces may change before v1.0. Published on PyPI
(`pip install remedify`) with a comprehensive test suite (190+ tests, property
tests against real `dpkg`, fuzzing, and schema canaries). Feedback and
contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0.
