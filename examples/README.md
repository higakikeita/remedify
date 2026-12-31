# Examples

Small, committed scan files so you can try remedify in one command and see
what a finding becomes. No scanner, network, or account needed — run from
the repository root.

## Start here

```bash
python3 remedify.py examples/trivy-ubuntu.json
```

A Trivy scan of an Ubuntu target becomes a prioritized remediation plan:
consolidated steps, exact `apt-get` commands, backport explanations, and a
"No fix available" section. The committed expected outputs for this class of
input are [output-ubuntu.md](output-ubuntu.md) (Markdown),
[output-ubuntu.sh](output-ubuntu.sh) (shell), and
[output-ubuntu.json](output-ubuntu.json) (JSON).

## By scanner

| Input | Command | What it shows |
|---|---|---|
| `trivy-ubuntu.json` | `python3 remedify.py examples/trivy-ubuntu.json` | apt commands, grouping, backports |
| `trivy-real-ubuntu1804.json` | `python3 remedify.py examples/trivy-real-ubuntu1804.json` | Real Trivy output: EOL warning, no-fix findings |
| `trivy-rhel.json` | `python3 remedify.py examples/trivy-rhel.json --min-severity HIGH` | dnf commands, severity filter |
| `trivy-amazon2.json` | `python3 remedify.py examples/trivy-amazon2.json` | yum + ALAS advisories |
| `trivy-alpine.json` | `python3 remedify.py examples/trivy-alpine.json` | apk commands |
| `trivy-centos7-eol.json` | `python3 remedify.py examples/trivy-centos7-eol.json` | EOL + `will_not_fix` / `end_of_life` |
| `grype-ubuntu.json` | `python3 remedify.py examples/grype-ubuntu.json` | Grype JSON input |
| `osv-scanner.json` | `python3 remedify.py examples/osv-scanner.json` | OSV-Scanner JSON input |
| `sysdig-scan-result.json` | `python3 remedify.py examples/sysdig-scan-result.json` | Sysdig scan JSON: OS + Java/npm findings |
| `sysdig-report.csv` | `python3 remedify.py examples/sysdig-report.csv` | Sysdig vulnerability report CSV |
| `sysdig-api-v1.json` | `python3 remedify.py examples/sysdig-api-v1.json` | Sysdig VM API response shape |
| `generic.json` | `python3 remedify.py examples/generic.json` | Public generic input schema — any scanner can feed remedify (see docs/generic-input.md) |

Input format is auto-detected; `--input` can force it.

## Output formats

```bash
python3 remedify.py examples/trivy-ubuntu.json --format markdown   # default
python3 remedify.py examples/trivy-ubuntu.json --format shell > fix.sh
python3 remedify.py examples/trivy-ubuntu.json --format json
python3 remedify.py examples/trivy-ubuntu.json --format ansible
```

## Verify a fix landed

```bash
python3 remedify.py --baseline examples/verify-before.json examples/verify-after.json
python3 remedify.py --baseline examples/trivy-ubuntu.json examples/trivy-ubuntu-after.json
```

Verify diffs the before/after scans and reports what was fixed, what was
upgraded but still short of the fix version, and what is new. Add
`--fail-on HIGH` to use it as a CI gate (exit code 2).

