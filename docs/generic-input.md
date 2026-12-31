# Generic input schema

remedify is vendor-neutral: the scanner is interchangeable, the decision
is the product. Trivy, Grype, OSV-Scanner, and Sysdig have built-in
parsers, but **any** tool can feed remedify by converting its output to
this documented JSON shape. No parser code, no plugin — just JSON.

```bash
python3 remedify.py my-scan.json            # auto-detected
python3 remedify.py my-scan.json --input generic
```

## Minimal example

```json
{
  "schema": "remedify/generic-input",
  "schema_version": 1,
  "target": "prod-web-host",
  "os": {"family": "ubuntu", "version": "22.04"},
  "findings": [
    {
      "package": "openssl",
      "installed_version": "3.0.2-0ubuntu1.10",
      "fixed_version": "3.0.2-0ubuntu1.18",
      "severity": "HIGH",
      "cve": "CVE-2024-0001",
      "ecosystem": "os",
      "kev": true,
      "in_use": true,
      "advisories": ["https://ubuntu.com/security/notices/USN-0000-1"]
    }
  ]
}
```

A runnable sample lives at [`examples/generic.json`](../examples/generic.json).

## Fields

Top level:

| Field | Required | Meaning |
|---|---|---|
| `schema` | no | `"remedify/generic-input"` — enables auto-detection |
| `schema_version` | no | Currently `1` |
| `target` | no | What was scanned (image, hostname, path) |
| `os.family` / `os.version` | no* | Distro family and release, e.g. `ubuntu` / `22.04`. *Needed for OS-package commands; `--os ubuntu:22.04` can supply it instead |
| `findings` | **yes** | List of finding objects (may be empty) |

Each finding:

| Field | Required | Meaning |
|---|---|---|
| `package` | **yes** | Package name as the package manager knows it |
| `installed_version` | no | Currently installed version |
| `fixed_version` | no | Version that fixes it. Omit/empty = no fix available (surfaced, no command) |
| `severity` | no | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` (anything else → `UNKNOWN`, never dropped) |
| `cve` | no | Vulnerability ID (`vuln_id` / `id` also accepted) |
| `ecosystem` | no | `os` (default) for OS packages; `npm`, `pip`/`pypi`, `go`, `maven`, `ruby`, `php`, `rust`, `dotnet`, … for language packages. Unknown values are surfaced as unclassified, never dropped |
| `location` | no | Manifest/lockfile path for language packages |
| `kev` / `exploitable` / `in_use` | no | Priority signals (CISA KEV, public exploit, in use at runtime) |
| `advisories` / `references` | no | List of advisory URLs |
| `title` / `status` | no | Free-text title; scanner status (e.g. `will_not_fix`) |

## Converting another scanner's output

Example: a hypothetical scanner emitting `{"vulns": [{"pkg", "cur", "fix",
"level", "id"}]}` converts with a few lines of Python (jq works the same
way):

```python
import json, sys
raw = json.load(open(sys.argv[1]))
out = {
    "schema": "remedify/generic-input",
    "schema_version": 1,
    "target": raw.get("host", "unknown"),
    "os": {"family": "ubuntu", "version": "22.04"},
    "findings": [
        {
            "package": v["pkg"],
            "installed_version": v.get("cur"),
            "fixed_version": v.get("fix", ""),
            "severity": v.get("level", "UNKNOWN"),
            "cve": v.get("id", ""),
            "ecosystem": "os",
        }
        for v in raw["vulns"]
    ],
}
json.dump(out, sys.stdout)
```

```bash
python3 convert.py other-scanner.json | python3 remedify.py - --input generic
```

## Safety

Generic input goes through exactly the same validation as built-in
parsers. Package names and versions that fail distro naming rules
(shell metacharacters, etc.) are **rejected and surfaced**, never turned
into commands. Schema violations (missing `findings`, a finding without
`package`) fail with a clean error message, not a traceback.
