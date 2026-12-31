# Decision record

`--format json` output carries a `decision_record` object: the decision
remedify made, in a form that approval, execution, and verification can
reference by ID. Existing JSON keys are unchanged — the record is purely
additive.

remedify owns one step of the chain *detect → prioritize → **decide** →
execute → verify*. The decision record is that step, written down. It is a
file, not a server: remedify does not approve, execute, or store anything.

## Shape (schema_version 1)

```json
{
  "decision_record": {
    "schema_version": 1,
    "decision_id": "sha256:<hex>",
    "provenance": {
      "input_format": "trivy",
      "scanner": "Trivy",
      "target": "prod-web-host (Ubuntu 22.04)",
      "os": "ubuntu 22.04",
      "context": "host",
      "pkg_manager": "apt",
      "input_sha256": "<hex>",
      "input_hash_basis": "sha256 of the raw input bytes"
    },
    "decision": {
      "steps": [
        {
          "kind": "os",
          "packages": ["libc6"],
          "installed": "2.35-0ubuntu3.6",
          "fix_version": "2.35-0ubuntu3.8",
          "command": "apt-get install --only-upgrade libc6=2.35-0ubuntu3.8",
          "cves": ["CVE-..."],
          "side_effects": {
            "reboot": true,
            "service_restart": false,
            "eol_warning": null
          },
          "rationale": {
            "severity": "CRITICAL",
            "kev": false,
            "exploitable": false,
            "in_use": false,
            "ordering": "severity, then KEV > exploitable > in-use"
          }
        }
      ]
    },
    "left_alone": [
      {
        "package": "vim",
        "cves": ["CVE-2023-9999"],
        "severity": "LOW",
        "reason": "no_fix_available",
        "detail": "No fixed version reported"
      }
    ],
    "references": { "approval": null, "execution": null, "verify": null }
  }
}
```

Application-dependency steps have `"kind": "app"`, an `ecosystem`, and
`"rebuild_required": true` in `side_effects`; their `command` is the
upgrade-and-rebuild advice.

## decision_id

`decision_id` is `sha256:` plus the SHA-256 of the canonical JSON of the
record (everything except the ID itself). It contains no timestamp and no
randomness: the same scan, in the same context, always produces the same
ID, and any change to the decision changes the ID. That makes it safe to
quote in a change ticket, a CI log, or an approval thread.

## provenance.input_sha256

For file/stdin input this is the SHA-256 of the exact input bytes remedify
read. For `--from-sysdig` it is the SHA-256 of the canonical JSON of the
API response. When a plan is built programmatically without input bytes
(e.g. via the library API), `input_sha256` is `null` and
`input_hash_basis` says so; the `decision_id` then rests on the plan
content alone.

## left_alone

Findings remedify deliberately did not turn into steps are kept, with a
reason — never silently dropped:

| reason | meaning |
|---|---|
| `no_fix_available` | scanner reports no fixed version yet |
| `suppressed` | matched a VEX statement or ignore rule you supplied (`detail`/`source` say which) |
| `unclassified_ecosystem` | ecosystem remedify cannot map to a package manager |
| `rejected_unsafe_input` | identifier failed distro naming validation |

## references

`approval`, `execution`, and `verify` start as `null`. remedify never
fills them in. They are slots for the rest of the chain to attach by
`decision_id` — a ticket URL, a CI run, a `--baseline` verify result —
without mutating the decision itself. If a separate ledger tool is ever
split out, this record is the connection point.

## Versioning

`schema_version` increments on any incompatible change to this shape.
Additive fields may appear within a version.
