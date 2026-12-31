# CycloneDX VEX output

`--format cyclonedx-vex` renders the remediation plan as a
[CycloneDX](https://cyclonedx.org/) 1.5 VEX document: the same decision
remedify makes for humans, expressed as machine-readable exploitability
statements for the SBOM ecosystem (Dependency-Track, Trivy, GUAC, and any
other CycloneDX consumer).

```bash
python3 remedify.py scan.json --format cyclonedx-vex > remedify.vex.json
```

## State mapping

`analysis.state` follows the CycloneDX definitions literally, because VEX
consumers suppress findings on some states — an overstated state would hide
a still-present vulnerability downstream.

| remedify bucket | `analysis.state` | `analysis.response` | Notes |
|---|---|---|---|
| Fix step (OS or app) | `exploitable` | `["update"]` | The fix is decided, not yet applied. `recommendation` carries the exact command. `resolved` means *has been remediated*, so it is only honest after the fix lands (see verify mode) — emitting it earlier would tell consumers to ignore a live vulnerability. `in_triage` would understate: the investigation is done. |
| No fixed version | `in_triage` | `["can_not_fix"]` | Kept open; `detail` carries the vendor status (e.g. "No vendor fix released yet"). |
| Unknown ecosystem | `in_triage` | — | No command could be decided; `detail` says why. |
| Suppressed (operator OpenVEX `not_affected`, or ignore-list) | `not_affected` | — | `detail` carries the full triage reason and source, so the assertion stays auditable. OpenVEX justifications are mapped to the CycloneDX enum (`vulnerable_code_not_in_execute_path` → `code_not_reachable`, etc.) when present. |
| Suppressed (operator OpenVEX `fixed`) | `resolved` | — | The operator asserted the fix in their own VEX; that is the one case where `resolved` is honest at plan time. |

Nothing is silently dropped: every bucket of the plan appears in
`vulnerabilities[]`, one entry per (CVE, package).

## Document shape

- `bomFormat: "CycloneDX"`, `specVersion: "1.5"`, `version: 1`.
- `metadata.tools` names remedify and its version; `metadata.component`
  names the scan target. There is deliberately **no timestamp**: the
  document is deterministic, and `serialNumber` is a UUID-shaped digest of
  the content, so identical plans produce byte-identical VEX — diffable in
  review and stable as a CI artifact.
- `components[]` lists every affected package (name, installed version,
  ecosystem as `group`); each vulnerability's `affects[].ref` resolves to
  one of these `bom-ref`s, with the installed version marked `affected`.
- `ratings[0].severity` is the finding severity in CycloneDX vocabulary
  (`critical`/`high`/`medium`/`low`/`unknown`); `method: "other"` because
  remedify carries the scanner's severity, it does not score CVSS itself.
- CVE entries carry `source` (NVD) and any vendor `advisories` the plan
  knows. remedify-specific data (bucket kind, fix version, KEV flag,
  suppression source, target) rides in `properties` under the
  `remedify:` prefix.

## Relationship to other outputs

- `--format json` remains the full plan, including the
  [decision record](decision-record.md) (approval/execution/verify slots).
  VEX is the interoperability surface, not a replacement.
- `--format sarif` targets code-scanning platforms; CycloneDX VEX targets
  SBOM/VEX consumers. Both keep no-fix and suppressed findings visible.
- Input side: operator OpenVEX documents are consumed via `--vex`; this
  output closes the loop by publishing the resulting triage back out.
