# Adding a scanner parser

remedify reads scanner output through small parser functions in
`remedify.py` — today `parse_trivy`, `parse_grype`, `parse_osv`,
`parse_sysdig_json`, and `parse_sysdig_csv`. Each parser translates one
scanner's format into the same normalized shape; everything downstream
(plan building, suppression, verify, output formats) only ever sees
that shape. Adding a scanner means writing one more translator, not
touching the planner. (Issue #14)

## The normalized shape

A parser returns the dict built by `_empty_parsed(target, family, os_name)`:

- `target` — what was scanned (image name, path, hostname; `"unknown"`
  if the format does not say).
- `family` / `os_name` — distro family and release (e.g. `ubuntu` /
  `22.04`), used to pick the package manager and EOL data. Leave empty
  if the scanner does not report an OS; `--os` can override.
- Finding buckets (`findings`, `app`, `unfixed`, `unclassified`,
  `rejected`) — **do not fill these directly.** Call `_add_finding(...)`
  per vulnerability record and let it route:

```python
_add_finding(
    parsed,
    pkg="openssl",            # package name as the package manager knows it
    installed="3.0.2-0ubuntu1.10",  # installed version, or None
    fixed="3.0.2-0ubuntu1.18",      # fixed version, "" if none exists
    severity="HIGH",          # upper-case; unknown values become UNKNOWN
    vuln_id="CVE-2024-0000",
    status="",                # scanner status string, if any
    title="",
    references=["https://..."],
    ecosystem=None,           # None = OS package; e.g. "pypi" for lang pkgs
    location=None,            # manifest/lockfile path for lang pkgs
    unknown_ecosystem=None,   # raw type label you cannot map (see below)
)
```

Routing rules `_add_finding` applies for you:

- `fixed` empty/`none`/`n/a` → `unfixed` bucket (surfaced, no command).
- `ecosystem` set → `app` bucket (language package, not OS).
- `unknown_ecosystem` set → `unclassified` bucket. Use this whenever
  the scanner reports a package type you cannot map to a package
  manager: the finding is surfaced, never silently dropped.
- Otherwise → `findings`, keyed by package, merging multiple CVEs and
  keeping the highest severity.

## Parser template

```python
def parse_myscanner(data: dict):
    # 1. Target + OS identity, defensively: scanner JSON in the wild is
    #    missing fields more often than the docs admit. Use _d/_l/_s
    #    helpers instead of direct indexing.
    meta = _d(data.get("metadata"))
    parsed = _empty_parsed(
        target=_s(meta.get("target")) or "unknown",
        family=_s(meta.get("os_family")).lower(),
        os_name=_s(meta.get("os_version")),
    )

    # 2. One _add_finding call per vulnerability record.
    for record in _l(data.get("vulnerabilities")):
        if not isinstance(record, dict):
            continue
        _add_finding(
            parsed,
            pkg=_s(record.get("package")),
            installed=_s(record.get("installed_version")) or None,
            fixed=_s(record.get("fixed_version")).strip(),
            severity=(_s(record.get("severity")) or "UNKNOWN").upper(),
            vuln_id=_s(record.get("id")),
            references=[r for r in _l(record.get("references"))
                        if isinstance(r, str)],
            # ecosystem=... for language packages,
            # unknown_ecosystem=<raw type> if you cannot map it.
        )
    return parsed
```

Model yours on the closest existing parser: `parse_trivy` for
result-grouped JSON, `parse_grype` for match-list JSON, `parse_osv`
for ecosystem-tagged packages.

## Wiring it in

1. **Format detection** — teach `detect_input_format(raw)` to recognize
   the new format by a distinctive top-level key (return a short name
   like `"myscanner"`), and add the name to the `--format` choices if
   it should be selectable explicitly.
2. **Dispatch** — add a branch in `parse_scan_file(...)` next to the
   existing formats, including `--os` override handling if your parser
   reports a family.
3. **Example fixture** — add a small, anonymized sample scan under
   `examples/` (synthetic is fine; keep it tiny) plus its expected
   output, following the existing `examples/trivy-ubuntu.json` pattern.
4. **Tests** — add a test module or cases asserting at minimum:
   - a fixed OS finding lands in `findings` with the right fixed version,
   - a finding with no fix lands in `unfixed`,
   - an unmappable package type lands in `unclassified` (not dropped),
   - malformed/empty input does not crash the parser,
   - `detect_input_format` recognizes the fixture.
5. **Docs** — mention the new input format in the README's supported
   inputs list.

## Ground rules

- **Never silently drop a finding.** If you cannot map it, route it to
  `unclassified` via `unknown_ecosystem`. A planner that hides findings
  is worse than one that admits it cannot fix them.
- **Parsers are pure translators.** No network, no shelling out, no
  package-manager knowledge beyond ecosystem naming. Command generation
  belongs to the planner.
- **Be defensive about types.** Real scanner output contains nulls,
  strings where lists belong, and missing keys. The `_d`/`_l`/`_s`
  helpers exist for this; a parser crash on odd input is a bug.
- **Fixed version means installable version.** If the scanner reports
  several fixed versions, pick the highest (see `highest_version` use
  in `parse_grype`) rather than the first.
