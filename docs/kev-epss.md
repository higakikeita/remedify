# Offline priority signals: KEV today, EPSS next

remedify's ordering (severity, then KEV > exploitable > in-use) is only
vendor-neutral if the signals do not depend on which scanner produced the
input. Sysdig flags KEV itself; Trivy/Grype/OSV-Scanner generally do not.
So remedify carries the signal itself, offline:

## KEV (implemented)

- `kev_data.json` — a vendored snapshot of the
  [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  CVE IDs only (~40 KB for ~1,900 entries; the catalog's prose is dropped).
- Read at runtime **offline**, next to `remedify.py` — same pattern as the
  `eol_data.json` endoflife.date snapshot. Air-gap safe, zero dependencies.
- Refreshed by `scripts/update_kev.py` from the weekly CI job, which opens
  a PR when the catalog changed (`--check` exits 1 if stale;
  `--from-file` builds from a manually downloaded catalog).
- Semantics: the snapshot can only **add** a KEV flag. A `kev` flag already
  present in the input is always respected, and a missing/corrupt snapshot
  degrades to "no KEV knowledge" without failing the run.

## EPSS (design memo, not yet implemented)

[EPSS](https://www.first.org/epss/) gives a daily exploitation probability
per CVE. It would sharpen ordering within a severity band, but the full
dataset is ~250k CVEs — too large to vendor naively.

- **Source**: FIRST EPSS daily CSV
  (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`,
  ~5 MB gzipped) or the per-CVE API (network at runtime — rejected, breaks
  the offline promise).
- **Compression plan**: keep only CVEs above a threshold (e.g. EPSS ≥ 0.1,
  roughly the top few percent) and store scores rounded to 2 decimals as
  `{"CVE-…": 0.42}` — estimated a few hundred KB. Alternatively store
  percentile buckets (top 1% / 5% / 10%) as three ID lists, KEV-style.
- **Refresh**: same weekly CI PR pattern as KEV/EOL; EPSS moves daily but
  weekly is plenty for ordering.
- **Semantics**: ordering tie-breaker only, never a filter — a low EPSS
  score must not hide a finding. Display as a badge next to KEV.
- **Open question**: threshold vs. buckets, and whether the snapshot size
  is worth it before there are external users asking for it.
