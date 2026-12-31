#!/usr/bin/env python3
"""Refresh the vendored CISA KEV snapshot (kev_data.json).

Run by the weekly CI job (.github/workflows/scheduled.yml), which opens a PR
if the snapshot changed — the same pattern as scripts/update_eol.py. This is
the ONLY place remedify touches the network for KEV data; the tool itself
reads the committed snapshot offline at runtime, so the zero-dependency /
air-gap promise is preserved and every input format gets the same
vendor-neutral "known exploited" priority signal.

Only CVE IDs are kept (the catalog itself is ~2 MB of prose); the snapshot
stays small and its weekly diffs stay reviewable.

    python3 scripts/update_kev.py                 # fetch + rewrite kev_data.json
    python3 scripts/update_kev.py --check         # exit 1 if it would change (CI)
    python3 scripts/update_kev.py --from-file F   # build from a downloaded catalog
"""

import datetime
import json
import os
import sys
import urllib.request

CATALOG_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
               "known_exploited_vulnerabilities.json")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "kev_data.json")


def fetch():
    req = urllib.request.Request(CATALOG_URL,
                                 headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def build(catalog):
    cves = sorted({str(v.get("cveID")).strip().upper()
                   for v in catalog.get("vulnerabilities", [])
                   if isinstance(v, dict) and v.get("cveID")})
    return {
        "_comment": ("Vendored CISA KEV snapshot (CVE IDs only). Read at "
                     "runtime OFFLINE (no network, air-gap safe). Refreshed "
                     "by scripts/update_kev.py via a weekly CI pull "
                     "request. Source: " + CATALOG_URL),
        "generated": datetime.date.today().isoformat(),
        "catalog_version": catalog.get("catalogVersion"),
        "count": len(cves),
        "cves": cves,
    }


def _normalize(doc):
    # ignore the generated date when comparing for changes
    return json.dumps({"cves": doc.get("cves")}, sort_keys=True)


def main(argv):
    if "--from-file" in argv:
        with open(argv[argv.index("--from-file") + 1], encoding="utf-8") as f:
            catalog = json.load(f)
    else:
        catalog = fetch()
    new = build(catalog)
    if "--check" in argv:
        try:
            with open(OUT, encoding="utf-8") as f:
                old = json.load(f)
        except (OSError, ValueError):
            old = {}
        if _normalize(old) != _normalize(new):
            print("kev_data.json is out of date — run scripts/update_kev.py")
            sys.exit(1)
        print("kev_data.json is up to date")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(new, f, indent=2)
        f.write("\n")
    print(f"wrote {OUT} ({new['count']} CVEs, "
          f"catalog {new['catalog_version']})")


if __name__ == "__main__":
    main(sys.argv[1:])
