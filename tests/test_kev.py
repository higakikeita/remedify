"""Vendored CISA KEV snapshot — offline, vendor-neutral priority signal.

Guarantees: every input format gets KEV membership from the snapshot, a kev
flag already in the input is never removed, and a missing/corrupt snapshot
degrades to "no KEV knowledge" instead of failing.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _generic(cve, kev=None):
    finding = {"package": "openssl", "installed_version": "3.0.2",
               "fixed_version": "3.0.8", "severity": "HIGH",
               "cve": cve, "ecosystem": "os"}
    if kev is not None:
        finding["kev"] = kev
    return {"target": "t", "os": {"family": "ubuntu", "version": "22.04"},
            "findings": [finding]}


class TestKevSnapshot(unittest.TestCase):
    def test_snapshot_is_valid_and_populated(self):
        with open(os.path.join(ROOT, "kev_data.json"), encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["count"], len(doc["cves"]))
        self.assertGreater(len(doc["cves"]), 1000)
        self.assertEqual(doc["cves"], sorted(set(doc["cves"])))
        for cve in doc["cves"]:
            self.assertTrue(cve.startswith("CVE-"), cve)

    def test_known_kev_cves_from_examples(self):
        # CVE-2023-4911 (examples/trivy-centos7-eol.json) and CVE-2022-22965
        # (examples/sysdig-scan-result.json) are in the real CISA catalog.
        self.assertTrue(remedify.is_kev("CVE-2023-4911"))
        self.assertTrue(remedify.is_kev("cve-2022-22965"))  # case-insensitive

    def test_non_kev_and_non_cve_ids(self):
        self.assertFalse(remedify.is_kev("CVE-2024-0001"))
        self.assertFalse(remedify.is_kev("GHSA-xxxx-yyyy-zzzz"))
        self.assertFalse(remedify.is_kev(""))
        self.assertFalse(remedify.is_kev(None))

    def test_missing_snapshot_falls_back_to_empty(self):
        missing = os.path.join(tempfile.mkdtemp(), "kev_data.json")
        self.assertEqual(remedify._vendored_kev_cves(missing), frozenset())

    def test_corrupt_snapshot_falls_back_to_empty(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write("{not json")
        try:
            self.assertEqual(remedify._vendored_kev_cves(path), frozenset())
        finally:
            os.unlink(path)


class TestKevSignal(unittest.TestCase):
    def test_input_without_kev_flag_gets_snapshot_membership(self):
        parsed = remedify.parse_generic(_generic("CVE-2023-4911"))
        self.assertTrue(parsed["findings"]["openssl"]["kev"])

    def test_input_kev_flag_is_respected_even_if_not_in_snapshot(self):
        parsed = remedify.parse_generic(_generic("CVE-2024-0001", kev=True))
        self.assertTrue(parsed["findings"]["openssl"]["kev"])

    def test_non_kev_finding_stays_unflagged(self):
        parsed = remedify.parse_generic(_generic("CVE-2024-0001"))
        self.assertFalse(parsed["findings"]["openssl"]["kev"])


if __name__ == "__main__":
    unittest.main()
