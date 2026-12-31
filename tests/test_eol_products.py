"""EOL snapshot coverage (#6 M3): every family mapped in
ENDOFLIFE_PRODUCTS must have vendored data, and the distros added beyond
the original six (fedora / rocky / alma / oracle / opensuse / sles /
photon) must drive EOL detection and base-image recommendation offline.
Unknown families stay explicitly unknown — never guessed."""

import datetime
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify  # noqa: E402

TODAY = datetime.date(2026, 12, 31)


class TestSnapshotCoverage(unittest.TestCase):
    def test_every_mapped_product_is_vendored(self):
        path = os.path.join(os.path.dirname(__file__), "..", "eol_data.json")
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        for family, product in remedify.ENDOFLIFE_PRODUCTS.items():
            self.assertIn(product, doc["products"],
                          f"{family} -> {product} not in eol_data.json")
            self.assertTrue(doc["products"][product],
                            f"{product} has no cycles")

    def test_update_script_products_match(self):
        # scripts/update_eol.py is what regenerates the snapshot weekly;
        # if it drops a product, that family silently loses offline data.
        path = os.path.join(os.path.dirname(__file__), "..",
                            "scripts", "update_eol.py")
        with open(path, encoding="utf-8") as f:
            src = f.read()
        for product in set(remedify.ENDOFLIFE_PRODUCTS.values()):
            self.assertIn(f'"{product}"', src)


class TestNewDistroEol(unittest.TestCase):
    def test_past_eol_flagged(self):
        for family, version in [("fedora", "42"), ("oracle", "7.9"),
                                ("opensuse-leap", "15.5"),
                                ("sles", "15.6"), ("photon", "3.0")]:
            note = remedify.detect_eol(family, version, today=TODAY)
            self.assertIsNotNone(note, f"{family} {version}")
            self.assertIn("end-of-life", note)

    def test_supported_not_flagged(self):
        for family, version in [("fedora", "44"), ("rocky", "8.10"),
                                ("almalinux", "9"), ("oracle", "9"),
                                ("photon", "5.0")]:
            self.assertIsNone(
                remedify.detect_eol(family, version, today=TODAY),
                f"{family} {version}")

    def test_family_spellings_normalize(self):
        self.assertEqual(remedify.parse_os_string("rockylinux:8"),
                         ("rocky", "8"))
        self.assertEqual(remedify.parse_os_string("Oracle Linux 7.9"),
                         ("oracle", "7.9"))
        self.assertEqual(remedify.parse_os_string("Rocky Linux 8.10"),
                         ("rocky", "8.10"))
        self.assertEqual(remedify.parse_os_string("opensuse/leap:15.5"),
                         ("opensuse-leap", "15.5"))
        # alias families reach the same product data
        self.assertEqual(remedify.detect_eol("alma", "8", today=TODAY),
                         remedify.detect_eol("almalinux", "8", today=TODAY))
        self.assertEqual(remedify.detect_pkg_manager("opensuse.leap", "15.5"),
                         "zypper")


class TestNewDistroBaseImage(unittest.TestCase):
    def test_recommendations(self):
        cases = [
            # fedora 43 is also past EOL by TODAY, so 44 is the pick
            ("fedora", "42", "fedora:44"),
            ("oracle", "7.9", "oraclelinux:8"),
            # opensuse 15.6 is past EOL by TODAY, so 16.0 is the pick
            ("opensuse-leap", "15.5", "opensuse/leap:16.0"),
            ("photon", "3.0", "photon:4.0"),
            ("rocky", "8.10", "rockylinux:9"),
        ]
        for family, version, expected in cases:
            rec = remedify.base_image_recommendation(family, version,
                                                     today=TODAY)
            self.assertEqual(rec["status"], "recommended",
                             f"{family} {version}: {rec}")
            self.assertEqual(rec["recommended"], expected)

    def test_sles_recommends_cycle_without_guessed_tag(self):
        rec = remedify.base_image_recommendation("sles", "15.6", today=TODAY)
        self.assertEqual(rec["status"], "recommended")
        self.assertEqual(rec["recommended_cycle"], "15.7")
        self.assertIsNone(rec["recommended"])

    def test_newest_supported_says_so(self):
        rec = remedify.base_image_recommendation("photon", "5.0",
                                                 today=TODAY)
        self.assertEqual(rec["status"], "none_supported")
        self.assertIn("newest supported", rec["reason"])

    def test_unknown_family_stays_unknown(self):
        for family in ("wolfi", "chainguard", "gentoo"):
            rec = remedify.base_image_recommendation(family, "1",
                                                     today=TODAY)
            self.assertEqual(rec["status"], "unknown", family)
            self.assertIsNone(rec["recommended"])
            self.assertIsNone(remedify.detect_eol(family, "1", today=TODAY))


if __name__ == "__main__":
    unittest.main()
