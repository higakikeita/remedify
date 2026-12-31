"""Generic (vendor-neutral) input schema: parse_generic + detection."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")
ROOT = os.path.join(os.path.dirname(__file__), "..")


def _doc(findings, **kw):
    doc = {"schema": "remedify/generic-input", "schema_version": 1,
           "target": "host-1",
           "os": {"family": "ubuntu", "version": "22.04"},
           "findings": findings}
    doc.update(kw)
    return doc


class TestParseGeneric(unittest.TestCase):
    def test_os_finding_lands_in_findings(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "openssl", "installed_version": "3.0.2-0ubuntu1.10",
            "fixed_version": "3.0.2-0ubuntu1.18", "severity": "HIGH",
            "cve": "CVE-2024-0001", "ecosystem": "os", "kev": True}]))
        self.assertEqual(parsed["target"], "host-1")
        self.assertEqual(parsed["family"], "ubuntu")
        f = parsed["findings"]["openssl"]
        self.assertIn("3.0.2-0ubuntu1.18", f["fixed_versions"])
        self.assertEqual(f["max_severity"], "HIGH")
        self.assertTrue(f["kev"])

    def test_no_fix_lands_in_unfixed(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "vim", "installed_version": "8.2",
            "severity": "LOW", "cve": "CVE-2023-9999"}]))
        self.assertIn("vim", parsed["unfixed"])

    def test_lang_ecosystem_lands_in_app(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "lodash", "installed_version": "4.17.20",
            "fixed_version": "4.17.21", "severity": "CRITICAL",
            "cve": "CVE-2021-23337", "ecosystem": "npm",
            "location": "package-lock.json"}]))
        self.assertIn(("npm", "lodash"), parsed["app"])

    def test_pip_alias_maps_to_python(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "requests", "fixed_version": "2.32.0",
            "ecosystem": "pip"}]))
        self.assertIn(("python", "requests"), parsed["app"])

    def test_unknown_ecosystem_unclassified_not_dropped(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "thing", "fixed_version": "1.0",
            "ecosystem": "conda"}]))
        self.assertIn(("conda", "thing"), parsed["unclassified"])

    def test_missing_findings_clean_error(self):
        with self.assertRaises(ValueError) as cm:
            remedify.parse_generic({"target": "x"})
        self.assertIn("findings", str(cm.exception))

    def test_missing_package_clean_error(self):
        with self.assertRaises(ValueError) as cm:
            remedify.parse_generic(_doc([{"severity": "HIGH"}]))
        self.assertIn("package", str(cm.exception))

    def test_non_dict_clean_error(self):
        with self.assertRaises(ValueError):
            remedify.parse_generic([1, 2])

    def test_unsafe_identifier_rejected_not_command(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "libfoo$(reboot)", "fixed_version": "1.0",
            "severity": "CRITICAL", "cve": "CVE-2024-0002"}]))
        self.assertNotIn("libfoo$(reboot)", parsed["findings"])
        self.assertEqual(len(parsed["rejected"]), 1)

    def test_unsafe_version_rejected(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "openssl", "fixed_version": "1.0; rm -rf /",
            "severity": "HIGH"}]))
        self.assertNotIn("openssl", parsed["findings"])
        self.assertEqual(len(parsed["rejected"]), 1)

    def test_unknown_severity_kept_as_unknown(self):
        parsed = remedify.parse_generic(_doc([{
            "package": "curl", "fixed_version": "7.81.0-1ubuntu1.16",
            "severity": "spicy"}]))
        self.assertEqual(parsed["findings"]["curl"]["max_severity"],
                         "UNKNOWN")

    def test_os_override(self):
        parsed = remedify.parse_generic(
            _doc([], os={}), os_override="debian:12")
        self.assertEqual((parsed["family"], parsed["os_name"]),
                         ("debian", "12"))


class TestGenericDetectionAndCli(unittest.TestCase):
    def test_detect_by_schema_marker(self):
        raw = json.dumps(_doc([]))
        self.assertEqual(remedify.detect_input_format(raw), "generic")

    def test_detect_by_findings_shape(self):
        raw = json.dumps({"findings": [{"package": "openssl"}]})
        self.assertEqual(remedify.detect_input_format(raw), "generic")

    def test_example_fixture_detected_and_parses(self):
        with open(os.path.join(EXAMPLES, "generic.json"),
                  encoding="utf-8") as fh:
            raw = fh.read()
        self.assertEqual(remedify.detect_input_format(raw), "generic")
        parsed = remedify.parse_generic(json.loads(raw))
        self.assertIn("openssl", parsed["findings"])
        self.assertIn(("npm", "lodash"), parsed["app"])
        self.assertIn("vim", parsed["unfixed"])

    def test_cli_end_to_end(self):
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "remedify.py"),
             os.path.join(EXAMPLES, "generic.json"), "--input", "generic"],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("openssl", r.stdout)

    def test_cli_schema_violation_clean_exit(self):
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "remedify.py"),
             "-", "--input", "generic"],
            input='{"target": "x"}', capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("findings", r.stderr + r.stdout)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
