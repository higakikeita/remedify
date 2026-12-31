"""#20: Sysdig numeric severity is UNKNOWN-safe.

The numeric scale was never verified against a real tenant, so a
numeric-only severity must become UNKNOWN (never a guessed rank), keep
the original number for audit, and never be silently dropped by
--min-severity / --fail-on handling.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify  # noqa: E402


def sysdig_data(severity, fixed="1.0.1"):
    return {"result": {
        "metadata": {"pullString": "img:1", "baseOs": "ubuntu 22.04"},
        "packages": [{
            "type": "os", "name": "openssl", "version": "1.0.0",
            "vulns": [{"name": "CVE-2026-0001", "severity": severity,
                       "fixedInVersion": fixed}],
        }],
    }}


class TestNumericSeverityUnknownSafe(unittest.TestCase):
    def test_numeric_severity_is_unknown_not_guessed(self):
        for n in (0, 1, 2, 3, 4, 5, 99, -1, 2.0):
            self.assertEqual(remedify._sysdig_severity(n), "UNKNOWN", n)
            self.assertEqual(remedify._sysdig_severity({"value": n}),
                             "UNKNOWN", n)

    def test_string_severity_is_preferred(self):
        self.assertEqual(remedify._sysdig_severity("Critical"), "CRITICAL")
        self.assertEqual(
            remedify._sysdig_severity({"value": "High"}), "HIGH")
        # A string label anywhere in the object wins over a numeric value.
        self.assertEqual(
            remedify._sysdig_severity({"value": 2, "label": "Medium"}),
            "MEDIUM")

    def test_raw_number_is_preserved(self):
        self.assertEqual(remedify._sysdig_severity_raw(2), 2)
        self.assertEqual(remedify._sysdig_severity_raw({"value": 0}), 0)
        self.assertIsNone(remedify._sysdig_severity_raw("High"))
        self.assertIsNone(
            remedify._sysdig_severity_raw({"value": "High"}))
        self.assertIsNone(remedify._sysdig_severity_raw(None))
        self.assertIsNone(remedify._sysdig_severity_raw(True))

    def test_plan_keeps_unknown_with_raw(self):
        plan = remedify.build_plan(
            remedify.parse_sysdig_json(sysdig_data(2)))
        self.assertEqual(len(plan["steps"]), 1)
        step = plan["steps"][0]
        self.assertEqual(step["severity"], "UNKNOWN")
        self.assertEqual(step["severity_raw"], [2])
        self.assertEqual(plan["items"][0]["severity_raw"], [2])

    def test_unknown_survives_min_severity(self):
        # --min-severity HIGH must not silently drop an UNKNOWN finding:
        # we cannot claim it is below HIGH.
        plan = remedify.build_plan(
            remedify.parse_sysdig_json(sysdig_data(0)),
            min_severity="HIGH")
        self.assertEqual([s["packages"] for s in plan["steps"]],
                         [["openssl"]])

    def test_unknown_unfixed_stays_visible_with_raw(self):
        plan = remedify.build_plan(
            remedify.parse_sysdig_json(sysdig_data(1, fixed=None)),
            min_severity="CRITICAL")
        self.assertEqual(len(plan["unfixed"]), 1)
        self.assertEqual(plan["unfixed"][0]["severity"], "UNKNOWN")
        self.assertEqual(plan["unfixed"][0]["severity_raw"], [1])

    def test_markdown_shows_unverified_numeric(self):
        plan = remedify.build_plan(
            remedify.parse_sysdig_json(sysdig_data(2)))
        md = remedify.render_markdown(plan)
        self.assertIn("UNKNOWN (numeric severity 2, unverified mapping)",
                      md)

    def test_json_output_carries_raw(self):
        plan = remedify.build_plan(
            remedify.parse_sysdig_json(sysdig_data(3)))
        out = json.loads(remedify.render_json(plan))
        self.assertEqual(out["steps"][0]["severity_raw"], [3])

    def test_fail_on_warns_instead_of_silent_pass(self):
        # UNKNOWN does not trip --fail-on HIGH (exit 0), but the CLI must
        # warn on stderr rather than pass silently.
        script = os.path.join(os.path.dirname(__file__), "..", "remedify.py")
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as f:
            json.dump(sysdig_data(0), f)
            path = f.name
        try:
            r = subprocess.run(
                [sys.executable, script, path, "--fail-on", "HIGH"],
                capture_output=True, text=True)
        finally:
            os.unlink(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UNKNOWN severity", r.stderr)
        self.assertIn("openssl", r.stdout)


if __name__ == "__main__":
    unittest.main()
