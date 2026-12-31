"""SARIF 2.1.0 output: standard shape, level mapping, nothing dropped."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def plan_for(name):
    parsed = remedify.parse_scan_file(os.path.join(EXAMPLES, name))
    return remedify.build_plan(parsed)


def sarif_for(name):
    return json.loads(remedify.render_sarif(plan_for(name)))


class TestSarifShape(unittest.TestCase):
    def test_required_fields(self):
        log = sarif_for("trivy-ubuntu.json")
        self.assertEqual(log["version"], "2.1.0")
        self.assertIn("$schema", log)
        run = log["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "remedify")
        self.assertTrue(driver["rules"])
        self.assertTrue(run["results"])
        rule_ids = {r["id"] for r in driver["rules"]}
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertIn(res["level"], ("error", "warning", "note"))
            self.assertTrue(res["message"]["text"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])

    def test_level_mapping(self):
        self.assertEqual(remedify.SARIF_LEVELS["CRITICAL"], "error")
        self.assertEqual(remedify.SARIF_LEVELS["HIGH"], "error")
        self.assertEqual(remedify.SARIF_LEVELS["MEDIUM"], "warning")
        self.assertEqual(remedify.SARIF_LEVELS["LOW"], "note")
        self.assertEqual(remedify.SARIF_LEVELS["UNKNOWN"], "note")
        log = sarif_for("trivy-ubuntu.json")
        crit = [r for r in log["runs"][0]["results"]
                if r["properties"].get("severity") == "CRITICAL"]
        self.assertTrue(crit)
        self.assertTrue(all(r["level"] == "error" for r in crit))

    def test_fix_step_properties(self):
        log = sarif_for("trivy-ubuntu.json")
        steps = [r for r in log["runs"][0]["results"]
                 if r["properties"].get("kind") == "fix-step"]
        self.assertTrue(steps)
        libc = [r for r in steps if "libc6" in r["properties"]["packages"]]
        self.assertTrue(libc)
        props = libc[0]["properties"]
        self.assertIn("apt-get install", props["command"])
        self.assertTrue(props["installed"])
        self.assertTrue(props["fixVersion"])
        self.assertTrue(props["rebootOrRestart"])  # libc hint carried over

    def test_no_fix_kept(self):
        log = sarif_for("trivy-ubuntu.json")
        nofix = [r for r in log["runs"][0]["results"]
                 if r["properties"].get("kind") == "no-fix"]
        self.assertTrue(nofix, "no-fix findings must not be dropped")
        self.assertTrue(all(r["properties"]["noFixReason"] for r in nofix))

    def test_suppressed_kept_with_suppressions(self):
        plan = plan_for("trivy-ubuntu.json")
        plan["suppressed"] = [{
            "package": "vim", "ecosystem": None, "cve": "CVE-2023-9999",
            "severity": "LOW", "reason": "not_affected: code not present",
            "source": "vex.json",
        }]
        log = json.loads(remedify.render_sarif(plan))
        sup = [r for r in log["runs"][0]["results"]
               if r["properties"].get("kind") == "suppressed"]
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]["suppressions"][0]["kind"], "external")
        self.assertIn("not_affected",
                      sup[0]["suppressions"][0]["justification"])

    def test_empty_plan_is_valid(self):
        plan = {"target": "clean", "os": "ubuntu 22.04", "context": "host",
                "steps": [], "app_steps": [], "unfixed": [],
                "unclassified": [], "suppressed": []}
        log = json.loads(remedify.render_sarif(plan))
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertEqual(log["runs"][0]["tool"]["driver"]["rules"], [])

    def test_cli_format_sarif(self):
        out = subprocess.run(
            [sys.executable,
             os.path.join(os.path.dirname(__file__), "..", "remedify.py"),
             os.path.join(EXAMPLES, "trivy-ubuntu.json"),
             "--format", "sarif"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        log = json.loads(out.stdout)
        self.assertEqual(log["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
