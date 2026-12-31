"""CycloneDX VEX output: standard shape, state mapping, nothing dropped."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")

STATES = {"resolved", "resolved_with_pedigree", "exploitable", "in_triage",
          "false_positive", "not_affected"}


def plan_for(name):
    parsed = remedify.parse_scan_file(os.path.join(EXAMPLES, name))
    return remedify.build_plan(parsed)


def vex_for(name):
    return json.loads(remedify.render_cyclonedx_vex(plan_for(name)))


def by_kind(doc, kind):
    return [v for v in doc["vulnerabilities"]
            if {p["name"]: p["value"] for p in v["properties"]}
            .get("remedify:kind") == kind]


class TestCycloneDxVexShape(unittest.TestCase):
    def test_required_fields(self):
        doc = vex_for("trivy-ubuntu.json")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.5")
        self.assertTrue(doc["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(doc["version"], 1)
        tools = doc["metadata"]["tools"]
        self.assertEqual(tools[0]["name"], "remedify")
        self.assertTrue(doc["vulnerabilities"])
        refs = {c["bom-ref"] for c in doc["components"]}
        for vuln in doc["vulnerabilities"]:
            self.assertIn(vuln["analysis"]["state"], STATES)
            self.assertIn(vuln["ratings"][0]["severity"],
                          ("critical", "high", "medium", "low", "info",
                           "unknown", "none"))
            for affect in vuln["affects"]:
                self.assertIn(affect["ref"], refs,
                              "affects ref must resolve in components")

    def test_deterministic_no_timestamp(self):
        plan = plan_for("trivy-ubuntu.json")
        first = remedify.render_cyclonedx_vex(plan)
        second = remedify.render_cyclonedx_vex(plan)
        self.assertEqual(first, second)
        self.assertNotIn("timestamp", json.loads(first)["metadata"])

    def test_fix_step_is_exploitable_with_update_response(self):
        # "resolved" means remediated; a decided-but-unapplied fix must
        # stay open for VEX consumers, with the command as recommendation.
        doc = vex_for("trivy-ubuntu.json")
        steps = by_kind(doc, "fix-step")
        self.assertTrue(steps)
        for vuln in steps:
            self.assertEqual(vuln["analysis"]["state"], "exploitable")
            self.assertEqual(vuln["analysis"]["response"], ["update"])
            self.assertIn("not yet applied", vuln["analysis"]["detail"])
        libc = [v for v in steps if v["id"] == "CVE-2024-33599"]
        self.assertTrue(libc)
        self.assertIn("apt-get install", libc[0]["recommendation"])
        self.assertEqual(libc[0]["ratings"][0]["severity"], "critical")
        self.assertEqual(libc[0]["source"]["name"], "NVD")

    def test_no_fix_kept_in_triage(self):
        doc = vex_for("trivy-ubuntu.json")
        nofix = by_kind(doc, "no-fix")
        self.assertTrue(nofix, "no-fix findings must not be dropped")
        for vuln in nofix:
            self.assertEqual(vuln["analysis"]["state"], "in_triage")
            self.assertIn("No fix available", vuln["analysis"]["detail"])

    def test_app_step_and_unclassified(self):
        doc = vex_for("generic.json")
        app = by_kind(doc, "app-step")
        self.assertTrue(app)
        self.assertEqual(app[0]["analysis"]["state"], "exploitable")
        self.assertIn("npm install", app[0]["recommendation"])
        plan = plan_for("generic.json")
        plan["unclassified"] = [{
            "package": "mystery", "ecosystem": "conda",
            "installed": "1.0", "fix_version": "1.1",
            "severity": "HIGH", "cves": ["CVE-2024-1111"],
        }]
        doc = json.loads(remedify.render_cyclonedx_vex(plan))
        unc = by_kind(doc, "unclassified")
        self.assertEqual(len(unc), 1)
        self.assertEqual(unc[0]["analysis"]["state"], "in_triage")
        self.assertIn("conda", unc[0]["analysis"]["detail"])

    def test_suppressed_not_affected_with_justification(self):
        plan = plan_for("trivy-ubuntu.json")
        plan["suppressed"] = [
            {"package": "vim", "ecosystem": None, "cve": "CVE-2023-9999",
             "severity": "LOW",
             "reason": "VEX not_affected: "
                       "vulnerable_code_not_in_execute_path",
             "source": "vex"},
            {"package": "curl", "ecosystem": None, "cve": "CVE-2024-2222",
             "severity": "HIGH", "reason": "ignored: risk accepted",
             "source": "ignore"},
            {"package": "openssl", "ecosystem": None,
             "cve": "CVE-2024-3333", "severity": "MEDIUM",
             "reason": "VEX fixed: patched in our build", "source": "vex"},
        ]
        doc = json.loads(remedify.render_cyclonedx_vex(plan))
        sup = {v["id"]: v for v in by_kind(doc, "suppressed")}
        self.assertEqual(len(sup), 3)
        self.assertEqual(sup["CVE-2023-9999"]["analysis"]["state"],
                         "not_affected")
        self.assertEqual(
            sup["CVE-2023-9999"]["analysis"]["justification"],
            "code_not_reachable")
        self.assertEqual(sup["CVE-2024-2222"]["analysis"]["state"],
                         "not_affected")
        self.assertIn("risk accepted",
                      sup["CVE-2024-2222"]["analysis"]["detail"])
        self.assertNotIn("justification",
                         sup["CVE-2024-2222"]["analysis"])
        # Operator asserted `fixed` in their own VEX -> resolved is honest.
        self.assertEqual(sup["CVE-2024-3333"]["analysis"]["state"],
                         "resolved")

    def test_empty_plan_is_valid(self):
        plan = {"target": "clean", "os": "ubuntu 22.04", "context": "host",
                "steps": [], "app_steps": [], "unfixed": [],
                "unclassified": [], "suppressed": []}
        doc = json.loads(remedify.render_cyclonedx_vex(plan))
        self.assertEqual(doc["vulnerabilities"], [])
        self.assertEqual(doc["components"], [])

    def test_cli_format_cyclonedx_vex(self):
        out = subprocess.run(
            [sys.executable,
             os.path.join(os.path.dirname(__file__), "..", "remedify.py"),
             os.path.join(EXAMPLES, "trivy-ubuntu.json"),
             "--format", "cyclonedx-vex"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        doc = json.loads(out.stdout)
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertTrue(doc["vulnerabilities"])


if __name__ == "__main__":
    unittest.main()
