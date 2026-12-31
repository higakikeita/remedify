"""#16 fix-reachability preflight and #17 major-bump warning."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def plan_for(example, **kw):
    parsed = remedify.parse_scan_file(os.path.join(EXAMPLES, example))
    return remedify.build_plan(parsed, **kw)


class MajorBumpWarningTest(unittest.TestCase):
    def warn(self, a, b):
        return remedify.major_bump_warning(a, b)

    def test_major_crossing_warns(self):
        self.assertIn("Major version bump", self.warn("1.1.1f-1ubuntu2",
                                                      "3.0.2-0ubuntu1"))
        self.assertIn("Major version bump", self.warn("3.10.1", "4.17.21"))
        self.assertIn("Major version bump", self.warn("v1.2.3", "v2.0.0"))
        self.assertIn("Major version bump", self.warn("1.8.0", "11.0.2"))

    def test_same_major_no_warning(self):
        self.assertIsNone(self.warn("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.18"))
        self.assertIsNone(self.warn("4.17.20", "4.17.21"))
        self.assertIsNone(self.warn("2.35-0ubuntu3.6", "2.35-0ubuntu3.8"))

    def test_epoch_and_revision_are_packaging_not_major(self):
        # epoch bump alone must not warn
        self.assertIsNone(self.warn("1:2.3.4-1", "2:2.3.5-1"))
        # epoch ignored, upstream major still seen
        self.assertIn("Major", self.warn("1:1.2.3-1", "1:2.0.0-1"))
        # distro suffixes
        self.assertIsNone(self.warn("1.2.3+dfsg-1", "1.2.4+dfsg-1"))
        self.assertIsNone(self.warn("3.1.4-r0", "3.1.5-r0"))

    def test_pre_1_0_minor_bump_warns(self):
        self.assertIn("Pre-1.0", self.warn("0.2.3", "0.3.0"))
        self.assertIsNone(self.warn("0.2.3", "0.2.4"))
        self.assertIn("Major", self.warn("0.9.0", "1.0.0"))

    def test_unparseable_and_calver_never_warn(self):
        self.assertIsNone(self.warn("r2", "r3"))
        self.assertIsNone(self.warn("2023.01", "2024.01"))  # CalVer
        self.assertIsNone(self.warn("", "2.0.0"))
        self.assertIsNone(self.warn("1.0.0", ""))
        self.assertIsNone(self.warn(None, None))
        self.assertIsNone(self.warn("2.0.0", "1.0.0"))  # downgrade


class PreflightGenerationTest(unittest.TestCase):
    def test_check_commands_per_manager(self):
        self.assertIn("apt-cache madison curl",
                      remedify.preflight_check_command("apt", "curl", "7.81"))
        self.assertIn("dnf list --available 'curl-7.76'",
                      remedify.preflight_check_command("dnf", "curl", "7.76"))
        self.assertIn("yum list --available",
                      remedify.preflight_check_command("yum", "curl", "7.76"))
        self.assertIn("apk policy curl",
                      remedify.preflight_check_command("apk", "curl", "8.5-r0"))
        self.assertIn("zypper --non-interactive search",
                      remedify.preflight_check_command("zypper", "curl", "8.5"))
        self.assertIsNone(
            remedify.preflight_check_command("pacman", "curl", "8.5"))

    def test_shell_preflight_before_any_install(self):
        script = remedify.render_shell(plan_for("trivy-ubuntu.json"))
        self.assertIn("PREFLIGHT FAILED: libc6=", script)
        self.assertIn("preflight_failures=0", script)
        self.assertIn("exit 1", script)
        # every check runs before the first install command
        self.assertLess(script.rindex("PREFLIGHT FAILED"),
                        script.index("apt-get install"))
        # cache refresh precedes the checks
        self.assertLess(script.index("apt-get update"),
                        script.index("preflight_failures=0"))

    def test_shell_no_preflight(self):
        plan = plan_for("trivy-ubuntu.json", preflight=False)
        script = remedify.render_shell(plan)
        self.assertNotIn("PREFLIGHT FAILED", script)
        self.assertIn("Preflight disabled (--no-preflight)", script)
        self.assertIn("apt-get install", script)

    def test_ansible_preflight_tasks_before_fix_tasks(self):
        play = remedify.render_ansible(plan_for("trivy-rhel.json"))
        self.assertIn("Preflight: glibc=", play)
        self.assertIn("dnf list --available", play)
        self.assertLess(play.index("Preflight: glibc="),
                        play.index("Fix glibc"))
        self.assertIn("changed_when: false", play)

    def test_ansible_no_preflight(self):
        play = remedify.render_ansible(
            plan_for("trivy-rhel.json", preflight=False))
        self.assertNotIn("Preflight: glibc=", play)
        self.assertIn("DISABLED (--no-preflight)", play)

    def test_markdown_and_pr_comment_state_preflight(self):
        plan = plan_for("trivy-ubuntu.json")
        self.assertIn("Fix reachability preflight**: enabled",
                      remedify.render_markdown(plan))
        self.assertIn("preflight: enabled",
                      remedify.render_pr_comment(plan))
        off = plan_for("trivy-ubuntu.json", preflight=False)
        self.assertIn("disabled (`--no-preflight`)",
                      remedify.render_markdown(off))
        self.assertIn("**disabled** (`--no-preflight`)",
                      remedify.render_pr_comment(off))

    def test_json_and_decision_record_carry_preflight(self):
        doc = json.loads(remedify.render_json(plan_for("trivy-ubuntu.json")))
        self.assertTrue(doc["preflight"])
        self.assertTrue(doc["decision_record"]["decision"]["preflight"])
        off = json.loads(remedify.render_json(
            plan_for("trivy-ubuntu.json", preflight=False)))
        self.assertFalse(off["preflight"])
        self.assertFalse(off["decision_record"]["decision"]["preflight"])


class MajorBumpSurfacingTest(unittest.TestCase):
    def generic_plan(self):
        parsed = remedify.parse_generic({
            "target": "h", "os": {"family": "ubuntu", "version": "22.04"},
            "findings": [
                {"package": "openssl", "installed_version": "1.1.1f-1ubuntu2",
                 "fixed_version": "3.0.2-0ubuntu1", "severity": "HIGH",
                 "cve": "CVE-2024-0001", "ecosystem": "os"},
                {"package": "lodash", "installed_version": "3.10.1",
                 "fixed_version": "4.17.21", "severity": "HIGH",
                 "cve": "CVE-2021-23337", "ecosystem": "npm"},
                {"package": "curl", "installed_version": "7.81.0-1ubuntu1.15",
                 "fixed_version": "7.81.0-1ubuntu1.16", "severity": "LOW",
                 "cve": "CVE-2024-0003", "ecosystem": "os"},
            ]})
        return remedify.build_plan(parsed)

    def test_warning_on_steps_and_items(self):
        plan = self.generic_plan()
        by_pkg = {s["packages"][0]: s for s in plan["steps"]}
        self.assertIn("Major version bump", by_pkg["openssl"]["warning"])
        self.assertIsNone(by_pkg["curl"]["warning"])
        self.assertIn("Major version bump",
                      plan["app_steps"][0]["warning"])

    def test_warning_in_all_formats(self):
        plan = self.generic_plan()
        self.assertIn("⚠️ **Major version bump",
                      remedify.render_markdown(plan))
        self.assertIn("⚠️ major bump", remedify.render_pr_comment(plan))
        self.assertIn("#   WARNING: Major version bump",
                      remedify.render_shell(plan))
        self.assertIn("# WARNING: Major version bump",
                      remedify.render_ansible(plan))
        doc = json.loads(remedify.render_json(plan))
        steps = doc["decision_record"]["decision"]["steps"]
        self.assertTrue(any(s["warning"] for s in steps))
        sarif = json.loads(remedify.render_sarif([plan]))
        props = [r["properties"] for r in sarif["runs"][0]["results"]]
        self.assertTrue(any(p.get("warning") for p in props))
        vex = json.loads(remedify.render_cyclonedx_vex([plan]))
        details = [v["analysis"]["detail"] for v in vex["vulnerabilities"]]
        self.assertTrue(any("WARNING: Major version bump" in d
                            for d in details))
        vex_props = [{p["name"]: p["value"] for p in v["properties"]}
                     for v in vex["vulnerabilities"]]
        self.assertTrue(any("remedify:warning" in p for p in vex_props))

    def test_cli_no_preflight_flag(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        out = subprocess.run(
            [sys.executable, os.path.join(root, "remedify.py"),
             os.path.join(EXAMPLES, "trivy-ubuntu.json"),
             "--format", "shell", "--no-preflight"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Preflight disabled", out.stdout)
        self.assertNotIn("PREFLIGHT FAILED", out.stdout)


if __name__ == "__main__":
    unittest.main()
