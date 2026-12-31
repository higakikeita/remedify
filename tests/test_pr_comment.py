import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify  # noqa: E402

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def load(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
        return json.load(f)


def ubuntu_plan():
    return remedify.build_plan(remedify.parse_trivy(load("trivy-ubuntu.json")))


class TestPrComment(unittest.TestCase):
    def test_starts_with_upsert_marker(self):
        out = remedify.render_pr_comment(ubuntu_plan())
        self.assertTrue(out.startswith("<!-- remedify:pr-comment -->"))

    def test_summary_and_step_table(self):
        out = remedify.render_pr_comment(ubuntu_plan())
        self.assertIn("**OS**: ubuntu 22.04", out)
        self.assertIn("**Highest severity**: `CRITICAL`", out)
        self.assertIn("| Package | Installed → Fix | Severity | Restart |", out)
        self.assertIn("`libssl3`", out)
        self.assertIn("🔁 reboot", out)  # libc6 / kernel steps

    def test_commands_folded_in_details(self):
        out = remedify.render_pr_comment(ubuntu_plan())
        self.assertIn("<details><summary>Fix commands</summary>", out)
        self.assertIn("apt-get install --only-upgrade libssl3=", out)

    def test_no_fix_kept_with_reason(self):
        out = remedify.render_pr_comment(ubuntu_plan())
        self.assertIn("No fix available", out)
        self.assertIn("`vim`", out)
        self.assertIn("No fixed version reported", out)

    def test_suppressed_kept_with_reason(self):
        plan = ubuntu_plan()
        plan["suppressed"] = [{
            "package": "curl", "ecosystem": None, "cve": "CVE-2023-0001",
            "severity": "MEDIUM", "reason": "not_affected: code not present",
            "source": "vex.json",
        }]
        out = remedify.render_pr_comment(plan)
        self.assertIn("Suppressed", out)
        self.assertIn("not_affected: code not present", out)

    def test_verify_guidance_present(self):
        out = remedify.render_pr_comment(ubuntu_plan())
        self.assertIn("--baseline before.json after.json", out)

    def test_step_cap_with_overflow_note(self):
        plan = ubuntu_plan()
        step = plan["steps"][0]
        plan["steps"] = [dict(step, packages=[f"pkg{i}"])
                         for i in range(remedify.PR_COMMENT_MAX_STEPS + 5)]
        out = remedify.render_pr_comment(plan)
        self.assertIn("and 5 more step(s) not shown", out)
        self.assertIn("`pkg0`", out)
        self.assertNotIn(f"`pkg{remedify.PR_COMMENT_MAX_STEPS}`", out)

    def test_untrusted_text_escaped_in_table(self):
        plan = ubuntu_plan()
        plan["steps"] = [dict(plan["steps"][0], packages=["a|b`c\nd"])]
        out = remedify.render_pr_comment(plan)
        self.assertIn("a\\|b'c d", out)

    def test_empty_plan(self):
        plan = remedify.build_plan(remedify.parse_trivy({"Results": []}))
        out = remedify.render_pr_comment(plan)
        self.assertIn("nothing to fix", out)

    def test_does_not_mutate_plan(self):
        plan = ubuntu_plan()
        before = copy.deepcopy(plan)
        remedify.render_pr_comment(plan)
        self.assertEqual(plan, before)


if __name__ == "__main__":
    unittest.main()
