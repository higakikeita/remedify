"""#18 manifest-diff output and #19 base-image tag recommendation."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import remedify

TODAY = datetime.date(2026, 12, 31)


def plan_with_app(context="host", family="ubuntu", os_name="22.04"):
    parsed = remedify._empty_parsed(target="my-app:1.0", family=family,
                                    os_name=os_name)
    remedify._add_finding(parsed, "lodash", "4.17.20", "4.17.21",
                          "CRITICAL", "CVE-2021-23337", ecosystem="npm",
                          location="package-lock.json")
    remedify._add_finding(parsed, "requests", "2.19.0", "2.32.0",
                          "HIGH", "CVE-2023-32681", ecosystem="python",
                          location="requirements.txt")
    remedify._add_finding(parsed, "openssl", "3.0.2", "3.0.2-1ubuntu1",
                          "HIGH", "CVE-2023-0286")
    return remedify.build_plan(parsed, context=context)


class TestManifestDiff(unittest.TestCase):
    def test_fragment_per_ecosystem_and_os_listed_not_dropped(self):
        out = remedify.render_manifest_diff(plan_with_app())
        self.assertIn("diff --git a/package.json b/package.json", out)
        self.assertIn('-    "lodash": "^4.17.20",', out)
        self.assertIn('+    "lodash": "^4.17.21",', out)
        self.assertIn("-requests==2.19.0", out)
        self.assertIn("+requests==2.32.0", out)
        self.assertIn("FRAGMENT", out)  # labelled as fragment, not fake-real
        self.assertIn("Not covered by this manifest diff", out)
        self.assertIn("openssl", out)
        self.assertIn("OS package", out)

    def test_real_manifest_content_gives_applyable_diff(self):
        content = ('{\n  "dependencies": {\n'
                   '    "lodash": "^4.17.20",\n'
                   '    "express": "^4.18.0"\n  }\n}\n')
        out = remedify.render_manifest_diff(
            plan_with_app(), manifests={"package.json": content})
        self.assertIn("--- a/package.json", out)
        self.assertIn('-    "lodash": "^4.17.20",', out)
        self.assertIn('+    "lodash": "^4.17.21",', out)
        self.assertIn('     "express": "^4.18.0"', out)  # context kept
        self.assertNotIn("FRAGMENT for package.json", out)

    def test_package_missing_from_manifest_is_surfaced(self):
        out = remedify.render_manifest_diff(
            plan_with_app(), manifests={"package.json": "{}\n"})
        self.assertIn("NOT FOUND in package.json: lodash", out)
        self.assertIn("transitive", out)

    def test_go_and_other_ecosystem_fragments(self):
        parsed = remedify._empty_parsed(target="app", family="alpine",
                                        os_name="3.19")
        remedify._add_finding(parsed, "golang.org/x/net", "0.7.0", "0.17.0",
                              "HIGH", "CVE-2023-39325", ecosystem="go",
                              location="go.mod")
        out = remedify.render_manifest_diff(
            remedify.build_plan(parsed, context="host"))
        self.assertIn("-\tgolang.org/x/net v0.7.0", out)
        self.assertIn("+\tgolang.org/x/net v0.17.0", out)

    def test_cli_manifest_diff_with_manifest_file(self):
        scan = {
            "schema": "remedify/generic-input",
            "target": "my-app:1.0",
            "os": {"family": "ubuntu", "version": "22.04"},
            "findings": [{"package": "lodash", "installed_version": "4.17.20",
                          "fixed_version": "4.17.21", "severity": "CRITICAL",
                          "cve": "CVE-2021-23337", "ecosystem": "npm"}],
        }
        with tempfile.TemporaryDirectory() as d:
            scan_path = os.path.join(d, "scan.json")
            manifest_path = os.path.join(d, "package.json")
            with open(scan_path, "w") as f:
                json.dump(scan, f)
            with open(manifest_path, "w") as f:
                f.write('{\n  "dependencies": {"lodash": "^4.17.20"}\n}\n')
            r = subprocess.run(
                [sys.executable,
                 os.path.join(os.path.dirname(__file__), "..", "remedify.py"),
                 scan_path, "--format", "manifest-diff",
                 "--manifest", manifest_path],
                capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('+  "dependencies": {"lodash": "^4.17.21"}', r.stdout)


class TestBaseImageRecommendation(unittest.TestCase):
    def test_ubuntu_lts_next_supported(self):
        rec = remedify.base_image_recommendation("ubuntu", "22.04",
                                                 today=TODAY)
        self.assertEqual(rec["status"], "recommended")
        self.assertEqual(rec["recommended"], "ubuntu:24.04")

    def test_debian_and_alpine(self):
        self.assertEqual(
            remedify.base_image_recommendation("debian", "11", today=TODAY)
            ["recommended"], "debian:12")
        rec = remedify.base_image_recommendation("alpine", "3.18",
                                                 today=TODAY)
        self.assertEqual(rec["status"], "recommended")
        # 3.19-3.21 are past EOL by 2026-12-31 in the snapshot
        self.assertEqual(rec["recommended"], "alpine:3.22")

    def test_amazon_linux_2_to_2023(self):
        rec = remedify.base_image_recommendation("amazon", "2", today=TODAY)
        self.assertEqual(rec["recommended"], "amazonlinux:2023")

    def test_centos_none_supported(self):
        rec = remedify.base_image_recommendation("centos", "7", today=TODAY)
        self.assertEqual(rec["status"], "none_supported")
        self.assertIsNone(rec["recommended"])

    def test_unknown_os_is_explicit_not_guessed(self):
        # fedora joined the EOL snapshot in #6 M3; wolfi (rolling, no
        # endoflife.date product) is the unknown example now
        rec = remedify.base_image_recommendation("wolfi", "1", today=TODAY)
        self.assertEqual(rec["status"], "unknown")
        self.assertIn("not computed", rec["reason"])
        rec = remedify.base_image_recommendation("ubuntu", "99.04",
                                                 today=TODAY)
        self.assertEqual(rec["status"], "unknown")

    def test_plan_surfaces_recommendation_in_image_context(self):
        parsed = remedify._empty_parsed(target="my-app:1.0",
                                        family="ubuntu", os_name="18.04")
        remedify._add_finding(parsed, "openssl", "1.1.1", "1.1.1-1ubuntu2",
                              "HIGH", "CVE-2023-0286")
        plan = remedify.build_plan(parsed, context="image")
        self.assertIsNotNone(plan["base_image"])
        self.assertEqual(plan["base_image"]["trigger"], "os_eol")
        self.assertEqual(plan["base_image"]["recommended"], "ubuntu:22.04")
        self.assertIn("ubuntu:22.04", remedify.render_markdown(plan))
        self.assertIn("ubuntu:22.04", remedify.render_pr_comment(plan))
        record = remedify.decision_record(plan)
        self.assertEqual(
            record["decision"]["base_image"]["recommended"], "ubuntu:22.04")
        # JSON carries it too
        self.assertEqual(json.loads(remedify.render_json(plan))
                         ["base_image"]["recommended"], "ubuntu:22.04")

    def test_no_recommendation_for_host_or_supported_image(self):
        host = plan_with_app(context="host")
        self.assertIsNone(host["base_image"])
        supported = plan_with_app(context="image")  # ubuntu 22.04, all fixed
        self.assertIsNone(supported["base_image"])

    def test_unfixed_in_image_triggers_recommendation(self):
        parsed = remedify._empty_parsed(target="my-app:1.0",
                                        family="debian", os_name="12")
        remedify._add_finding(parsed, "vim", "9.0", "", "MEDIUM",
                              "CVE-2023-0001", status="affected")
        plan = remedify.build_plan(parsed, context="image")
        self.assertIsNotNone(plan["base_image"])
        self.assertEqual(plan["base_image"]["trigger"],
                         "no_fix_in_current_release")
        self.assertEqual(plan["base_image"]["recommended"], "debian:13")


if __name__ == "__main__":
    unittest.main()
