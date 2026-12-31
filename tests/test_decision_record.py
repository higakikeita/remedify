"""#26: decision record in --format json output.

The record must be deterministic (same input -> same decision_id, no
timestamps/randomness), additive (existing keys untouched), and keep
left-alone findings with reasons.
"""
import copy
import hashlib
import json
import os
import subprocess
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


class TestDecisionRecord(unittest.TestCase):
    def test_shape(self):
        record = remedify.decision_record(ubuntu_plan())
        self.assertEqual(record["schema_version"], 1)
        self.assertTrue(record["decision_id"].startswith("sha256:"))
        self.assertEqual(record["references"],
                         {"approval": None, "execution": None,
                          "verify": None})
        prov = record["provenance"]
        self.assertEqual(prov["target"], "prod-web-host (Ubuntu 22.04)")
        self.assertEqual(prov["os"], "ubuntu 22.04")
        steps = record["decision"]["steps"]
        self.assertTrue(steps)
        libc = [s for s in steps if "libc6" in s["packages"]][0]
        self.assertEqual(libc["kind"], "os")
        self.assertIn("apt-get install", libc["command"])
        self.assertTrue(libc["side_effects"]["reboot"])
        self.assertEqual(libc["rationale"]["severity"], "CRITICAL")

    def test_left_alone_keeps_no_fix_with_reason(self):
        record = remedify.decision_record(ubuntu_plan())
        vim = [e for e in record["left_alone"] if e["package"] == "vim"]
        self.assertEqual(len(vim), 1)
        self.assertEqual(vim[0]["reason"], "no_fix_available")

    def test_decision_id_is_deterministic(self):
        a = remedify.decision_record(ubuntu_plan())["decision_id"]
        b = remedify.decision_record(ubuntu_plan())["decision_id"]
        self.assertEqual(a, b)

    def test_decision_id_changes_with_decision(self):
        plan = ubuntu_plan()
        changed = copy.deepcopy(plan)
        changed["steps"] = changed["steps"][:-1]
        self.assertNotEqual(
            remedify.decision_record(plan)["decision_id"],
            remedify.decision_record(changed)["decision_id"])

    def test_render_json_is_additive(self):
        plan = ubuntu_plan()
        out = json.loads(remedify.render_json(plan))
        for key in ("target", "os", "steps", "app_steps", "unfixed",
                    "suppressed", "rejected"):
            self.assertIn(key, out)
        self.assertIn("decision_record", out)
        # Original plan dict is not mutated.
        self.assertNotIn("decision_record", plan)

    def test_verify_output_has_no_decision_record(self):
        before = remedify.parse_trivy(load("verify-before.json"))
        after = remedify.parse_trivy(load("verify-after.json"))
        out = json.loads(remedify.render_json(remedify.verify(before, after)))
        self.assertNotIn("decision_record", out)

    def test_cli_provenance_hashes_input_bytes(self):
        script = os.path.join(os.path.dirname(__file__), "..", "remedify.py")
        path = os.path.join(EXAMPLES, "trivy-ubuntu.json")
        with open(path, "rb") as f:
            expected = hashlib.sha256(
                f.read().decode("utf-8-sig").encode("utf-8")).hexdigest()
        r = subprocess.run([sys.executable, script, path, "--format", "json"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        prov = json.loads(r.stdout)["decision_record"]["provenance"]
        self.assertEqual(prov["input_format"], "trivy")
        self.assertEqual(prov["scanner"], "Trivy")
        self.assertEqual(prov["input_sha256"], expected)

    def test_cli_decision_id_stable_across_runs(self):
        script = os.path.join(os.path.dirname(__file__), "..", "remedify.py")
        path = os.path.join(EXAMPLES, "trivy-ubuntu.json")
        ids = []
        for _ in range(2):
            r = subprocess.run(
                [sys.executable, script, path, "--format", "json"],
                capture_output=True, text=True)
            ids.append(json.loads(r.stdout)["decision_record"]["decision_id"])
        self.assertEqual(ids[0], ids[1])


if __name__ == "__main__":
    unittest.main()
