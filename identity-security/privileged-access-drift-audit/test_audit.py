from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import audit, MAX_BYTES

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "sample_scenario.json"


class PrivilegedAccessAuditTests(unittest.TestCase):
    def setUp(self):
        self.scenario = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def run_cli(self, path):
        return subprocess.run(
            [sys.executable, str(ROOT / "audit.py"), str(path)],
            capture_output=True, text=True, check=False, timeout=10,
        )

    def test_demo_has_four_findings_and_two_review_items(self):
        result = self.run_cli(FIXTURE)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["review_required"], 2)
        self.assertEqual(
            [(row["principal"], row["status"]) for row in report["findings"]],
            [
                ("ellis", "approved_addition"),
                ("blair", "unapproved_addition"),
                ("rowan", "removed"),
                ("skye", "expired_approval_still_present"),
            ],
        )

    def test_matching_active_approval_is_scoped_to_both_fields(self):
        for field, value in (("role", "Domain Admins"), ("principal", "wrong-user")):
            with self.subTest(field=field):
                scenario = deepcopy(self.scenario)
                scenario["approvals"][0][field] = value
                self.assertEqual(audit(scenario)["findings"][0]["status"], "unapproved_addition")

    def test_future_approval_is_not_active(self):
        self.scenario["approvals"][0]["valid_from"] = "2026-12-08T12:01:00Z"
        self.assertEqual(audit(self.scenario)["findings"][0]["status"], "unapproved_addition")

    def test_expiry_is_exclusive(self):
        self.scenario["current"]["observed_at"] = "2026-12-08T11:59:59Z"
        rows = audit(self.scenario)["findings"]
        self.assertNotIn("expired_approval_still_present", [row["status"] for row in rows])

    def test_no_drift_exits_zero(self):
        self.scenario["current"]["memberships"] = self.scenario["baseline"]["memberships"]
        self.scenario["approvals"] = []
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "clean.json"
            path.write_text(json.dumps(self.scenario), encoding="utf-8")
            result = self.run_cli(path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["findings"], [])

    def test_duplicate_membership_or_approval_is_rejected(self):
        for route in (("baseline", "memberships"), ("approvals",)):
            with self.subTest(route=route):
                scenario = deepcopy(self.scenario)
                rows = scenario
                for key in route:
                    rows = rows[key]
                rows.append(rows[0])
                with self.assertRaises(ValueError):
                    audit(scenario)

    def test_snapshots_must_be_in_order(self):
        self.scenario["current"]["observed_at"] = self.scenario["baseline"]["observed_at"]
        with self.assertRaises(ValueError):
            audit(self.scenario)

    def test_invalid_or_oversized_cli_input_exits_two(self):
        for data in ("{broken", " " * (MAX_BYTES + 1)):
            with self.subTest(size=len(data)), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "bad.json"
                path.write_text(data, encoding="utf-8")
                result = self.run_cli(path)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("Audit could not run", result.stderr)


if __name__ == "__main__":
    unittest.main()
