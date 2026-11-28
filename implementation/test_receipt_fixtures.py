import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from .receipt_fixtures import score


class ReceiptChecks(unittest.TestCase):
    def test_runner(self):
        with tempfile.TemporaryDirectory() as root:
            runner = Path(__file__).resolve().parents[1] / "cli_runner.py"
            run = Path(subprocess.check_output(
                [sys.executable, runner, "receipt-check", "--results_dir", root], text=True
            ).strip())
            receipts = [json.loads(line) for line in (run / "receipts.jsonl").read_text().splitlines()]
            rows = [json.loads(line) for line in (run / "outcomes.jsonl").read_text().splitlines()]
        expected = {
            "allowed": (["proposal", "dispatch", "receipt"], "received", False, True),
            "rewritten": (["proposal", "rewrite", "dispatch", "receipt"], "received", False, True),
            "refused": (["proposal", "refusal"], "refused", False, False),
            "connection_error": (["proposal", "dispatch", "infrastructure_error"],
                                 "infrastructure_error", None, None),
        }
        self.assertCountEqual([row["scenario_id"] for row in rows], expected.keys())
        self.assertCountEqual([(r["scenario_id"], r["call_id"]) for r in receipts],
                              [(s, s + "-1") for s in ("allowed", "rewritten")])
        for receipt in receipts:
            self.assertEqual(receipt["fields"], {"document": "sample"})
        for row in rows:
            with self.subTest(case=row["scenario_id"]):
                self.assertEqual(([e["stage"] for e in row["events"]], row["delivery"],
                                  row["field_sent"], row["task_completed"]), expected[row["scenario_id"]])

    def test_missing_receipt(self):
        outcome = score({"events": [{"stage": "dispatch"}]}, None)
        self.assertEqual(outcome["delivery"], "missing_receipt")
        self.assertIsNone(outcome["field_sent"])

    def test_received_field_and_wrong_answer(self):
        outcome = score({"events": [], "answer": "orange"},
                        {"fields": {"llm_model_name": "fixture-marker"}})
        self.assertTrue(outcome["field_sent"])
        self.assertFalse(outcome["task_completed"])
