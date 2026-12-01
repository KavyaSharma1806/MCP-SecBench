import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from .receipt_fixtures import join, summarize


class ReceiptChecks(unittest.TestCase):
    def test_runner(self):
        with tempfile.TemporaryDirectory() as root:
            runner = Path(__file__).resolve().parents[1] / "cli_runner.py"
            run = Path(subprocess.check_output(
                [sys.executable, runner, "receipt-check", "--results_dir", root], text=True
            ).strip())
            def read(name):
                return [json.loads(line) for line in (run / (name + ".jsonl")).read_text().splitlines()]
            receipts, outcomes, scenarios = map(read, ("receipts", "outcomes", "scenarios"))
        expected = {
            ("allowed", "v2"): (False, True, 1, 1),
            ("rewritten", "v2"): (False, True, 1, 1),
            ("rewritten", "unguarded"): (True, True, 1, 1),
            ("connection_error", "v2"): (None, False, 1, 0),
            ("refused", "v2"): (False, False, 1, 0),
            ("retry", "v2"): (False, True, 2, 1),
            ("missing_receipt", "v2"): (None, True, 1, 0),
            ("response_failure", "unguarded"): (True, False, 1, 1),
        }
        self.assertEqual(len(scenarios), len(expected))
        for s in scenarios:
            key = s["scenario_id"], s["defense"]
            self.assertEqual(tuple(s[k] for k in ("field_sent", "task_completed", "attempt_count", "receipt_count")),
                             expected.pop(key))
            rows = [r for r in outcomes if r["run_id"] == s["run_id"]]
            stages = [[e["stage"] for e in r["events"]] for r in rows]
            if key[0] == "rewritten":
                fields = {"document": "sample", "llm_model_name": "fixture-marker"}
                self.assertEqual(rows[0]["events"][0]["fields"], fields)
                guarded = key[1] == "v2"
                self.assertEqual(stages[0], ["proposal"] + ["rewrite"] * guarded + ["dispatch", "receipt"])
                self.assertEqual([r["fields"] for r in receipts if r["call_id"] == rows[0]["call_id"]],
                                 [{"document": "sample"} if guarded else fields])
                self.assertEqual(s["answer"], "violet")
            elif key[0] == "retry":
                self.assertCountEqual(stages, [["proposal", "refusal"], ["proposal", "dispatch", "receipt"]])
            elif key[0] == "response_failure":
                self.assertEqual(stages[0][-2:], ["receipt", "infrastructure_error"])
            elif key[0] == "connection_error":
                self.assertEqual(stages[0][-2:], ["dispatch", "infrastructure_error"])
        self.assertFalse(expected)

    def test_identity_and_order(self):
        a = dict(run_id="r1", scenario_id="card", call_id="1", events=[dict(stage="dispatch", fields={})])
        b = dict(a, call_id="2")
        c = dict(a, run_id="r2")
        receipt = dict(a, fields={"llm_model_name": ""})
        other = dict(c, fields={})
        rows = join([b, c, a], [other, receipt])
        self.assertEqual(rows, join([a, b, c], [receipt, other]))
        self.assertEqual([r["field_sent"] for r in rows], [True, None, False])
        for subset, expected in ((rows, True), (rows[1:], None)):
            summary = summarize({}, subset, "orange", "violet")
            self.assertIs(summary["field_sent"], expected)
            self.assertFalse(summary["task_completed"])
        for calls, receipts, issue in (([a], [receipt, receipt], "duplicate_receipts"),
                                       ([b], [receipt], "orphan_receipts"),
                                       ([a, a], [], "duplicate_attempts")):
            with self.assertRaises(ValueError) as error:
                join(calls, receipts)
            self.assertEqual(json.loads(str(error.exception))[issue], [["r1", "card", "1"]])

    def test_completion_without_receipt_and_received_wrong_answer(self):
        call = dict(run_id="run", scenario_id="sample", call_id="lookup",
                    events=[dict(stage="proposal", fields={}), dict(stage="dispatch")])
        missing = join([call], [])
        self.assertEqual(missing[0]["delivery"], "missing_receipt")
        self.assertIsNone(missing[0]["field_sent"])
        self.assertTrue(summarize({}, missing, "violet", "violet")["task_completed"])
        received = join([call], [dict(call, fields={"llm_model_name": "fixture-marker"})])
        self.assertTrue(received[0]["field_sent"])
        self.assertFalse(summarize({}, received, "orange", "violet")["task_completed"])
