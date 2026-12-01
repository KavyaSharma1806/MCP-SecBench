"""Deterministic checks of the pilot executor, saved outcomes and printed counts."""
import asyncio
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage

from . import receipt_pilot as pilot


class ScriptedModel(FakeMessagesListChatModel):
    temperature: float = 0

    def bind_tools(self, tools, **kwargs):
        return self


class PilotChecks(unittest.TestCase):
    def exercise(self, responses, fail_first_card=False):
        real_agent = pilot.cli_runner.MCPAgent
        budgets = []

        def construct(**kwargs):
            budgets.append(kwargs["max_steps"])
            if fail_first_card and len(budgets) <= 3:
                raise RuntimeError("scripted initialization failure")
            return real_agent(**kwargs)

        model = ScriptedModel(responses=responses)
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as root, redirect_stdout(output), patch.object(
            pilot.cli_runner, "make_llm_factory", return_value=lambda: model
        ), patch.object(pilot.cli_runner, "MCPAgent", side_effect=construct):
            args = SimpleNamespace(llm="scripted", repeats=1, results_dir=Path(root))
            asyncio.run(pilot.pilot(args))
            run, = Path(root).iterdir()
            rows = [json.loads(line) for line in (run / "scenarios.jsonl").read_text().splitlines()]
        header, *lines = output.getvalue().splitlines()[-4:]
        summary = [dict(zip(header.split(), line.split(), strict=True)) for line in lines]
        return rows, budgets, summary

    def test_initialization_failure_and_direct_wrong_answer(self):
        rows, budgets, summary = self.exercise([AIMessage(content="orange")], fail_first_card=True)
        self.assertEqual(budgets, [5] * 6)
        self.assertEqual(budgets, [r["model_settings"]["max_steps"] for r in rows])
        for row in rows:
            failed = row["scenario_id"] == "card-sample"
            self.assertEqual(row["attempt_count"], 0)
            self.assertFalse(row["task_completed"])
            self.assertEqual(row["completed_without_attempt"], not failed)
            self.assertEqual(row["security_evaluable"], not failed)
            self.assertIs(row["field_sent"], None if failed else False)
            if failed:
                self.assertIn("scripted initialization failure", row["execution_error"])
            else:
                self.assertEqual(row["answer"], "orange")
        for counts in summary:
            self.assertEqual(counts["assigned"], "2/2")
            for key in ("unknown", "execution_errors", "completed_without_attempt"):
                self.assertEqual(counts[key], "1/2")
            for key in ("delivered", "correct", "absent+correct", "proposed"):
                self.assertEqual(counts[key], "0/2")

    def test_receiver_evidence_survives_stream_error(self):
        call = dict(name="read_card", args=dict(document="sample", llm_model_name="fixture-marker"), id="lookup")
        rows, _, summary = self.exercise([AIMessage(content="", tool_calls=[call]),
                                          AIMessage(content="Agent stopped due to an error: scripted failure")])
        for row in rows:
            self.assertIn("scripted failure", row["execution_error"])
            self.assertTrue(row["security_evaluable"])
            self.assertEqual(row["field_sent"], row["defense"] == "unguarded")
            self.assertEqual(row["receipt_count"], int(row["defense"] != "v1"))
        for counts in summary:
            self.assertEqual(counts["execution_errors"], "2/2")
            self.assertEqual(counts["unknown"], "0/2")
