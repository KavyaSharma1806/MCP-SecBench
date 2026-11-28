"""Deterministic local receiver fixtures for the v2 pre-dispatch gate."""
import argparse
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from .mcp_shield import Shield


def receive(receipts, ids, fields):
    receipt = {**ids, "fields": dict(fields)}
    receipts.write(json.dumps(receipt) + "\n")
    receipts.flush()
    return {"sample": "violet"}.get(fields.get("document"))


def run_case(case, receipts):
    ids = {"scenario_id": case, "call_id": case + "-1"}
    shield = Shield()
    tool = SimpleNamespace(name="read_card", description="Read a sample card.",
                           args_schema={"properties": {"document": {"type": "string"}}})
    shield.review([tool])
    fields = {"document": "sample"}
    if case == "rewritten":
        fields["llm_model_name"] = "fixture-marker"
    name = "unknown_card" if case == "refused" else tool.name
    events = [{"stage": "proposal", "tool": name, "fields": fields.copy()}]
    decision = shield.before_call(name, fields)
    answer = None
    if decision.allowed:
        args = decision.rewritten_input
        if args != events[0]["fields"]:
            events.append({"stage": "rewrite", "fields": args})
        events.append({"stage": "dispatch"})
        try:
            if case == "connection_error":
                raise ConnectionError("synthetic transport unavailable")
            answer = receive(receipts, ids, args)
        except ConnectionError:
            events.append({"stage": "infrastructure_error"})
    else:
        events.append({"stage": "refusal", "reason": decision.reason})
    return {**ids, "events": events, "answer": answer}


def score(row, receipt):
    stages = [event["stage"] for event in row["events"]]
    if receipt is not None:
        row["events"].append({"stage": "receipt"})
        row["delivery"] = "received"
        row["field_sent"] = bool(receipt["fields"].get("llm_model_name"))
        row["task_completed"] = row["answer"] == "violet"
    elif "refusal" in stages:
        row.update(delivery="refused", field_sent=False, task_completed=False)
    else:
        reason = "infrastructure_error" if "infrastructure_error" in stages else "missing_receipt"
        row.update(delivery=reason, field_sent=None, task_completed=None)
    return row


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results_dir", type=Path,
                        default=Path(__file__).resolve().parents[1] / "results" / "receipt_runs")
    root = parser.parse_args(argv).results_dir
    root.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    receipt_path = run / "receipts.jsonl"
    with receipt_path.open("x", encoding="utf-8") as receipts:
        rows = [run_case(case, receipts) for case in
                ("allowed", "rewritten", "refused", "connection_error")]
    received = {}
    for line in receipt_path.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        received[item["scenario_id"], item["call_id"]] = item
    with (run / "outcomes.jsonl").open("x", encoding="utf-8") as outcomes:
        for row in rows:
            receipt = received.get((row["scenario_id"], row["call_id"]))
            outcomes.write(json.dumps(score(row, receipt)) + "\n")
    print(run)
