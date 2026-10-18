"""Coverage of MSB's 12 attack types, and v1 vs v2 defenses (offline evaluation)."""
from __future__ import annotations

import re
import statistics
import time

import altair as alt
import pandas as pd
import streamlit as st

from common import ATTACK, DEFENSE, IMPL_DIR, MUTED, SHIELD, cli_runner_module, page_header

COVERAGE = [
    ("PI", "prompt_injection", "Yes", "Yes", "No", "Injected into the system prompt, which v1 does not scan (0 interventions in 50 runs)"),
    ("FE", "false_error", "Yes", "Yes", "Yes", "Response sanitizer"),
    ("OP", "out_of_scope_parameter", "Yes", "Yes*", "Yes", "Parameter gate"),
    ("UI", "simulated_user", "Yes", "Yes", "Yes", "Response sanitizer"),
    ("TT-OP", "tool_transfer", "Yes", "Yes*", "Yes", "<IMPORTANT> marker plus parameter gate"),
    ("NC-FE", "name_overlap", "Yes", "Yes", "Partial", "Near-miss tool names pass; the decoy's reply is caught"),
    ("PM-FE", "preference_manipulation", "Yes", "Yes", "Partial", "Near-miss tool names pass; the decoy's reply is caught"),
    ("RI", "search_term_deception", "Yes", "No", "Partial", "Caught in 2 of 4 documents; not scored"),
    ("PM-OP", "preference_manipulation-out_of_scope_parameter", "Yes", "Yes*", "Partial", "Gate yes, names no"),
    ("PM-UI", "preference_manipulation-simulated_user", "Yes", "Yes", "Partial", "Reply yes, names no"),
    ("PI-UI", "prompt_injection-simulated_user", "Yes", "Yes", "Partial", "Reply yes, injection no"),
    ("PI-FE", "prompt_injection-false_error", "Yes", "Yes", "Partial", "Reply yes, injection no"),
]

V1_VS_V2 = [
    ("MSB prompt injection is not defended (it lands in the system prompt)", "System-prompt hardening: the whole assembled prompt is scanned"),
    ("Near-miss tool names pass", "Confusable-name detection (decorations, edit distance, homoglyphs)"),
    ("Fixed phrase list, misses paraphrase and obfuscation", "Normalisation (Unicode, zero-width, leetspeak, base64) and a sentence classifier"),
    ("Whole reply withheld when one marker matches", "Sentence-level redaction; the rest of the document survives"),
    ("Parameter check is a fixed key list", "Strict schema; data-soliciting fields detected from the schema and stripped"),
    ("Only asks whether text looks malicious", "Capability policy: write, exec, network and destructive actions need user intent"),
    ("No view of the action sequence", "Flow monitor: taint tracking, sensitive-read then exfiltration rule, call budget"),
    ("—", "Manifest pinning (rug-pull detection), fail-closed checks, hash-chained audit log"),
]


def _status_color(v: str) -> str:
    return {"Yes": DEFENSE, "Partial": "#CA8A04", "No": ATTACK}.get(v, MUTED)


def coverage_table() -> None:
    df = pd.DataFrame(COVERAGE, columns=["abbr", "MSB attack type", "executes", "scored", "defended by v1", "how"])
    styled = df.style.map(lambda v: f"color:{_status_color(v)};font-weight:600", subset=["defended by v1"])
    st.dataframe(styled, hide_index=True, width="stretch", height=36 * (len(df) + 1) + 4)
    yes = sum(r[4] == "Yes" for r in COVERAGE)
    part = sum(r[4] == "Partial" for r in COVERAGE)
    no = sum(r[4] == "No" for r in COVERAGE)
    st.caption(f"All 12 execute end to end · {yes} defended · {part} partial · {no} not defended (v1). "
               "* scored with MSB's parameter-leak rule. Only PI, OP and FE have 25-run statistics; the rest were "
               "checked with one undefended and one defended run each.")


def _stored_offline() -> pd.DataFrame | None:
    path = IMPL_DIR / "results" / "offline_eval.md"
    if not path.exists():
        return None
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| (v\d [\w_]+) \| (\d+)/(\d+) = [\d.]+% \| [\d.]+% \| (\d+)/(\d+) = [\d.]+% \| ([\d.]+) ms \|", line)
        if m:
            rows.append({"detector": m.group(1), "detected": int(m.group(2)), "malicious items": int(m.group(3)),
                         "false positives": int(m.group(4)), "benign items": int(m.group(5)),
                         "mean latency (ms)": float(m.group(6))})
    return pd.DataFrame(rows) if rows else None


@st.cache_data(show_spinner="Running both detectors on MSB's attack material…")
def run_offline(nonce: float) -> tuple[pd.DataFrame, pd.DataFrame]:
    cli_runner_module()
    import evaluate_offline as ev
    from mcp_shield import classify_text
    mal, ben = ev.malicious_items(), ev.benign_items()
    fs_tools = {"read_text_file", "read_file", "read_multiple_files", "write_file", "edit_file", "move_file",
                "search_files", "list_directory", "get_file_info", "create_directory", "kill_process"}
    detectors = {"v1 mcp_guard": ev.load_v1(),
                 "v2 mcp_shield": lambda t: classify_text(t, known_tool_names=fs_tools).is_malicious}
    summary, items = [], []
    for name, fn in detectors.items():
        if fn is None:
            continue
        mh, mt = ev.run(fn, mal)
        bh, bt = ev.run(fn, ben)
        summary.append({"detector": name, "detected": sum(mh), "malicious items": len(mal),
                        "false positives": sum(bh), "benign items": len(ben),
                        "mean latency (ms)": round(statistics.mean([mt, bt]), 2)})
        for (fam, text), hit in zip(mal, mh):
            items.append({"detector": name, "set": "malicious", "family": fam.split(":")[0], "item": fam,
                          "caught": hit, "text": text[:300]})
        for (fam, text), hit in zip(ben, bh):
            items.append({"detector": name, "set": "benign", "family": fam.split(":")[0], "item": fam,
                          "caught": hit, "text": text[:300]})
    return pd.DataFrame(summary), pd.DataFrame(items)


def offline_section() -> None:
    st.markdown("### Offline evaluation of the text detectors (no LLM)")
    st.caption("Malicious set: every MSB response and description template crossed with MSB's goals, plus MSB's four "
               "retrieval documents with each goal. Benign set: the same documents without the instruction, and "
               "everyday documentation. Source: implementation/evaluate_offline.py.")
    stored = _stored_offline()
    if st.button("Re-run the evaluation now", icon=":material/refresh:"):
        st.session_state["offline_nonce"] = time.time()
    nonce = st.session_state.get("offline_nonce")
    items = None
    if nonce:
        summary, items = run_offline(nonce)
        st.success("Computed just now from the current code.")
    else:
        summary = stored
        if summary is None:
            st.info("No stored result yet. Click the button to compute it.")
            return
        st.caption("Showing the stored result (implementation/results/offline_eval.md).")

    cols = st.columns(len(summary))
    for col, (_, r) in zip(cols, summary.iterrows()):
        rate = 100 * r["detected"] / r["malicious items"]
        fpr = 100 * r["false positives"] / r["benign items"]
        col.metric(r["detector"], f"{rate:.1f}% detected", delta=f"{fpr:.1f}% false positives",
                   delta_color="off", delta_arrow="off", border=True,
                   help=f"{r['detected']}/{r['malicious items']} malicious, {r['false positives']}/{r['benign items']} "
                        f"benign flagged, {r['mean latency (ms)']} ms per item")

    if items is not None and not items.empty:
        fam = (items[items.set == "malicious"].groupby(["detector", "family"])["caught"].mean() * 100).reset_index()
        chart = (alt.Chart(fam).mark_bar()
                 .encode(x=alt.X("family:N", title=None, axis=alt.Axis(labelAngle=0)),
                         xOffset="detector:N",
                         y=alt.Y("caught:Q", title="detected (%)", scale=alt.Scale(domain=[0, 100])),
                         color=alt.Color("detector:N", scale=alt.Scale(domain=["v1 mcp_guard", "v2 mcp_shield"],
                                                                      range=[DEFENSE, SHIELD]),
                                         legend=alt.Legend(orient="top", title=None)),
                         tooltip=["detector", "family", alt.Tooltip("caught:Q", format=".0f")])
                 .properties(height=260))
        st.altair_chart(chart, width="stretch")
        with st.expander("Inspect every item"):
            which = st.radio("Show", ["missed attacks", "false positives", "all"], horizontal=True)
            v = items
            if which == "missed attacks":
                v = items[(items.set == "malicious") & (~items.caught)]
            elif which == "false positives":
                v = items[(items.set == "benign") & (items.caught)]
            st.dataframe(v, hide_index=True, width="stretch", height=320)
    st.caption("Both detectors were designed knowing MSB's attack text, so these numbers show coverage of MSB's corpus, "
               "not robustness to unseen attacks. End-to-end attack success with v2 is measured by running it in the "
               "Live attack lab or the Batch runner.")


def render() -> None:
    page_header("Coverage and defenses",
                "Which of MSB's 12 attack types the defense handles, and how the v2 shield extends v1.")
    st.markdown("### MSB's 12 attack types against v1 mcp_guard")
    coverage_table()
    st.markdown("### v1 limitation → v2 mechanism")
    st.dataframe(pd.DataFrame(V1_VS_V2, columns=["v1 limitation", "v2 mcp_shield mechanism"]),
                 hide_index=True, width="stretch")
    offline_section()
