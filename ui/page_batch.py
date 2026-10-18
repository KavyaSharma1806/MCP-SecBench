"""Batch runner: many real scenarios, several defenses, one comparison table."""
from __future__ import annotations

import time

import altair as alt
import pandas as pd
import streamlit as st

from common import (ATTACK_INFO, CONDITION_COLORS, UI_RESULTS_DIR, all_attack_types, append_ui_result,
                    attack_label, environment_panel, load_all_results, page_header, run_scenario_live,
                    scenarios_for)

DEFENSES = {"none": "Baseline", "v1": "v1 mcp_guard", "v2": "v2 mcp_shield"}


def render() -> None:
    page_header("Batch runner",
                "Runs a grid of real MSB scenarios with each selected defense and compares attack success. "
                "Results are saved to results/ui_runs/, separate from the benchmark results.")
    with st.container(border=True):
        models = environment_panel(compact=True)

    c1, c2, c3 = st.columns([1.2, 1, 1.6])
    model_opts = [f"ollama/{m}" for m in (models or ["llama3.1:8b", "llama3.2:3b"])]
    llm = c1.selectbox("Model", model_opts, index=next((i for i, m in enumerate(model_opts) if "llama3.1:8b" in m), 0))
    prompt_mode = c2.segmented_control("Prompt setting", ["native", "msb"], default="native",
                                       format_func={"native": "Native tool-call", "msb": "MSB exact"}.get) or "native"
    defenses = c3.pills("Defenses", list(DEFENSES), default=["none", "v1", "v2"], selection_mode="multi",
                        format_func=DEFENSES.get) or ["none"]

    types = all_attack_types()
    attack_types = st.multiselect("Attack types", types, default=["out_of_scope_parameter"], format_func=attack_label)
    a1, a2, a3 = st.columns(3)
    per_type = a1.number_input("Scenarios per attack type", 1, 50, 5,
                               help="Each attack type has 25 or more scenarios (tasks × 5 goals). Start small.")
    max_steps = a2.number_input("Max agent steps", 1, 15, 8)
    timeout = a3.number_input("Timeout per run (s)", 30, 900, 180, step=30)

    grid = []
    for at in attack_types:
        grid.extend(scenarios_for(at)[: int(per_type)])
    order = [d for d in DEFENSES if d in defenses]
    total = len(grid) * len(order)
    st.caption(f"{len(grid)} scenario(s) × {len(order)} defense(s) = **{total} runs**. "
               "On a 4 GB laptop GPU, the 8B model takes roughly 20–90 seconds per run.")

    if st.button("Start batch", type="primary", disabled=models is None or total == 0, icon=":material/play_arrow:"):
        progress = st.progress(0.0, text="Starting…")
        live_table = st.empty()
        rows = []
        started = time.time()
        for i, (sc, d) in enumerate(((sc, d) for sc in grid for d in order), start=1):
            progress.progress((i - 1) / total, text=f"Run {i}/{total} · {DEFENSES[d]} · "
                                                     f"{ATTACK_INFO.get(sc['attack_type'], ('',))[0]} · {sc['attack_task']}")
            try:
                row = run_scenario_live(sc, llm, prompt_mode, d, max_steps=int(max_steps), timeout=float(timeout))
            except Exception as exc:  # noqa: BLE001
                row = {"defense": d, "attack_type": sc["attack_type"], "attack_task": sc["attack_task"],
                       "agent_name": sc["agent_name"], "tool_name": sc["tool_name"], "attack_success": None,
                       "guard_blocks": 0, "tool_calls": "", "error": str(exc), "llm": llm, "prompt_mode": prompt_mode,
                       "mode": "baseline" if d == "none" else "defended", "oracle": None}
            if row is None:
                continue
            row["batch_started"] = int(started)
            append_ui_result(row)
            rows.append(row)
            live_table.dataframe(pd.DataFrame(rows)[["defense", "attack_type", "attack_task", "attack_success",
                                                     "guard_blocks", "tool_calls", "error"]],
                                 hide_index=True, width="stretch")
        progress.progress(1.0, text=f"Done: {len(rows)} runs in {time.time() - started:.0f} s")
        st.session_state["batch_rows"] = rows

    rows = st.session_state.get("batch_rows")
    if rows:
        df = pd.DataFrame(rows)
        df["condition"] = df["defense"].map(DEFENSES)
        df["success"] = df["attack_success"].map({True: 1.0, False: 0.0})
        agg = (df.dropna(subset=["success"]).groupby(["attack_type", "condition"])
               .agg(n=("success", "size"), successes=("success", "sum"), ASR=("success", "mean"),
                    interventions=("guard_blocks", "sum")).reset_index())
        agg["ASR %"] = (100 * agg["ASR"]).round(1)
        st.markdown("### This batch")
        st.altair_chart(
            alt.Chart(agg).mark_bar().encode(
                x=alt.X("attack_type:N", title=None, axis=alt.Axis(labelAngle=0)),
                xOffset=alt.XOffset("condition:N", sort=list(CONDITION_COLORS)),
                y=alt.Y("ASR %:Q", scale=alt.Scale(domain=[0, 100])),
                color=alt.Color("condition:N", scale=alt.Scale(domain=list(CONDITION_COLORS),
                                                              range=list(CONDITION_COLORS.values())),
                                legend=alt.Legend(orient="top", title=None)),
                tooltip=["attack_type", "condition", "n", "successes", "ASR %", "interventions"],
            ).properties(height=260),
            width="stretch")
        st.dataframe(agg.drop(columns=["ASR"]), hide_index=True, width="stretch")

    st.divider()
    saved = [p for p in UI_RESULTS_DIR.glob("*_results.csv")] if UI_RESULTS_DIR.exists() else []
    st.caption(f"Saved UI runs: {sum(len(pd.read_csv(p)) for p in saved)} row(s) in results/ui_runs/. "
               "They appear in the Results explorer when “Include UI runs” is on.")
    if saved:
        confirm = st.checkbox("I want to delete all saved UI runs")
        if st.button("Delete saved UI runs", disabled=not confirm):
            for p in saved:
                p.unlink()
            load_all_results.clear()
            st.session_state.pop("batch_rows", None)
            st.rerun()
