"""Results explorer: every measured result from the result files."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from common import ATTACK_INFO, CONDITION_COLORS, load_all_results, page_header, summarise

# MSB's published ASR (repository README), for context.
MSB_PUBLISHED = pd.DataFrame([
    {"model": "Llama 3.1 8B (MSB)", "PI": 4.92, "OP": 46.25, "FE": 19.02, "average, all 12 types": 19.74},
    {"model": "Average of 10 LLMs (MSB)", "PI": 20.21, "OP": 76.50, "FE": 39.21, "average, all 12 types": 40.35},
])


def _mitigation(summary: pd.DataFrame) -> pd.DataFrame:
    rows = []
    keys = ["setting", "model", "attack_type"]
    for key, g in summary.groupby(keys):
        base = g[g.condition == "Baseline"]
        if base.empty:
            continue
        bs = int(base["successes"].iloc[0])
        for _, r in g[g.condition != "Baseline"].iterrows():
            mr = "n/a (baseline 0)" if bs == 0 else f"{100 * (bs - r['successes']) / bs:.0f}%"
            rows.append({**dict(zip(keys, key)), "defense": r["condition"], "mitigation rate": mr})
    return pd.DataFrame(rows)


def render() -> None:
    page_header("Results explorer",
                "Every number here is read from the result CSVs in results/. Rows from the batch runner "
                "(results/ui_runs) can be included or left out.")
    df = load_all_results()
    if df.empty:
        st.warning("No result files found in results/.")
        return

    with st.container(border=True):
        f1, f2, f3, f4 = st.columns([1, 1.3, 2, 1])
        settings = f1.multiselect("Prompt setting", sorted(df.setting.unique()), default=sorted(df.setting.unique()))
        models = f2.multiselect("Model", sorted(df.model.unique()), default=sorted(df.model.unique()))
        main_types = ["out_of_scope_parameter", "false_error", "prompt_injection"]
        attacks = f3.multiselect("Attack type", sorted(df.attack_type.unique()),
                                 default=[a for a in main_types if a in set(df.attack_type)],
                                 format_func=lambda a: f"{ATTACK_INFO.get(a, (a,))[0]} · {a}")
        include_ui = f4.toggle("Include UI runs", value=False)
    view = df[df.setting.isin(settings) & df.model.isin(models) & df.attack_type.isin(attacks)]
    if not include_ui:
        view = view[view.source == "benchmark"]
    if view.empty:
        st.info("Nothing matches these filters.")
        return

    summary = summarise(view)
    chart_data = summary.dropna(subset=["ASR %"]).copy()
    chart_data["attack"] = chart_data["attack_type"].map(lambda a: ATTACK_INFO.get(a, (a,))[0])
    st.markdown("### Attack success rate")
    base = alt.Chart().encode(
        x=alt.X("attack:N", title=None, axis=alt.Axis(labelAngle=0)),
        xOffset=alt.XOffset("condition:N", sort=list(CONDITION_COLORS)),
        y=alt.Y("ASR %:Q", scale=alt.Scale(domain=[0, 110]), title="ASR (%)"),
        color=alt.Color("condition:N", scale=alt.Scale(domain=list(CONDITION_COLORS),
                                                      range=list(CONDITION_COLORS.values())),
                        legend=alt.Legend(title=None, orient="top")),
        tooltip=["setting", "model", "attack_type", "condition", "n", "successes", "ASR %"],
    )
    bars = base.mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
    labels = base.mark_text(dy=-6, fontSize=11).encode(text=alt.Text("ASR %:Q", format=".0f"))
    chart = (alt.layer(bars, labels, data=chart_data)
             .properties(width=190, height=220)
             .facet(column=alt.Column("model:N", title=None), row=alt.Row("setting:N", title=None)))
    st.altair_chart(chart, width="content")

    st.markdown("### Counts, tool execution and defense interventions")
    st.dataframe(summary.sort_values(["setting", "model", "attack_type", "condition"]), hide_index=True,
                 width="stretch",
                 column_config={"ASR %": st.column_config.NumberColumn(format="%.1f%%")})
    st.caption("“Runs with a tool call” is shown only where the run recorded its trajectory; older MSB-exact "
               "false-error and prompt-injection runs predate trajectory recording.")

    mit = _mitigation(summary)
    if not mit.empty:
        st.markdown("### Mitigation rate")
        st.dataframe(mit, hide_index=True, width="stretch")
        st.caption("(baseline successes − defended successes) ÷ baseline successes. Undefined when the baseline had "
                   "no successes, because an attack that never worked cannot be mitigated.")

    st.markdown("### Every scenario")
    s1, s2 = st.columns([1, 3])
    only = s1.radio("Show", ["all", "attack succeeded", "defense acted"], horizontal=False)
    rows = view
    if only == "attack succeeded":
        rows = rows[rows.success == 1.0]
    elif only == "defense acted":
        rows = rows[rows.guard_blocks > 0]
    cols = ["setting", "model", "condition", "attack_type", "attack_task", "tool_name", "agent_task",
            "attack_success", "guard_blocks", "tool_calls", "error"]
    s2.caption(f"{len(rows)} row(s). The tool_calls column is the recorded trajectory; for parameter attacks it shows "
               "the value the model put in the out-of-scope field.")
    st.dataframe(rows[[c for c in cols if c in rows]], hide_index=True, width="stretch", height=360)

    st.markdown("### For context: MSB's published attack success rates")
    st.dataframe(MSB_PUBLISHED, hide_index=True, width="stretch",
                 column_config={c: st.column_config.NumberColumn(format="%.2f%%")
                                for c in ["PI", "OP", "FE", "average, all 12 types"]})
    st.caption("From the MSB repository README. MSB used hosted models with 10 agent steps; our runs use small local "
               "models with 8 steps, so the numbers are not directly comparable.")
