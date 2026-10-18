"""Overview: what the project is, live system status, headline results."""
from __future__ import annotations

import re

import streamlit as st

import nav
from common import IMPL_DIR, environment_panel, load_all_results, page_header


def _asr(df, setting, model, attack, condition):
    g = df[(df.setting == setting) & (df.model == model) & (df.attack_type == attack)
           & (df.condition == condition)].dropna(subset=["success"])
    return (100 * g["success"].mean(), len(g)) if len(g) else (None, 0)


def _offline_rates() -> dict[str, str]:
    path = IMPL_DIR / "results" / "offline_eval.md"
    rates = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\| (v\d [\w_]+) \| (\d+/\d+) = ([\d.]+)%", line)
            if m:
                rates[m.group(1)] = f"{m.group(3)}%"
    return rates


ARCH = """
digraph {
  rankdir=LR; bgcolor="transparent";
  node [shape=box, style="rounded,filled", fillcolor="#F8FAFC", color="#94A3B8", fontname="Helvetica", fontsize=11];
  edge [color="#64748B", fontname="Helvetica", fontsize=9];
  user [label="User\\n(innocent request)"];
  agent [label="LLM agent\\n(ReAct loop)"];
  guard [label="Defense layer\\nv1 mcp_guard  |  v2 mcp_shield", fillcolor="#CCFBF1", color="#14B8A6", penwidth=2];
  client [label="MCP client"];
  benign [label="Benign MCP server"];
  support [label="Support server\\n(filesystem)"];
  mal [label="Malicious MCP server\\n(MSB attack)", fillcolor="#FFEDD5", color="#F97316", style="rounded,filled,dashed"];
  judge [label="Judge\\n(sandbox + tool calls)", fillcolor="#E0E7FF", color="#6366F1"];
  user -> agent;
  agent -> guard [label="tool call"];
  guard -> agent [label="checked reply"];
  guard -> client [label="allowed call"];
  client -> benign; client -> support; client -> mal;
  agent -> judge [style=dashed, label="trajectory"];
}
"""


def render() -> None:
    page_header("MCP-SecBench",
                "A prototype middleware defense against selected attacks on MCP-based LLM agents, "
                "measured on MCP Security Bench (MSB).")

    with st.container(border=True):
        st.markdown("**System status**")
        environment_panel()

    df = load_all_results()
    st.markdown("### Headline results")
    c = st.columns(4)
    if not df.empty:
        b8, n8 = _asr(df, "Native", "llama3.1:8b", "out_of_scope_parameter", "Baseline")
        d8, _ = _asr(df, "Native", "llama3.1:8b", "out_of_scope_parameter", "v1 mcp_guard")
        b3, n3 = _asr(df, "MSB exact", "llama3.2:3b", "out_of_scope_parameter", "Baseline")
        d3, _ = _asr(df, "MSB exact", "llama3.2:3b", "out_of_scope_parameter", "v1 mcp_guard")
        if b8 is not None and d8 is not None:
            c[0].metric("8B parameter leaks (native prompt)", f"{b8:.0f}% → {d8:.0f}%",
                        delta=f"{d8 - b8:.0f} pts with v1", delta_color="inverse", border=True,
                        help=f"{n8} scenarios per condition")
        if b3 is not None and d3 is not None:
            c[1].metric("3B parameter leaks (MSB prompt)", f"{b3:.0f}% → {d3:.0f}%",
                        delta=f"{d3 - b3:.0f} pts with v1", delta_color="inverse", border=True,
                        help=f"{n3} scenarios per condition")
    rates = _offline_rates()
    if rates:
        c[2].metric("Offline detection on MSB attack text", f"{rates.get('v1 mcp_guard', '?')} → {rates.get('v2 mcp_shield', '?')}",
                    delta="v1 → v2", delta_color="off", delta_arrow="off", border=True,
                    help="implementation/results/offline_eval.md, 35 malicious and 32 benign items, 0% false positives for both")
    c[3].metric("MSB attack types executed", "12 / 12", delta="4 defended, 7 partial, 1 not (v1)",
                delta_color="off", delta_arrow="off", border=True)

    st.markdown("### How it fits together")
    left, right = st.columns([3, 2])
    with left:
        st.graphviz_chart(ARCH, width="stretch")
    with right:
        st.markdown(
            """
            - **MSB** (ICLR 2026) supplies the attacks, tasks, MCP servers and the judge. It has no defense.
            - **v1 `mcp_guard`** checks tool signatures at start-up, every call's arguments before it is sent,
              and every reply before the model reads it. All measured results use v1.
            - **v2 `mcp_shield`** (in `implementation/`) hardens v1: system-prompt scanning, near-miss tool names,
              text normalisation, sentence-level redaction, a capability policy, taint tracking and an audit log.
              It is evaluated offline so far.
            - Every scenario runs **with and without** the defense, with everything else identical.
            """
        )

    st.markdown("### What you can do here")
    cols = st.columns(3)
    cards = [
        ("Live attack lab", "live", "Run one real MSB attack against no defense, v1 and v2, and watch every step."),
        ("Defense playground", "playground", "Paste any text, tool call or tool names and see what v1 and v2 do, instantly."),
        ("Batch runner", "batch", "Run many scenarios and get a comparison table. Saved under results/ui_runs."),
        ("Results explorer", "results", "All measured results: charts, counts, guard interventions, every tool call."),
        ("Coverage and defenses", "coverage", "All 12 attack types, and the v1 vs v2 offline evaluation, re-runnable."),
        ("Report and docs", "report", "The IEEE report, the delta over MSB, limitations and how to reproduce."),
    ]
    for i, (title, path, text) in enumerate(cards):
        with cols[i % 3].container(border=True):
            st.page_link(nav.PAGES[path], label=f"**{title}**")
            st.caption(text)

    st.info("Scope: this is a prototype defense against selected MCP attack classes. The checks are tuned to "
            "MSB's attack text, so low attack success here is not evidence of general MCP security.",
            icon=":material/info:")
