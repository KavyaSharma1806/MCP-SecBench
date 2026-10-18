"""Report and docs: the IEEE report, the delta over MSB, limitations, reproduction."""
from __future__ import annotations

import streamlit as st

from common import IMPL_DIR, ROOT, page_header

REPORT_PDF = ROOT / "report" / "AI_project.pdf"
REPORT_TEX = ROOT / "report" / "report.tex"

DELTA = [
    ("Defense", "No defense code", "v1 mcp_guard (measured) and v2 mcp_shield (offline-evaluated)"),
    ("Integration", "—", "Attaches to MSB's agent at run time; MSB code untouched"),
    ("Experiment", "Undefended agents only", "Paired runs: the same scenario with and without the defense"),
    ("Metrics", "ASR, PUA, NRP", "Mitigation rate, defense interventions per component"),
    ("Judging", "Parses logs; checks a file exists", "In-process judge: content checks, parameter-leak oracle"),
    ("Evidence and validity", "Not recorded", "Every tool call saved; per-run tool-execution check"),
    ("Prompt setting", "Text-format prompt only", "Native tool-call setting, reported beside MSB's"),
    ("Tooling", "main.py batch runs", "CLI runner, coverage test, local models, this interactive app"),
]

LIMITATIONS = [
    "v1 does not defend MSB's prompt injection, which lands in the system prompt.",
    "Checks are tuned to MSB's attack text; renamed fields or reworded replies can pass v1.",
    "Usefulness (PUA, NRP) and false positives on benign tasks are not yet measured end to end.",
    "Retrieval injection is unscored and only partly caught by v1.",
    "The setup differs from MSB's: 8 steps instead of 10, small local models, the native-prompt variant.",
    "v2 mcp_shield is evaluated offline so far; its end-to-end attack success still needs batch runs.",
]

REPRO = """# start the local model server (from the project folder)
$env:OLLAMA_MODELS = "$PWD\\tools\\ollama\\models"
Start-Process -FilePath ".\\tools\\ollama\\ollama.exe" -ArgumentList "serve" -WindowStyle Hidden

# measured results (v1)
python cli_runner.py --mode baseline --llm ollama/llama3.1:8b --prompt_mode native --attack_type out_of_scope_parameter
python cli_runner.py --mode defended --llm ollama/llama3.1:8b --prompt_mode native --attack_type out_of_scope_parameter
python cli_runner.py --mode compare  --llm ollama/llama3.1:8b --prompt_mode native

# v2 shield
python implementation/evaluate_offline.py
python implementation/run_shielded.py --llm ollama/llama3.1:8b --prompt_mode native --attack_type out_of_scope_parameter

# this app
streamlit run ui/app.py"""


def render() -> None:
    page_header("Report and docs", "The written report, what this project adds to MSB, its limits, and how to reproduce it.")

    c1, c2 = st.columns([1, 2])
    with c1.container(border=True):
        st.markdown("**IEEE-format report**")
        if REPORT_PDF.exists():
            st.download_button("Download report (PDF)", REPORT_PDF.read_bytes(), file_name="MCP-SecBench_report.pdf",
                               mime="application/pdf", icon=":material/download:", type="primary")
        if REPORT_TEX.exists():
            st.download_button("Download LaTeX source", REPORT_TEX.read_bytes(), file_name="report.tex",
                               mime="text/x-tex", icon=":material/code:")
        st.caption("report/AI_project.pdf, compiled from report/report.tex.")
    with c2.container(border=True):
        st.markdown("**Claim, worded carefully**")
        st.markdown("MCP-SecBench is a *prototype middleware defense against selected MCP attack classes*, "
                    "integrated with MSB so that undefended and defended agents can be compared under identical "
                    "conditions. It does not claim general MCP security.")

    tabs = st.tabs(["Delta over MSB", "Limitations", "Reproduce", "Report (PDF)", "README", "Contributions", "v2 shield"])
    with tabs[0]:
        st.dataframe({"area": [d[0] for d in DELTA], "in MSB": [d[1] for d in DELTA], "added here": [d[2] for d in DELTA]},
                     hide_index=True, width="stretch")
        st.caption("Rule: if MSB already does it, it is not counted as our contribution.")
    with tabs[1]:
        for item in LIMITATIONS:
            st.markdown(f"- {item}")
    with tabs[2]:
        st.code(REPRO, language="powershell")
    with tabs[3]:
        if REPORT_PDF.exists():
            try:
                st.pdf(str(REPORT_PDF), height=900)
            except Exception:  # noqa: BLE001 — st.pdf needs the optional streamlit-pdf component
                st.info("Inline PDF viewing needs the optional `streamlit-pdf` package. Use the download button above.")
    for tab, path in zip(tabs[4:], (ROOT / "README.md", ROOT / "CONTRIBUTIONS.md", IMPL_DIR / "README.md")):
        with tab:
            if path.exists():
                st.markdown(path.read_text(encoding="utf-8"))
