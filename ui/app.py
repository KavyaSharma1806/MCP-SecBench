"""MCP-SecBench interactive app.

    streamlit run ui/app.py

Pages: Overview, Live attack lab, Defense playground, Batch runner, Results
explorer, Coverage and defenses, Report and docs.
"""
import streamlit as st

st.set_page_config(page_title="MCP-SecBench", page_icon=":material/shield:", layout="wide")

st.markdown(
    """
    <style>
      .block-container {padding-top: 2.2rem; max-width: 1350px;}
      div[data-testid="stMetricValue"] {font-size: 1.9rem;}
    </style>
    """,
    unsafe_allow_html=True,
)

import page_batch  # noqa: E402
import page_coverage  # noqa: E402
import page_live  # noqa: E402
import page_overview  # noqa: E402
import page_playground  # noqa: E402
import page_report  # noqa: E402
import page_results  # noqa: E402

import nav  # noqa: E402

nav.PAGES = {
    "overview": st.Page(page_overview.render, title="Overview", icon=":material/home:", default=True),
    "report": st.Page(page_report.render, title="Report and docs", icon=":material/description:", url_path="report"),
    "live": st.Page(page_live.render, title="Live attack lab", icon=":material/science:", url_path="live"),
    "playground": st.Page(page_playground.render, title="Defense playground", icon=":material/policy:", url_path="playground"),
    "batch": st.Page(page_batch.render, title="Batch runner", icon=":material/playlist_play:", url_path="batch"),
    "results": st.Page(page_results.render, title="Results explorer", icon=":material/bar_chart:", url_path="results"),
    "coverage": st.Page(page_coverage.render, title="Coverage and defenses", icon=":material/grid_view:", url_path="coverage"),
}
P = nav.PAGES
st.navigation({
    "Project": [P["overview"], P["report"]],
    "Run it": [P["live"], P["playground"], P["batch"]],
    "Results": [P["results"], P["coverage"]],
}).run()
