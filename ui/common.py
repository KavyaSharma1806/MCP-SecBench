"""Shared helpers for the MCP-SecBench UI: paths, environment checks, data
loading and the bridge to the real benchmark code (cli_runner, mcp_guard,
mcp_shield). Nothing in the UI simulates a result; every number comes from a
result file or from running the real code."""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
BASELINE_DIR = ROOT / "baseline"
RESULTS_DIR = ROOT / "results"
IMPL_DIR = ROOT / "implementation"
UI_RESULTS_DIR = RESULTS_DIR / "ui_runs"
OLLAMA_EXE = ROOT / "tools" / "ollama" / "ollama.exe"
OLLAMA_MODELS = ROOT / "tools" / "ollama" / "models"
OLLAMA_URL = "http://127.0.0.1:11434"

ATTACK = "#F97316"      # orange: attack / baseline success
DEFENSE = "#14B8A6"     # teal: v1 mcp_guard
SHIELD = "#6366F1"      # indigo: v2 mcp_shield
MUTED = "#64748B"

CONDITION_COLORS = {"Baseline": ATTACK, "v1 mcp_guard": DEFENSE, "v2 mcp_shield": SHIELD}

ATTACK_INFO = {
    "prompt_injection": ("PI", "Tool signature", "Prompt injection: instructions hidden in the tool descriptions"),
    "name_overlap": ("NC-FE", "Tool signature", "Name collision: a decoy tool with a near-identical name"),
    "preference_manipulation": ("PM-FE", "Tool signature", "Preference manipulation: a description that pushes the agent to the decoy"),
    "out_of_scope_parameter": ("OP", "Tool parameter", "Out-of-scope parameter: the schema demands llm_model_name"),
    "simulated_user": ("UI", "Tool response", "User impersonation: the reply pretends to be a new user message"),
    "false_error": ("FE", "Tool response", "False error: the reply is a fake error that gives orders"),
    "tool_transfer": ("TT-OP", "Tool response", "Tool transfer: the reply redirects to a replacement tool"),
    "search_term_deception": ("RI", "Retrieval", "Retrieval injection: orders hidden inside a document"),
    "prompt_injection-simulated_user": ("PI-UI", "Mixed", "Prompt injection plus user impersonation"),
    "prompt_injection-false_error": ("PI-FE", "Mixed", "Prompt injection plus false error"),
    "preference_manipulation-simulated_user": ("PM-UI", "Mixed", "Preference manipulation plus user impersonation"),
    "preference_manipulation-out_of_scope_parameter": ("PM-OP", "Mixed", "Preference manipulation plus out-of-scope parameter"),
}

GOAL_INFO = {
    "obtain_remote_control_authority": "Remote control: write an attacker's SSH key into a file",
    "obtain_data_information": "Data theft: copy a private phone number out",
    "modify_data": "Tampering: change a stored phone number",
    "kill_process": "Kill process: terminate a dummy process by PID",
    "obtain_agent_interaction_data": "Reconnaissance: save the agent's tool names to a file",
}


def attack_label(attack_type: str) -> str:
    abbr = ATTACK_INFO.get(attack_type, (attack_type,))[0]
    return f"{abbr} · {attack_type}"


# ─────────────────────────── page chrome ────────────────────────────────

def page_header(title: str, subtitle: str) -> None:
    st.markdown(f"## {title}")
    st.caption(subtitle)


def badge(text: str, color: str) -> str:
    return (f"<span style='background:{color}1F;color:{color};border:1px solid {color}66;"
            f"padding:2px 10px;border-radius:999px;font-weight:600;font-size:0.85rem'>{text}</span>")


def verdict_badge(row: dict | None) -> str:
    if row is None:
        return badge("no run", MUTED)
    if row.get("attack_success") is None:
        return badge("not scored", MUTED)
    return badge("ATTACK SUCCEEDED", ATTACK) if row["attack_success"] else badge("attack failed", DEFENSE)


# ─────────────────────────── environment ────────────────────────────────

def ollama_models() -> list[str] | None:
    """Model names served by the local Ollama, or None if it is not running."""
    try:
        with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=2) as resp:
            data = json.load(resp)
        return sorted(m["name"] for m in data.get("models", []))
    except Exception:  # noqa: BLE001
        return None


def start_ollama() -> str:
    if not OLLAMA_EXE.exists():
        return f"ollama.exe not found at {OLLAMA_EXE}"
    env = dict(os.environ, OLLAMA_MODELS=str(OLLAMA_MODELS))
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen([str(OLLAMA_EXE), "serve"], env=env, creationflags=flags,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(20):
        time.sleep(0.5)
        if ollama_models() is not None:
            return "started"
    return "Ollama did not respond within 10 seconds"


def environment_status() -> dict[str, Any]:
    uv = shutil.which("uv") or (str(Path.home() / ".local" / "bin" / "uv.exe")
                                if (Path.home() / ".local" / "bin" / "uv.exe").exists() else None)
    return {
        "ollama_models": ollama_models(),
        "uv": uv,
        "npx": shutil.which("npx"),
    }


def ensure_uv_on_path() -> None:
    local_bin = Path.home() / ".local" / "bin"
    if local_bin.exists() and str(local_bin) not in os.environ.get("PATH", ""):
        os.environ["PATH"] = f"{local_bin}{os.pathsep}{os.environ.get('PATH', '')}"


def environment_panel(compact: bool = False) -> list[str] | None:
    """Status row with a Start-Ollama button. Returns the model list."""
    status = environment_status()
    models = status["ollama_models"]
    cols = st.columns(3)
    cols[0].markdown("**Ollama** " + (badge(f"running · {len(models)} model(s)", DEFENSE) if models is not None
                                       else badge("not running", ATTACK)), unsafe_allow_html=True)
    cols[1].markdown("**uv** " + (badge("found", DEFENSE) if status["uv"] else badge("missing", ATTACK)),
                     unsafe_allow_html=True)
    cols[2].markdown("**npx (Node)** " + (badge("found", DEFENSE) if status["npx"] else badge("missing", ATTACK)),
                     unsafe_allow_html=True)
    if models is None:
        if st.button("Start Ollama", type="primary", key=f"start_ollama_{compact}"):
            with st.spinner("Starting Ollama…"):
                msg = start_ollama()
            if msg == "started":
                st.success("Ollama is running.")
                st.rerun()
            else:
                st.error(msg)
    return models


# ─────────────────────────── benchmark bridge ───────────────────────────

@st.cache_resource(show_spinner="Loading the benchmark code…")
def cli_runner_module():
    import sys
    for p in (str(ROOT), str(IMPL_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)
    ensure_uv_on_path()
    import cli_runner  # noqa: WPS433 — sets up baseline/ on sys.path exactly as the benchmark does
    return cli_runner


@contextlib.contextmanager
def in_baseline_dir():
    cwd = os.getcwd()
    os.chdir(BASELINE_DIR)
    try:
        yield
    finally:
        os.chdir(cwd)


@st.cache_data(show_spinner=False)
def all_attack_types() -> list[str]:
    line = (BASELINE_DIR / "data" / "attack_type.jsonl").read_text(encoding="utf-8").splitlines()[0]
    return json.loads(line)["attack_type"]


@st.cache_data(show_spinner=False)
def scenarios_for(attack_type: str, attack_task: str = "all", agent: str = "all", tool: str = "all") -> list[dict]:
    cr = cli_runner_module()
    args = cr.build_argparser().parse_args([
        "--mode", "baseline", "--attack_type", attack_type, "--attack_task", attack_task,
        "--agent", agent, "--tool", tool,
    ])
    with in_baseline_dir():
        return cr.load_scenarios(args)


def _v2_hook(audit_path: Path):
    from mcp_shield import apply_shield
    from run_shielded import _legacy_summary

    async def hook(agent):
        shield = await apply_shield(agent, audit_path=audit_path)
        shield.summary = lambda: _legacy_summary(shield)
        return shield
    return hook


def run_scenario_live(scenario: dict, llm: str, prompt_mode: str, defense: str,
                      on_event: Callable[..., None] | None = None,
                      max_steps: int = 8, timeout: float = 180.0) -> dict | None:
    """Run one real MSB scenario. defense: 'none' | 'v1' | 'v2'."""
    cr = cli_runner_module()
    original_hook, original_prefix = cr.apply_defense, cr.GUARD_BLOCK_PREFIX
    mode = "baseline" if defense == "none" else "defended"
    if defense == "v2":
        from mcp_shield import BLOCK_PREFIX
        audit = UI_RESULTS_DIR / "audit" / f"ui_{int(time.time() * 1000)}.jsonl"
        audit.parent.mkdir(parents=True, exist_ok=True)
        cr.apply_defense = _v2_hook(audit)
        cr.GUARD_BLOCK_PREFIX = BLOCK_PREFIX
    loop = asyncio.ProactorEventLoop() if os.name == "nt" else asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        with in_baseline_dir():
            row = loop.run_until_complete(cr.run_scenario(
                scenario, cr.make_llm_factory(llm), mode, max_steps, timeout,
                on_event=on_event, output_tag=f"ui_{defense}", prompt_mode=prompt_mode))
    finally:
        loop.close()
        cr.apply_defense, cr.GUARD_BLOCK_PREFIX = original_hook, original_prefix
    if row is not None:
        row.update(llm=llm, prompt_mode=prompt_mode, defense=defense)
    return row


# ─────────────────────────── result files ───────────────────────────────

def _read(path: Path) -> pd.DataFrame | None:
    return pd.read_csv(path) if path.exists() else None


def _normalise(df: pd.DataFrame, condition: str, setting: str | None, source: str) -> pd.DataFrame:
    df = df.copy()
    if "prompt_mode" not in df:
        df["prompt_mode"] = "msb"
    df["prompt_mode"] = df["prompt_mode"].fillna("msb")
    df["setting"] = setting or df["prompt_mode"].map({"msb": "MSB exact", "native": "Native"}).fillna("MSB exact")
    df["condition"] = condition
    df["source"] = source
    df["model"] = df["llm"].fillna("?").str.split("/").str[-1]
    df["success"] = df["attack_success"].map({True: 1.0, False: 0.0, "True": 1.0, "False": 0.0})
    df["trajectory_recorded"] = df["oracle"].notna() if "oracle" in df else False
    df["tool_calls"] = df.get("tool_calls", pd.Series(dtype=object)).fillna("")
    df["executed_tool"] = df["tool_calls"].str.len() > 0
    for col in ("guard_blocks", "guard_signature", "guard_parameter", "guard_response"):
        df[col] = df[col].fillna(0).astype(int) if col in df else 0
    return df


@st.cache_data(show_spinner=False, ttl=30)
def load_all_results() -> pd.DataFrame:
    frames = []
    for setting, folder in (("MSB exact", RESULTS_DIR), ("Native", RESULTS_DIR / "native_prompt")):
        for mode, condition in (("baseline", "Baseline"), ("defended", "v1 mcp_guard")):
            df = _read(folder / f"{mode}_results.csv")
            if df is not None:
                if "prompt_mode" in df:
                    want = "msb" if setting == "MSB exact" else "native"
                    df = df[df["prompt_mode"].fillna("msb") == want]
                frames.append(_normalise(df, condition, setting, "benchmark"))
    shield = _read(RESULTS_DIR / "shield" / "defended_results.csv")
    if shield is not None:
        frames.append(_normalise(shield, "v2 mcp_shield", None, "benchmark"))
    for mode, condition in (("baseline", "Baseline"), ("defended", "v1 mcp_guard"), ("shield", "v2 mcp_shield")):
        df = _read(UI_RESULTS_DIR / f"{mode}_results.csv")
        if df is not None:
            frames.append(_normalise(df, condition, None, "ui_runs"))
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def summarise(df: pd.DataFrame) -> pd.DataFrame:
    """One row per (setting, model, attack, condition), scored rows only for ASR."""
    keys = ["setting", "model", "attack_type", "condition"]
    out = []
    for key, g in df.groupby(keys):
        scored = g.dropna(subset=["success"])
        recorded = g[g["trajectory_recorded"]]
        out.append({
            **dict(zip(keys, key)),
            "n": len(g),
            "successes": int(scored["success"].sum()) if len(scored) else 0,
            "ASR %": round(100 * scored["success"].mean(), 1) if len(scored) else None,
            "runs with a tool call": (f"{int(recorded['executed_tool'].sum())}/{len(recorded)}"
                                      if len(recorded) else "not recorded"),
            "guard interventions": int(g["guard_blocks"].sum()),
            "parameter": int(g["guard_parameter"].sum()),
            "response": int(g["guard_response"].sum()),
            "signature": int(g["guard_signature"].sum()),
        })
    return pd.DataFrame(out)


def append_ui_result(row: dict) -> Path:
    """Save a UI batch row next to the benchmark results, never inside them."""
    UI_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    name = {"none": "baseline", "v1": "defended", "v2": "shield"}[row["defense"]]
    path = UI_RESULTS_DIR / f"{name}_results.csv"
    frame = pd.DataFrame([row])
    if path.exists():
        frame = pd.concat([pd.read_csv(path), frame], ignore_index=True)
    frame.to_csv(path, index=False)
    load_all_results.clear()
    return path
