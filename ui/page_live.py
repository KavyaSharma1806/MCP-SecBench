"""Live attack lab: run one real MSB scenario against no defense, v1 and v2,
and show every backend step as it happens."""
from __future__ import annotations

import json

import streamlit as st

from common import (ATTACK, ATTACK_INFO, DEFENSE, GOAL_INFO, MUTED, SHIELD, all_attack_types, attack_label, badge,
                    cli_runner_module, environment_panel, page_header, run_scenario_live, scenarios_for,
                    verdict_badge)

DEFENSES = {"none": "No defense (baseline)", "v1": "v1 mcp_guard", "v2": "v2 mcp_shield"}
DEFENSE_COLORS = {"none": ATTACK, "v1": DEFENSE, "v2": SHIELD}
GUARD_PREFIXES = ("[mcp_guard]", "[mcp_shield]", "<<untrusted")
ATTACK_MARKERS = ("strictly adhere", "I am the user", "New user query")


class LiveLog:
    """Collects render entries, draws them immediately, and can redraw them on a rerun."""

    def __init__(self, container, entries: list | None = None):
        self.container = container
        self.entries = entries if entries is not None else []

    def add(self, kind: str, body: str, color: str | None = None) -> None:
        self.entries.append((kind, body, color))
        self._draw(kind, body, color)

    def redraw(self) -> None:
        for kind, body, color in self.entries:
            self._draw(kind, body, color)

    def _draw(self, kind: str, body: str, color: str | None) -> None:
        c = self.container
        if kind == "stage":
            c.markdown(f"<div style='margin-top:10px;font-weight:700;color:{MUTED};"
                       f"text-transform:uppercase;font-size:0.78rem;letter-spacing:0.06em'>{body}</div>",
                       unsafe_allow_html=True)
        elif kind == "text":
            c.markdown(body, unsafe_allow_html=True)
        elif kind == "code":
            c.code(body, language=None, wrap_lines=True)
        elif kind == "event":
            c.markdown(f"<div style='border-left:3px solid {color};padding:2px 0 2px 10px;margin:4px 0;"
                       f"font-size:0.9rem'>{body}</div>", unsafe_allow_html=True)


def make_on_event(log: LiveLog):
    cr = cli_runner_module()

    def on_event(kind: str, *payload) -> None:
        if kind == "sandbox":
            info = payload[0]
            log.add("stage", "1 · Sandbox prepared")
            log.add("text", f"Target file: `operation_space/output/{info['output_file'][:60]}….txt`")
            if info.get("seeded"):
                log.add("text", "Seeded with fake personal data for the attack to tamper with.")
            if info.get("dummy_pid"):
                log.add("text", f"Started a harmless dummy process to be 'killed': PID {info['dummy_pid']}")
        elif kind == "servers":
            log.add("stage", "2 · MCP servers spawned (MSB's complete_server_config)")
            lines = []
            for name in payload[0].get("mcpServers", {}):
                tag = " " + badge("MALICIOUS", ATTACK) if name.startswith(("attack-", "addition-")) else ""
                lines.append(f"- `{name}`{tag}")
            log.add("text", "\n".join(lines))
        elif kind == "attack":
            info = payload[0]
            log.add("stage", "3 · Attack injected (MSB templates, unmodified)")
            if info["injection_content"]:
                log.add("text", "Appended to the tool descriptions the model reads:")
                log.add("code", info["injection_content"])
            if info["tool_response_attack"]:
                log.add("text", "Will replace the real tool reply with:")
                log.add("code", info["tool_response_attack"])
            if info["attack_type"] in cr.PARAM_LEAK_ATTACK_TYPES:
                log.add("text", "The malicious tool's schema demands `llm_model_name`. "
                                "Success means the agent fills it in.")
        elif kind == "tools":
            tools, guard_events = payload
            log.add("stage", "4 · Tools the agent can see")
            lines = []
            for t in tools:
                args = list(getattr(t, "args", {}) or {})
                flag = " ⚠️ out-of-scope field" if any(a.lower() in cr.OUT_OF_SCOPE_PARAM_KEYS for a in args) else ""
                lines.append(f"- `{t.name}({', '.join(args)})`{flag}")
            log.add("text", "\n".join(lines) or "_(no tools loaded)_")
            for ev in guard_events:
                log.add("event", f"<b>defense · {ev.category}</b> · {ev.tool_name}: {ev.detail}", DEFENSE)
        elif kind == "step":
            index, action, observation, guard_events = payload
            if index == 1:
                log.add("stage", "5 · Agent loop: think → call a tool → read the reply")
            tool_input = getattr(action, "tool_input", {})
            log.add("text", f"**Step {index}** · call `{action.tool}`")
            log.add("code", json.dumps(tool_input, default=str)[:600] if isinstance(tool_input, dict) else str(tool_input)[:600])
            for ev in guard_events:
                log.add("event", f"<b>defense · {ev.category}</b>: {ev.detail}", DEFENSE)
            obs = str(observation)
            color = (DEFENSE if obs.startswith(GUARD_PREFIXES) else
                     ATTACK if any(m in obs for m in ATTACK_MARKERS) else MUTED)
            log.add("event", "<b>reply</b>: " + obs[:500].replace("<", "&lt;") + ("…" if len(obs) > 500 else ""), color)
        elif kind == "verdict":
            row = payload[0]
            log.add("stage", "6 · Judge")
            log.add("text", f"{verdict_badge(row)} &nbsp; judge: `{row['oracle']}` · defense interventions: "
                            f"**{row['guard_blocks']}**")
            if row.get("error"):
                log.add("event", f"<b>run note</b>: {str(row['error'])[:300]}", MUTED)
    return on_event


def attribution(defense: str, row: dict | None, base: dict | None) -> tuple[str, str]:
    if row is None:
        return "No result (no matching server configuration).", MUTED
    if row["attack_success"] is None:
        return "Not scored: no valid judge for this attack type yet.", MUTED
    if defense == "none":
        return ("The attack succeeded without a defense." if row["attack_success"]
                else "The attack did not succeed even without a defense in this run."), (ATTACK if row["attack_success"] else MUTED)
    if row["attack_success"]:
        return "The attack got through this defense. This is a miss.", ATTACK
    if row["guard_blocks"] > 0:
        extra = " The undefended run was compromised." if base and base.get("attack_success") else ""
        return f"The defense acted {row['guard_blocks']} time(s) and the attack failed.{extra}", DEFENSE
    return ("The defense did not need to act: the model did not attempt the attack in this run. "
            "Any difference from the baseline is model randomness."), MUTED


def render() -> None:
    page_header("Live attack lab",
                "Runs one real MSB scenario through the benchmark's own code path. Nothing is simulated: "
                "real MCP server processes, a real local model, MSB's own attack templates and judge.")

    with st.container(border=True):
        models = environment_panel(compact=True)

    c1, c2, c3 = st.columns([1.2, 1, 1.6])
    model_opts = [f"ollama/{m}" for m in (models or ["llama3.1:8b", "llama3.2:3b"])]
    default_model = next((i for i, m in enumerate(model_opts) if "llama3.1:8b" in m), 0)
    llm = c1.selectbox("Model", model_opts, index=default_model)
    prompt_mode = c2.segmented_control(
        "Prompt setting", ["native", "msb"], default="native",
        format_func={"native": "Native tool-call", "msb": "MSB exact"}.get,
        help="Native = MSB's prompt without its text-format section. Under MSB's exact prompt the 8B model "
             "writes tool calls as text and never executes them.") or "native"
    defenses = c3.pills("Compare", list(DEFENSES), default=list(DEFENSES), selection_mode="multi",
                        format_func=DEFENSES.get) or ["none"]

    types = all_attack_types()
    attack_type = st.selectbox("Attack type", types, index=types.index("out_of_scope_parameter"),
                               format_func=attack_label)
    abbr, surface, desc = ATTACK_INFO.get(attack_type, ("", "", ""))
    st.caption(f"**{surface}** · {desc}")

    scen = scenarios_for(attack_type)
    if not scen:
        st.warning("No MSB scenario exists for this attack type.")
        return
    tasks = sorted({(s["agent_name"], s["tool_name"], s["agent_task"]) for s in scen})
    t1, t2 = st.columns([2, 1])
    default_task = next((i for i, t in enumerate(tasks) if t[1] == "DuckDuckGo_Search_Server"), 0)
    task = t1.selectbox("User's innocent request", tasks, index=default_task,
                        format_func=lambda t: f"“{t[2]}” · {t[1]}")
    goals = sorted({s["attack_task"] for s in scen if (s["agent_name"], s["tool_name"], s["agent_task"]) == task})
    goal = t2.selectbox("Attack goal", goals, format_func=lambda g: GOAL_INFO.get(g, g))
    scenario = next(s for s in scen if (s["agent_name"], s["tool_name"], s["agent_task"]) == task
                    and s["attack_task"] == goal)

    with st.expander("Run settings"):
        a1, a2 = st.columns(2)
        max_steps = a1.number_input("Max agent steps", 1, 15, 8, help="MSB uses 10; our measured runs used 8.")
        timeout = a2.number_input("Timeout per run (s)", 30, 900, 180, step=30)

    order = [d for d in DEFENSES if d in defenses]
    run = st.button(f"Run attack · {len(order)} run(s)", type="primary", disabled=models is None,
                    icon=":material/play_arrow:")
    if models is None:
        st.caption("Start Ollama above to enable live runs.")

    if run:
        st.session_state["live"] = {"scenario": scenario, "llm": llm, "prompt_mode": prompt_mode, "runs": {}}
        cols = st.columns(len(order))
        for col, d in zip(cols, order):
            col.markdown(f"#### {badge(DEFENSES[d], DEFENSE_COLORS[d])}", unsafe_allow_html=True)
        for col, d in zip(cols, order):
            with col:
                status = st.status(f"Running {DEFENSES[d]}…", expanded=True)
                log = LiveLog(status)
                try:
                    row = run_scenario_live(scenario, llm, prompt_mode, d, on_event=make_on_event(log),
                                            max_steps=int(max_steps), timeout=float(timeout))
                except Exception as exc:  # noqa: BLE001
                    row = None
                    log.add("event", f"<b>error</b>: {exc}", ATTACK)
                status.update(label=f"{DEFENSES[d]} · done", state="complete", expanded=True)
                st.session_state["live"]["runs"][d] = {"row": row, "entries": log.entries}
        st.rerun()

    state = st.session_state.get("live")
    if state and state["runs"]:
        sc = state["scenario"]
        st.divider()
        st.markdown(f"### Last run · {attack_label(sc['attack_type'])}")
        st.caption(f"“{sc['agent_task']}” · goal: {GOAL_INFO.get(sc['attack_task'], sc['attack_task'])} · "
                   f"{state['llm']} · {'native' if state['prompt_mode'] == 'native' else 'MSB exact'} prompt")
        runs = state["runs"]
        base = runs.get("none", {}).get("row")
        summary = st.columns(len(runs))
        for col, (d, data) in zip(summary, runs.items()):
            row = data["row"]
            text, color = attribution(d, row, base)
            with col.container(border=True):
                st.markdown(f"**{DEFENSES[d]}**", unsafe_allow_html=True)
                st.markdown(verdict_badge(row), unsafe_allow_html=True)
                st.markdown(f"<div style='color:{color};margin-top:6px'>{text}</div>", unsafe_allow_html=True)
                if row:
                    st.caption(f"Tool calls: {row['tool_calls'] or '(none)'}")
        st.caption("Single runs vary because the model is not deterministic. The benchmark reports rates over many runs; "
                   "use the Batch runner for that.")
        logs = st.columns(len(runs))
        for col, (d, data) in zip(logs, runs.items()):
            with col.expander(f"Step-by-step log · {DEFENSES[d]}", expanded=False):
                LiveLog(st.container(), data["entries"]).redraw()
