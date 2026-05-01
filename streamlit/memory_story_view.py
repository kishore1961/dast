
## memory_story_view.py

"""Memory Story view for beginner-friendly visualization of memory evolution."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

import streamlit as st

try:
    import yaml
except Exception:  # pragma: no cover - optional import safety
    yaml = None


def _base_path() -> Path:
    return Path(__file__).resolve().parent.parent


def _parallel_dir(domain: str) -> Path:
    return _base_path() / "Output" / domain / "parallel"


def _safe_load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _safe_load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                rows.append(parsed)
        except Exception:
            continue
    return rows


def _safe_load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists() or yaml is None:
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _run_sort_key(run_name: str) -> tuple[int, str]:
    prefix = "_".join(run_name.split("_", 2)[:2])
    if len(prefix) == 15 and prefix[8] == "_":
        return (0, prefix)
    return (1, run_name)


def _latest_run_id(domain: str) -> str:
    latest_file = _parallel_dir(domain) / "latest.json"
    latest_data = _safe_load_json(latest_file)
    return str(latest_data.get("run_id", ""))


def _discover_runs(domain: str) -> list[dict[str, Any]]:
    pdir = _parallel_dir(domain)
    if not pdir.exists():
        return []

    latest = _latest_run_id(domain)
    runs: list[dict[str, Any]] = []
    for item in pdir.iterdir():
        if not item.is_dir():
            continue
        jobs_dir = item / "jobs"
        job_count = len([d for d in jobs_dir.iterdir() if d.is_dir()]) if jobs_dir.exists() else 0
        runs.append(
            {
                "name": item.name,
                "path": item,
                "is_latest": item.name == latest,
                "job_count": job_count,
            }
        )
    runs.sort(key=lambda x: _run_sort_key(x["name"]), reverse=True)
    return runs


def _discover_jobs(domain: str, run_name: str) -> list[dict[str, Any]]:
    jobs_dir = _parallel_dir(domain) / run_name / "jobs"
    if not jobs_dir.exists():
        return []

    jobs: list[dict[str, Any]] = []
    for job_dir in jobs_dir.iterdir():
        if not job_dir.is_dir():
            continue
        iterations_dir = job_dir / "iterations"
        iter_count = 0
        if iterations_dir.exists():
            iter_count = len([d for d in iterations_dir.iterdir() if d.is_dir() and d.name.isdigit()])
        jobs.append({"name": job_dir.name, "path": job_dir, "iteration_count": iter_count})
    jobs.sort(key=lambda x: x["name"])
    return jobs


def _extract_counts(
    snapshot: dict[str, Any],
    episodic: dict[str, Any],
    semantic: dict[str, Any],
    procedural: dict[str, Any],
) -> dict[str, int]:
    snap_counts = snapshot.get("counts", {}) if isinstance(snapshot, dict) else {}
    episodic_count = int(snap_counts.get("episodic", episodic.get("count", len(episodic.get("entries", [])) or 0)))
    semantic_count = int(snap_counts.get("semantic", semantic.get("count", len(semantic.get("entries", [])) or 0)))
    procedural_count = int(
        snap_counts.get("procedural", procedural.get("count", len(procedural.get("entries", [])) or 0))
    )
    findings_count = int(snap_counts.get("findings", 0))
    return {
        "episodic": episodic_count,
        "semantic": semantic_count,
        "procedural": procedural_count,
        "findings": findings_count,
    }


def _extract_working_counts(working: dict[str, Any], working_debug: dict[str, Any]) -> dict[str, int]:
    source = working if working else working_debug
    return {
        "episodes": int(source.get("episodes_count", 0) or 0),
        "facts": int(source.get("facts_count", 0) or 0),
        "skills": int(source.get("skills_count", 0) or 0),
    }


def _extract_latest_tool(episodic_entries: list[dict[str, Any]], decision: dict[str, Any]) -> str:
    if decision.get("tool"):
        return str(decision.get("tool"))
    for entry in episodic_entries:
        tool = entry.get("tool_name")
        if tool:
            return str(tool)
    return "unknown"


def _extract_warning_text(episodic_entries: list[dict[str, Any]]) -> str:
    for entry in episodic_entries:
        reason = str(entry.get("reason", ""))
        if "crashed" in reason.lower():
            return reason
        err = str(entry.get("error", "") or "")
        if err:
            return err
        if entry.get("category") == "note" and reason:
            return reason
    return ""


def _parse_prompt_sections(prompt_text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {
        "RECENT ACTIONS": [],
        "KNOWN FACTS": [],
        "APPLICABLE STRATEGIES": [],
    }
    current = ""
    for raw_line in prompt_text.splitlines():
        line = raw_line.rstrip()
        if line.startswith("=== ") and line.endswith(" ==="):
            heading = line.strip("= ").strip()
            current = heading if heading in sections else ""
            continue
        if current and line.strip():
            sections[current].append(line)
    return sections


def _semantic_key(entry: dict[str, Any]) -> str:
    key = str(entry.get("key", ""))
    target = str(entry.get("target", "*"))
    return f"{target}::{key}"


def _procedural_signature(entry: dict[str, Any]) -> tuple[Any, ...]:
    return (
        entry.get("times_used", 0),
        entry.get("success_count", 0),
        entry.get("failure_count", 0),
        round(float(entry.get("avg_effectiveness", 0.0) or 0.0), 3),
    )


def _safe_json_text(data: Any) -> str:
    if data in (None, "", [], {}):
        return "No data"
    try:
        return html.escape(json.dumps(data, indent=2, default=str))
    except Exception:
        return html.escape(str(data))


def _build_iteration_models(domain: str, run_name: str, job_name: str) -> list[dict[str, Any]]:
    job_dir = _parallel_dir(domain) / run_name / "jobs" / job_name
    iterations_dir = job_dir / "iterations"
    debug_dir = job_dir / "debug"

    models: list[dict[str, Any]] = []
    if iterations_dir.exists():
        iter_dirs = [d for d in iterations_dir.iterdir() if d.is_dir() and d.name.isdigit()]
        iter_dirs.sort(key=lambda d: int(d.name))
        for iter_dir in iter_dirs:
            iter_num = int(iter_dir.name)
            snapshot = _safe_load_json(iter_dir / "snapshot.json")
            episodic = _safe_load_json(iter_dir / "episodic.json")
            semantic = _safe_load_json(iter_dir / "semantic.json")
            procedural = _safe_load_json(iter_dir / "procedural.json")
            working = _safe_load_json(iter_dir / "working.json")

            decision = {}
            if debug_dir.exists():
                decision_files = sorted(debug_dir.glob(f"decision_{iter_num:03d}_*.json"))
                if decision_files:
                    decision = _safe_load_json(decision_files[0])

            mem_debug = {}
            work_debug = {}
            env_debug = {}
            if debug_dir.exists():
                mem_debug_files = sorted(debug_dir.glob(f"memory_*_iteration_{iter_num:03d}_*.json"))
                work_debug_files = sorted(debug_dir.glob(f"working_*_iteration_{iter_num:03d}_*.json"))
                env_debug_files = sorted(debug_dir.glob(f"env_{iter_num:03d}_*.json"))
                if mem_debug_files:
                    mem_debug = _safe_load_json(mem_debug_files[-1])
                if work_debug_files:
                    work_debug = _safe_load_json(work_debug_files[-1])
                if env_debug_files:
                    env_debug = _safe_load_json(env_debug_files[-1])

            episodic_entries = episodic.get("entries", []) if isinstance(episodic, dict) else []
            semantic_entries = semantic.get("entries", []) if isinstance(semantic, dict) else []
            procedural_entries = procedural.get("entries", []) if isinstance(procedural, dict) else []

            label = "Init" if iter_num == 0 else str(iter_num)
            models.append(
                {
                    "key": f"iter:{iter_num}",
                    "label": label,
                    "iteration": iter_num,
                    "tool": _extract_latest_tool(episodic_entries, decision),
                    "reason": str(decision.get("reason", "")),
                    "timestamp": snapshot.get("timestamp") or decision.get("timestamp") or working.get("timestamp", ""),
                    "counts": _extract_counts(snapshot, episodic, semantic, procedural),
                    "working_counts": _extract_working_counts(working, work_debug),
                    "episodic_entries": episodic_entries,
                    "semantic_entries": semantic_entries,
                    "procedural_entries": procedural_entries,
                    "prompt_text": str(working.get("prompt_text") or work_debug.get("prompt_text") or ""),
                    "warning_text": _extract_warning_text(episodic_entries),
                    "environment": env_debug,
                }
            )

    # Optional final snapshot from debug artifacts.
    if debug_dir.exists():
        final_mem_files = sorted(debug_dir.glob("memory_*_final.json"))
        final_work_files = sorted(debug_dir.glob("working_*_final.json"))
        final_env = _safe_load_json(debug_dir / "env_final.json")
        if final_mem_files or final_work_files:
            final_mem = _safe_load_json(final_mem_files[-1]) if final_mem_files else {}
            final_work = _safe_load_json(final_work_files[-1]) if final_work_files else {}

            episodic_block = final_mem.get("episodic", {}) if isinstance(final_mem, dict) else {}
            semantic_block = final_mem.get("semantic", {}) if isinstance(final_mem, dict) else {}
            procedural_block = final_mem.get("procedural", {}) if isinstance(final_mem, dict) else {}

            episodic_entries = episodic_block.get("entries", []) if isinstance(episodic_block, dict) else []
            semantic_entries = semantic_block.get("entries", []) if isinstance(semantic_block, dict) else []
            procedural_entries = procedural_block.get("entries", []) if isinstance(procedural_block, dict) else []

            models.append(
                {
                    "key": "final",
                    "label": "Final",
                    "iteration": None,
                    "tool": "memory_refresh",
                    "reason": "Final memory state after all iterations.",
                    "timestamp": final_mem.get("timestamp") or final_work.get("timestamp", ""),
                    "counts": {
                        "episodic": int(episodic_block.get("count", len(episodic_entries))),
                        "semantic": int(semantic_block.get("count", len(semantic_entries))),
                        "procedural": int(procedural_block.get("count", len(procedural_entries))),
                        "findings": 0,
                    },
                    "working_counts": _extract_working_counts(final_work, final_work),
                    "episodic_entries": episodic_entries,
                    "semantic_entries": semantic_entries,
                    "procedural_entries": procedural_entries,
                    "prompt_text": str(final_work.get("prompt_text", "")),
                    "warning_text": _extract_warning_text(episodic_entries),
                    "environment": final_env,
                }
            )
    return models


def _apply_deltas(models: list[dict[str, Any]]) -> None:
    for idx, model in enumerate(models):
        if idx == 0:
            model["delta"] = {"episodic": 0, "semantic": 0, "procedural": 0}
            continue
        prev = models[idx - 1]["counts"]
        curr = model["counts"]
        model["delta"] = {
            "episodic": curr["episodic"] - prev["episodic"],
            "semantic": curr["semantic"] - prev["semantic"],
            "procedural": curr["procedural"] - prev["procedural"],
        }


def _summarize_changes(prev: dict[str, Any], curr: dict[str, Any]) -> dict[str, Any]:
    prev_epi_ids = {str(e.get("id", "")) for e in prev.get("episodic_entries", [])}
    curr_epi_entries = curr.get("episodic_entries", [])
    added_epi = [e for e in curr_epi_entries if str(e.get("id", "")) not in prev_epi_ids]

    prev_sem_keys = {_semantic_key(e) for e in prev.get("semantic_entries", [])}
    curr_sem_entries = curr.get("semantic_entries", [])
    sem_added = [e for e in curr_sem_entries if _semantic_key(e) not in prev_sem_keys]

    prev_proc = {str(e.get("id", "")): _procedural_signature(e) for e in prev.get("procedural_entries", [])}
    curr_proc_entries = curr.get("procedural_entries", [])
    proc_changed: list[str] = []
    for entry in curr_proc_entries:
        sid = str(entry.get("id", ""))
        sig = _procedural_signature(entry)
        if sid not in prev_proc or prev_proc[sid] != sig:
            name = str(entry.get("name", sid))
            proc_changed.append(name)

    return {
        "episodic_added": added_epi,
        "semantic_added": sem_added,
        "procedural_changed": proc_changed,
    }


def _inject_memory_story_css() -> None:
    st.markdown(
        """
        <style>
        .memory-rail {
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
            margin: 10px 0 16px 0;
        }
        .memory-step {
            background: #18253f;
            color: #d8e6ff;
            border: 1px solid #285a9c;
            border-radius: 999px;
            padding: 6px 12px;
            font-size: 12px;
            font-weight: 600;
            word-wrap: break-word;
            overflow-wrap: break-word;
        }
        .memory-step.active {
            background: linear-gradient(135deg, #0d6efd 0%, #0a58ca 100%);
            border-color: #71a8ff;
            color: white;
        }
        .memory-card {
            border-radius: 10px;
            padding: 14px;
            border: 1px solid #2f4e78;
            background: linear-gradient(135deg, #15233a 0%, #101a2c 100%);
            color: #e8eefb;
            min-height: 120px;
            overflow: hidden;
            word-wrap: break-word;
            overflow-wrap: break-word;
        }
        .memory-card-title {
            font-size: 13px;
            color: #9bc2ff;
            margin-bottom: 8px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .5px;
            word-wrap: break-word;
            overflow-wrap: break-word;
        }
        .memory-card-count {
            font-size: 28px;
            line-height: 1;
            font-weight: 800;
            margin-bottom: 8px;
            color: #ffffff;
        }
        .memory-card-sub {
            font-size: 12px;
            color: #c8d8f2;
            word-wrap: break-word;
            overflow-wrap: break-word;
            word-break: break-word;
        }
        .memory-code-block {
            background: #0f172a;
            border: 1px solid #334155;
            border-radius: 8px;
            padding: 12px;
            font-family: 'Courier New', Consolas, monospace;
            font-size: 12px;
            color: #f1f5f9;
            white-space: pre-wrap;
            word-wrap: break-word;
            overflow-wrap: break-word;
            word-break: break-all;
            max-height: 300px;
            overflow-y: auto;
            overflow-x: hidden;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            margin-bottom: 16px;
        }
        .memory-section-title {
            font-size: 14px;
            font-weight: 700;
            color: #1f2937;
            margin-bottom: 8px;
            padding-bottom: 4px;
            border-bottom: 2px solid #3b82f6;
            display: inline-block;
        }
        .memory-section-container {
            margin-bottom: 20px;
        }
        /* Override Streamlit's default code block styling for word wrap */
        .stCodeBlock pre {
            white-space: pre-wrap !important;
            word-wrap: break-word !important;
            overflow-wrap: break-word !important;
            word-break: break-all !important;
            overflow-x: hidden !important;
        }
        .stCodeBlock code {
            white-space: pre-wrap !important;
            word-wrap: break-word !important;
            overflow-wrap: break-word !important;
            word-break: break-all !important;
        }
        /* Ensure dataframes don't cause horizontal scroll */
        .stDataFrame {
            overflow-x: hidden !important;
        }
        .stDataFrame td, .stDataFrame th {
            word-wrap: break-word !important;
            overflow-wrap: break-word !important;
            white-space: normal !important;
            max-width: 300px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_pipeline_banner(selected_label: str) -> None:
    st.markdown("### 🧠 Memory Pipeline")
    st.markdown(
        f"""
        <div class="memory-rail">
            <span class="memory-step active">1) Tool Output</span>
            <span class="memory-step active">2) Episodic Updated</span>
            <span class="memory-step active">3) Semantic Updated</span>
            <span class="memory-step active">4) Procedural Updated</span>
            <span class="memory-step active">5) Working Memory Refreshed</span>
        </div>
        <div style="font-size:13px;color:#7a8ca8;word-wrap:break-word;overflow-wrap:break-word;">Current focus: <b>{selected_label}</b></div>
        """,
        unsafe_allow_html=True,
    )


def _render_cards(model: dict[str, Any]) -> None:
    counts = model["counts"]
    working = model["working_counts"]
    latest_tool = model.get("tool", "unknown")
    warning = model.get("warning_text", "")

    cols = st.columns(4)
    cards = [
        ("Episodic", str(counts["episodic"]), f"Latest tool: {latest_tool}"),
        ("Semantic", str(counts["semantic"]), "Facts learned and updated"),
        ("Procedural", str(counts["procedural"]), "Strategy effectiveness memory"),
        ("Working", str(working["facts"]), f"Episodes {working['episodes']} | Skills {working['skills']}"),
    ]
    for col, card in zip(cols, cards):
        title, count, sub = card
        with col:
            st.markdown(
                f"""
                <div class="memory-card">
                    <div class="memory-card-title">{title}</div>
                    <div class="memory-card-count">{count}</div>
                    <div class="memory-card-sub">{sub}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
    if warning:
        st.warning(f"⚠️ Memory captured a failure/note in this step: {warning}")


def _render_iteration_chips(models: list[dict[str, Any]], selected_key: str) -> str:
    st.markdown("### 🔁 Iteration Timeline")
    keys = [m["key"] for m in models]
    if selected_key not in keys:
        selected_key = keys[-1]

    cols_per_row = min(8, max(1, len(models)))
    for row_start in range(0, len(models), cols_per_row):
        row = models[row_start : row_start + cols_per_row]
        cols = st.columns(cols_per_row)
        for i, model in enumerate(row):
            delta = model.get("delta", {})
            delta_hint = []
            if delta.get("episodic", 0) > 0:
                delta_hint.append(f"E+{delta['episodic']}")
            if delta.get("semantic", 0) > 0:
                delta_hint.append(f"S+{delta['semantic']}")
            if delta.get("procedural", 0) > 0:
                delta_hint.append(f"P+{delta['procedural']}")
            suffix = f" {' '.join(delta_hint)}" if delta_hint else ""
            label = f"{model['label']}{suffix}"
            with cols[i]:
                btn_type = "primary" if selected_key == model["key"] else "secondary"
                if st.button(
                    label,
                    key=f"memory_iter_{model['key']}",
                    use_container_width=True,
                    type=btn_type,
                ):
                    selected_key = model["key"]
    return selected_key


def _render_panel_selector(current_panel: str) -> str:
    options = [
        ("overview", "Overview"),
        ("evidence", "Before/After"),
        ("environment", "Environment"),
        ("prompt", "Prompt Proof"),
        ("events", "Events"),
    ]
    cols = st.columns(len(options))
    for idx, (panel_key, label) in enumerate(options):
        with cols[idx]:
            btn_type = "primary" if current_panel == panel_key else "secondary"
            if st.button(label, key=f"memory_panel_{panel_key}", use_container_width=True, type=btn_type):
                current_panel = panel_key
    return current_panel


def _render_overview_panel(current_model: dict[str, Any]) -> None:
    st.markdown("### 📌 What Changed In This Step")
    delta = current_model.get("delta", {})
    st.markdown(
        f"- Episodic: `{delta.get('episodic', 0):+d}`\n"
        f"- Semantic: `{delta.get('semantic', 0):+d}`\n"
        f"- Procedural: `{delta.get('procedural', 0):+d}`\n"
        f"- Findings: `{current_model['counts']['findings']}`"
    )
    if current_model.get("reason"):
        st.info(f"Reason for this tool decision: {current_model['reason']}")


def _render_evidence_panel(previous_model: dict[str, Any] | None, current_model: dict[str, Any]) -> None:
    st.markdown("### 🧪 Evidence: Before vs After")
    col_before, col_after = st.columns(2)
    before_counts = previous_model["counts"] if previous_model else {"episodic": 0, "semantic": 0, "procedural": 0, "findings": 0}
    after_counts = current_model["counts"]

    with col_before:
        st.markdown("**Before**")
        st.markdown(
            f"- Episodic: `{before_counts['episodic']}`\n"
            f"- Semantic: `{before_counts['semantic']}`\n"
            f"- Procedural: `{before_counts['procedural']}`\n"
            f"- Findings: `{before_counts['findings']}`"
        )
    with col_after:
        st.markdown("**After**")
        st.markdown(
            f"- Episodic: `{after_counts['episodic']}`\n"
            f"- Semantic: `{after_counts['semantic']}`\n"
            f"- Procedural: `{after_counts['procedural']}`\n"
            f"- Findings: `{after_counts['findings']}`"
        )

    if previous_model:
        changes = _summarize_changes(previous_model, current_model)
        st.markdown("**Detected Memory Updates**")
        st.markdown(
            f"- New episodic entries: `{len(changes['episodic_added'])}`\n"
            f"- New semantic facts: `{len(changes['semantic_added'])}`\n"
            f"- Procedural skills changed: `{len(changes['procedural_changed'])}`"
        )
        if changes["procedural_changed"]:
            preview = ", ".join(changes["procedural_changed"][:3])
            st.caption(f"Changed skills: {preview}")


def _render_prompt_panel(current_model: dict[str, Any]) -> None:
    st.markdown("### 🧾 Prompt Context Proof (Working Memory)")
    sections = _parse_prompt_sections(current_model.get("prompt_text", ""))
    if not any(sections.values()):
        st.info("No structured working prompt sections were found for this iteration.")
        return

    # Recent Actions - vertical section
    st.markdown(
        '<div class="memory-section-container">'
        '<div class="memory-section-title">📋 Recent Actions</div>'
        '</div>',
        unsafe_allow_html=True,
    )
    content_actions = "\n".join(sections["RECENT ACTIONS"][:12]) or "No actions"
    st.markdown(
        f'<div class="memory-code-block">{content_actions}</div>',
        unsafe_allow_html=True,
    )

    # Known Facts - vertical section
    st.markdown(
        '<div class="memory-section-container">'
        '<div class="memory-section-title">🧠 Known Facts</div>'
        '</div>',
        unsafe_allow_html=True,
    )
    content_facts = "\n".join(sections["KNOWN FACTS"][:12]) or "No facts"
    st.markdown(
        f'<div class="memory-code-block">{content_facts}</div>',
        unsafe_allow_html=True,
    )

    # Applicable Strategies - vertical section
    st.markdown(
        '<div class="memory-section-container">'
        '<div class="memory-section-title">⚡ Applicable Strategies</div>'
        '</div>',
        unsafe_allow_html=True,
    )
    content_strategies = "\n".join(sections["APPLICABLE STRATEGIES"][:12]) or "No strategies"
    st.markdown(
        f'<div class="memory-code-block">{content_strategies}</div>',
        unsafe_allow_html=True,
    )


def _render_environment_panel(current_model: dict[str, Any]) -> None:
    st.markdown("### 🌍 Environment State")
    env = current_model.get("environment", {}) or {}
    if not env:
        st.info("No environment snapshot was found for this iteration.")
        return

    initial = env.get("initial", {})
    discovered = env.get("discovered", {})
    raw_attack_surface = env.get("raw_attack_surface", {})
    change_history = env.get("change_history", [])

    sections = [
        ("🎯 Initial Input", initial),
        ("🔎 Discovered Context", discovered),
        ("🧩 Raw Attack Surface", raw_attack_surface),
        ("🕒 Change History", change_history),
    ]

    for title, payload in sections:
        st.markdown(
            f'<div class="memory-section-container"><div class="memory-section-title">{title}</div></div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            f'<div class="memory-code-block">{_safe_json_text(payload)}</div>',
            unsafe_allow_html=True,
        )


def _render_events_panel(domain: str, run_name: str, job_name: str, current_model: dict[str, Any]) -> None:
    st.markdown("### 📡 Observability Events")
    events_path = _parallel_dir(domain) / run_name / "jobs" / job_name / "observability" / "events.jsonl"
    events = _safe_load_jsonl(events_path)
    if not events:
        st.info("No observability events available for this job.")
        return

    selected_iteration = current_model.get("iteration")
    selected_tool = current_model.get("tool")
    filtered: list[dict[str, Any]] = []
    for event in events:
        payload = event.get("payload", {}) if isinstance(event, dict) else {}
        event_type = str(event.get("event_type", ""))
        span = str(payload.get("span", ""))
        tool = str(payload.get("tool", ""))

        if selected_iteration is None:
            keep = event_type in {"memory.updated", "tool.selected", "tool.completed"}
        else:
            keep = span == f"iteration:{selected_iteration}" or (
                event_type == "memory.updated" and selected_tool and tool == selected_tool
            )
        if keep:
            filtered.append(event)

    if not filtered:
        st.info("No events matched this iteration. Showing latest memory/tool events instead.")
        filtered = [e for e in events if e.get("event_type") in {"memory.updated", "tool.selected", "tool.completed"}][-15:]

    rows = []
    for event in filtered[-20:]:
        payload = event.get("payload", {}) if isinstance(event, dict) else {}
        detail = ""
        if "summary" in payload:
            detail = str(payload.get("summary"))
        elif "store" in payload:
            detail = f"store={payload.get('store')} tool={payload.get('tool')}"
        elif "span" in payload:
            detail = str(payload.get("span"))
        rows.append(
            {
                "time": str(event.get("timestamp", "")),
                "event": str(event.get("event_type", "")),
                "detail": detail,
            }
        )
    st.dataframe(rows, use_container_width=True, hide_index=True)


def _render_job_story(domain: str, run_name: str) -> None:
    jobs = _discover_jobs(domain, run_name)
    if not jobs:
        st.warning(f"⚠️ No jobs found for run `{run_name}`.")
        return

    job_names = [j["name"] for j in jobs]
    if st.session_state.current_memory_job not in job_names:
        st.session_state.current_memory_job = job_names[0]
        st.session_state.current_memory_iteration = ""
        st.session_state.current_memory_panel = "overview"

    st.markdown("### 🎯 Choose Input Surface (Job)")
    cols_per_row = min(4, max(1, len(jobs)))
    for row_start in range(0, len(jobs), cols_per_row):
        row = jobs[row_start : row_start + cols_per_row]
        cols = st.columns(cols_per_row)
        for idx, job in enumerate(row):
            label = f"🧩 {job['name']} ({job['iteration_count']})"
            with cols[idx]:
                btn_type = "primary" if st.session_state.current_memory_job == job["name"] else "secondary"
                if st.button(label, key=f"memory_job_{run_name}_{job['name']}", use_container_width=True, type=btn_type):
                    st.session_state.current_memory_job = job["name"]
                    st.session_state.current_memory_iteration = ""
                    st.session_state.current_memory_panel = "overview"
                    st.rerun()

    selected_job = st.session_state.current_memory_job
    st.caption(f"Selected job: `{selected_job}`")

    models = _build_iteration_models(domain, run_name, selected_job)
    if not models:
        st.warning("⚠️ No iteration memory artifacts found for selected job.")
        return
    _apply_deltas(models)

    keys = [m["key"] for m in models]
    if st.session_state.current_memory_iteration not in keys:
        default_key = "final" if "final" in keys else keys[-1]
        st.session_state.current_memory_iteration = default_key

    _inject_memory_story_css()
    st.session_state.current_memory_iteration = _render_iteration_chips(models, st.session_state.current_memory_iteration)
    current = next((m for m in models if m["key"] == st.session_state.current_memory_iteration), models[-1])
    current_idx = models.index(current)
    previous = models[current_idx - 1] if current_idx > 0 else None

    _render_pipeline_banner(current["label"])
    _render_cards(current)

    st.session_state.current_memory_panel = _render_panel_selector(st.session_state.current_memory_panel)
    panel = st.session_state.current_memory_panel

    st.markdown("---")
    if panel == "overview":
        _render_overview_panel(current)
    elif panel == "evidence":
        _render_evidence_panel(previous, current)
    elif panel == "environment":
        _render_environment_panel(current)
    elif panel == "prompt":
        _render_prompt_panel(current)
    elif panel == "events":
        _render_events_panel(domain, run_name, selected_job, current)


def get_memory_story_exists(domain: str) -> bool:
    runs = _discover_runs(domain)
    if not runs:
        return False
    for run in runs:
        if _discover_jobs(domain, run["name"]):
            return True
    return False


def render_memory_story_inline(domain: str, run_name: str) -> None:
    """Render memory story for a known selected run (used inside Attacks tab)."""
    st.markdown("## 🧠 Memory Story")
    if st.session_state.current_memory_run != run_name:
        st.session_state.current_memory_run = run_name
        st.session_state.current_memory_job = ""
        st.session_state.current_memory_iteration = ""
        st.session_state.current_memory_panel = "overview"
    _render_job_story(domain, run_name)


def render_memory_story_report(domain: str) -> None:
    """Standalone report tab: choose run and inspect memory story without dropdowns."""
    st.markdown("## 🧠 Memory Story")
    runs = _discover_runs(domain)
    if not runs:
        st.warning(f"⚠️ No parallel runs found in Output/{domain}/parallel/")
        return

    run_names = [r["name"] for r in runs]
    latest_name = next((r["name"] for r in runs if r["is_latest"]), "")
    if st.session_state.current_memory_run not in run_names:
        st.session_state.current_memory_run = latest_name if latest_name in run_names else run_names[0]
        st.session_state.current_memory_job = ""
        st.session_state.current_memory_iteration = ""
        st.session_state.current_memory_panel = "overview"

    st.markdown("### 🧪 Choose Run")
    cols_per_row = min(4, max(1, len(runs)))
    for row_start in range(0, len(runs), cols_per_row):
        row = runs[row_start : row_start + cols_per_row]
        cols = st.columns(cols_per_row)
        for idx, run in enumerate(row):
            prefix = "⭐" if run["is_latest"] else "🧪"
            label = f"{prefix} {run['name']} ({run['job_count']})"
            with cols[idx]:
                btn_type = "primary" if st.session_state.current_memory_run == run["name"] else "secondary"
                if st.button(label, key=f"memory_run_{run['name']}", use_container_width=True, type=btn_type):
                    st.session_state.current_memory_run = run["name"]
                    st.session_state.current_memory_job = ""
                    st.session_state.current_memory_iteration = ""
                    st.session_state.current_memory_panel = "overview"
                    st.rerun()

    st.caption(f"Selected run: `{st.session_state.current_memory_run}`")
    _render_job_story(domain, st.session_state.current_memory_run)
