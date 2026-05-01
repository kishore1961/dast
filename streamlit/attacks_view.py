## attacks_view.py

"""Attacks report view helpers for Streamlit UI."""

from __future__ import annotations

import hashlib
import html
import json as json_module
import re
from pathlib import Path
from typing import Any

import streamlit as st
import streamlit.components.v1 as components
from memory_story_view import render_memory_story_inline


def _base_path() -> Path:
    return Path(__file__).resolve().parent.parent


def _parallel_dir(domain: str) -> Path:
    return _base_path() / "Output" / domain / "parallel"


def _extract_surface_type(run_name: str) -> str:
    parts = run_name.split("_", 2)
    if len(parts) == 3:
        return parts[2]
    return "unknown"


def _get_latest_run_id(domain: str) -> str:
    latest_file = _parallel_dir(domain) / "latest.json"
    if not latest_file.exists():
        return ""
    try:
        latest_data = json_module.loads(latest_file.read_text(encoding="utf-8"))
        return str(latest_data.get("run_id", ""))
    except Exception:
        return ""


def _run_sort_key(run_name: str) -> tuple[int, str]:
    # Run folder names are expected like: 20260327_132245_endpoint
    prefix = "_".join(run_name.split("_", 2)[:2])
    if len(prefix) == 15 and prefix[8] == "_":
        return (0, prefix)
    return (1, run_name)


def get_parallel_runs(domain: str) -> list[dict[str, Any]]:
    """Discover all run folders under Output/<domain>/parallel dynamically."""
    parallel_dir = _parallel_dir(domain)
    if not parallel_dir.exists():
        return []

    latest_run_id = _get_latest_run_id(domain)
    runs: list[dict[str, Any]] = []
    for item in parallel_dir.iterdir():
        if not item.is_dir():
            continue
        json_count = len(list(item.rglob("*.json")))
        jsonl_count = len(list(item.rglob("*.jsonl")))
        runs.append(
            {
                "name": item.name,
                "path": item,
                "json_count": json_count,
                "jsonl_count": jsonl_count,
                "total_files": json_count + jsonl_count,
                "surface_type": _extract_surface_type(item.name),
                "is_latest": item.name == latest_run_id,
            }
        )

    runs.sort(key=lambda x: _run_sort_key(x["name"]), reverse=True)
    return runs


def get_attacks_exists(domain: str) -> bool:
    """Whether any run folder exists under Output/<domain>/parallel."""
    return len(get_parallel_runs(domain)) > 0


def _classify_group(rel_path: str) -> str:
    p = rel_path.lower()
    if "/" not in p:
        return "top-level"
    if "/debug/" in p:
        return "debug"
    if "/iterations/" in p:
        return "iterations"
    if "/memory/" in p:
        return "memory"
    if "/observability/" in p:
        return "observability"
    if p.startswith("jobs/"):
        return "jobs"
    return p.split("/", 1)[0]


def _discover_run_files(domain: str, run_name: str) -> list[dict[str, str]]:
    run_dir = _parallel_dir(domain) / run_name
    if not run_dir.exists():
        return []

    files: list[dict[str, str]] = []
    for file_path in run_dir.rglob("*"):
        if not file_path.is_file():
            continue
        suffix = file_path.suffix.lower()
        if suffix not in {".json", ".jsonl", ".yaml", ".yml"}:
            continue
        rel = file_path.relative_to(run_dir).as_posix()
        files.append(
            {
                "rel_path": rel,
                "type": suffix[1:],
                "group": _classify_group(rel),
            }
        )

    files.sort(key=lambda x: x["rel_path"])
    return files


def _pick_default_file(files: list[dict[str, str]]) -> str:
    preferred = ["combined_report.json", "run.json", "merged_semantic.json"]
    rels = [f["rel_path"] for f in files]
    for candidate in preferred:
        if candidate in rels:
            return candidate
    return rels[0] if rels else ""


def _flow_match(flow_key: str, rel_path: str) -> bool:
    p = rel_path.lower()
    if flow_key == "all":
        return True
    if flow_key == "tool_output":
        return p.endswith("report.json") or "/decision_" in p or "/env_" in p or p.endswith("/job.json")
    if flow_key == "episodic":
        return "episodic" in p
    if flow_key == "semantic":
        return "semantic" in p
    if flow_key == "procedural":
        return "procedural" in p
    if flow_key == "working":
        return "working" in p
    if flow_key == "iterations":
        return "/iterations/" in p
    if flow_key == "debug":
        return "/debug/" in p
    if flow_key == "observability":
        return "/observability/" in p
    return False


def _flow_options() -> list[tuple[str, str]]:
    return [
        ("all", "All Artifacts"),
        ("tool_output", "Tool Output"),
        ("episodic", "Episodic"),
        ("semantic", "Semantic"),
        ("procedural", "Procedural"),
        ("working", "Working"),
        ("iterations", "Iterations"),
        ("debug", "Debug"),
        ("observability", "Observability"),
    ]


FLOW_CARD_COLORS: dict[str, str] = {
    "all": "#1d4ed8",
    "tool_output": "#047857",
    "episodic": "#fbbf24",
    "semantic": "#0ea5e9",
    "procedural": "#a855f7",
    "working": "#ef4444",
    "iterations": "#14b8a6",
    "debug": "#fb923c",
    "observability": "#22c55e",
}


def _key_digest(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()[:10]


def _iteration_scoped_match(rel_path: str, iteration_key: str) -> bool:
    p = rel_path.lower()
    if iteration_key.startswith("iter:"):
        try:
            iter_num = int(iteration_key.split(":", 1)[1])
        except Exception:
            return False
        tag = f"{iter_num:03d}"
        base_match = (
            f"/iterations/{tag}/" in p
            or f"_iteration_{tag}_" in p
            or f"/decision_{tag}_" in p
            or f"/env_{tag}_" in p
        )
        if iter_num == 0:
            base_match = base_match or "_init." in p or "/env_000_initial." in p
        return base_match
    if iteration_key == "final":
        return (
            "_final." in p
            or "/memory/episodic/episodic.jsonl" in p
            or "/memory/semantic/semantic.json" in p
            or "/memory/procedural/procedural_learned.yaml" in p
        )
    return False


def _discover_iterations(files: list[dict[str, str]]) -> list[str]:
    """Discover available iterations from file paths, sorted numerically with 'final' at end."""
    iterations: set[str] = set()

    for f in files:
        p = f["rel_path"].lower()

        # Pattern: /iterations/001/, /iterations/002/, etc.
        match = re.search(r"/iterations/(\d{3})/", p)
        if match:
            iter_num = int(match.group(1))
            iterations.add(f"iter:{iter_num}")

        # Pattern: _iteration_001_, decision_001_, env_001_
        match = re.search(r"(?:_iteration_|/decision_|/env_)(\d{3})[_.]", p)
        if match:
            iter_num = int(match.group(1))
            iterations.add(f"iter:{iter_num}")

        # Check for init pattern (iteration 0)
        if "_init." in p or "/env_000_initial." in p:
            iterations.add("iter:0")

        # Check for final pattern
        if (
            "_final." in p
            or p.endswith("/episodic.jsonl")
            or p.endswith("/semantic.json")
            or p.endswith("/procedural_learned.yaml")
        ):
            iterations.add("final")

    # Sort: iter:0, iter:1, ... iter:N, final
    numeric_iters: list[tuple[int, str]] = []
    has_final = False

    for it in iterations:
        if it == "final":
            has_final = True
        elif it.startswith("iter:"):
            try:
                num = int(it.split(":")[1])
                numeric_iters.append((num, it))
            except Exception:
                pass

    numeric_iters.sort(key=lambda x: x[0])
    sorted_iters = [it for _, it in numeric_iters]
    if has_final:
        sorted_iters.append("final")

    return sorted_iters


def _apply_memory_link_scope(
    files: list[dict[str, str]],
    selected_run: str,
) -> tuple[list[dict[str, str]], str]:
    """
    Filter artifacts to current Memory Story selection (run/job/iteration).
    Returns filtered files plus a short scope description string.
    """
    mem_run = st.session_state.get("current_memory_run", "")
    mem_job = st.session_state.get("current_memory_job", "")
    mem_iter = st.session_state.get("current_memory_iteration", "")

    scope_desc = f"run={selected_run}"
    scoped = files

    if mem_run and mem_run != selected_run:
        return files, f"run={selected_run} (memory view currently on {mem_run})"

    if mem_job:
        job_prefix = f"jobs/{mem_job}/"
        job_scoped = [f for f in scoped if f["rel_path"].startswith(job_prefix)]
        if job_scoped:
            scoped = job_scoped
            scope_desc += f" | job={mem_job}"

    if mem_iter:
        iter_scoped = [f for f in scoped if _iteration_scoped_match(f["rel_path"], mem_iter)]
        if iter_scoped:
            scoped = iter_scoped
            scope_desc += f" | iteration={mem_iter}"

    return scoped, scope_desc


def _render_code_card(
    title: str,
    code_text: str,
    height: int = 760,
    accent_key: str | None = None,
) -> None:
    accent = FLOW_CARD_COLORS.get(accent_key, "#ff4d6d")
    escaped_code = html.escape(code_text)

    html_code = f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8" />
      <style>
        :root {{ --accent-color: {accent}; }}
        body {{ 
            font-family: 'Courier New', Consolas, monospace; 
            background: #f5f7fb; 
            color: #0f172a; 
            padding: 20px; 
            line-height: 1.6; 
            overflow-x: hidden;
        }}
        .attacks-header {{ 
            text-align: center; 
            padding: 16px 24px; 
            background: linear-gradient(135deg, rgba(255, 255, 255, 0.85) 0%, rgba(245, 247, 255, 0.9) 100%); 
            border-radius: 12px; 
            margin-bottom: 20px; 
            border: 1px solid rgba(0, 0, 0, 0.08); 
        }}
        .attacks-header h1 {{ 
            color: var(--accent-color); 
            font-size: 24px; 
            margin: 0; 
            text-transform: uppercase; 
            letter-spacing: 2px; 
            word-wrap: break-word;
            overflow-wrap: break-word;
        }}
        .attacks-section {{ 
            background: #ffffff; 
            border-radius: 12px; 
            padding: 18px 22px; 
            margin: 15px 0; 
            border-left: 6px solid var(--accent-color); 
            box-shadow: 0 18px 40px rgba(15, 23, 42, 0.08); 
            overflow: hidden;
        }}
        .attacks-title {{ 
            color: var(--accent-color); 
            font-size: 16px; 
            font-weight: 700; 
            margin-bottom: 12px; 
            text-transform: uppercase; 
            letter-spacing: 0.5px; 
            border-bottom: 1px solid rgba(15, 23, 42, 0.1); 
            padding-bottom: 6px; 
        }}
        .attacks-code {{ 
            border: 1px solid rgba(15, 23, 42, 0.15); 
            border-radius: 8px; 
            max-height: 520px; 
            overflow-y: auto;
            overflow-x: hidden;
            background: #0f172a; 
        }}
        .attacks-code pre {{ 
            margin: 0; 
            padding: 20px; 
            color: #f1f5f9; 
            font-size: 13px; 
            line-height: 1.5; 
            white-space: pre-wrap;
            word-wrap: break-word;
            overflow-wrap: break-word;
            word-break: break-all;
            tab-size: 2; 
        }}
      </style>
    </head>
    <body>
      <div class="attacks-header"><h1>{html.escape(title)}</h1></div>
      <div class="attacks-section">
        <div class="attacks-title">Data</div>
        <div class="attacks-code"><pre>{escaped_code}</pre></div>
      </div>
    </body>
    </html>
    """
    components.html(html_code, height=height, scrolling=True)


def _render_selected_file(domain: str, run_name: str, rel_path: str) -> None:
    file_path = _parallel_dir(domain) / run_name / rel_path
    if not file_path.exists():
        st.warning(f"⚠️ File not found: `{rel_path}`")
        return

    try:
        raw_content = file_path.read_text(encoding="utf-8", errors="replace")
        flow_key = st.session_state.get("current_attack_group", "all")

        if file_path.suffix.lower() in {".yaml", ".yml"}:
            title = f"⚔️ Attacks YAML Viewer — {rel_path}"
            _render_code_card(title, raw_content, accent_key=flow_key)
            return

        if file_path.suffix.lower() == ".jsonl":
            lines = [line for line in raw_content.splitlines() if line.strip()]
            parsed: list[Any] = []
            parse_errors = 0
            for idx, line in enumerate(lines, start=1):
                try:
                    parsed.append(json_module.loads(line))
                except Exception:
                    parse_errors += 1
                    parsed.append(
                        {
                            "_line_no": idx,
                            "_parse_error": True,
                            "_raw_line": line,
                        }
                    )
            pretty = json_module.dumps(parsed, indent=2, ensure_ascii=False)
            title = f"⚔️ Attacks JSONL Viewer — {rel_path}"
            _render_code_card(title, pretty, accent_key=flow_key)
            return

        # .json flow
        parsed_json = json_module.loads(raw_content)
        pretty_json = json_module.dumps(parsed_json, indent=2, ensure_ascii=False)
        title = f"⚔️ Attacks JSON Viewer — {rel_path}"
        _render_code_card(title, pretty_json, accent_key=flow_key)
    except json_module.JSONDecodeError as exc:
        st.error(f"⚠️ Invalid JSON/JSONL in `{rel_path}`: {exc}")
        st.code(raw_content if "raw_content" in locals() else "", language="text")
    except Exception as exc:
        st.error(f"⚠️ Error reading `{rel_path}`: {exc}")


def _render_iteration_navigator(
    available_iterations: list[str],
    selected_run: str,
) -> None:
    """Render Prev/Next buttons for iteration navigation."""
    if not available_iterations:
        st.caption("No iterations detected.")
        return

    current_iter = st.session_state.get("current_memory_iteration", "")

    # Find current index
    current_idx = -1
    if current_iter and current_iter in available_iterations:
        current_idx = available_iterations.index(current_iter)

    # Display current iteration info
    iter_display = current_iter if current_iter else "None"
    total_iters = len(available_iterations)
    position_display = f"({current_idx + 1}/{total_iters})" if current_idx >= 0 else ""
    
    st.markdown(f"**Iteration Navigator** — Current: `{iter_display}` {position_display}")

    prev_col, next_col = st.columns(2)

    # Determine navigation possibilities
    can_go_prev = current_idx > 0
    can_go_next = current_idx < total_iters - 1

    # Special case: if nothing selected, allow "Next" to go to first
    if current_idx == -1 and total_iters > 0:
        can_go_next = True

    with prev_col:
        if st.button(
            "⬅️ Prev",
            key=f"iter_prev_{selected_run}_{current_iter}",
            use_container_width=True,
            disabled=not can_go_prev,
        ):
            if can_go_prev:
                new_idx = current_idx - 1
                new_iter = available_iterations[new_idx]
                st.session_state.current_memory_iteration = new_iter
                st.session_state.current_attack_page = 0
                st.rerun()

    with next_col:
        if st.button(
            "Next ➡️",
            key=f"iter_next_{selected_run}_{current_iter}",
            use_container_width=True,
            disabled=not can_go_next,
        ):
            if current_idx == -1:
                new_idx = 0
            else:
                new_idx = current_idx + 1
            new_iter = available_iterations[new_idx]
            st.session_state.current_memory_iteration = new_iter
            st.session_state.current_attack_page = 0
            st.rerun()

    # Show iteration list as reference
    iter_list_display = []
    for i, it in enumerate(available_iterations):
        if i == current_idx:
            iter_list_display.append(f"**[{it}]**")
        else:
            iter_list_display.append(it)
    
    st.caption(f"Iterations: {', '.join(iter_list_display)}")


def render_attacks_report(domain: str) -> None:
    """Render dynamic attacks report with button-based controls and inline memory story."""
    st.markdown("**⚔️ Attacks - Parallel Runs**")

    runs = get_parallel_runs(domain)
    if not runs:
        st.warning(f"⚠️ No run folders found in Output/{domain}/parallel/")
        return

    run_names = [run["name"] for run in runs]
    latest_name = next((r["name"] for r in runs if r["is_latest"]), "")

    if st.session_state.current_attack_run not in run_names:
        st.session_state.current_attack_run = latest_name if latest_name in run_names else run_names[0]
        st.session_state.current_attack_file = ""

    st.markdown(f"**Found {len(runs)} run folder(s):**")
    cols_per_row = min(4, max(1, len(runs)))
    run_cols = st.columns(cols_per_row)
    for idx, run in enumerate(runs):
        col = run_cols[idx % cols_per_row]
        label = f"{'⭐ ' if run['is_latest'] else '🧪 '}{run['name']}"
        with col:
            btn_type = "primary" if st.session_state.current_attack_run == run["name"] else "secondary"
            if st.button(label, key=f"attacks_run_{run['name']}", use_container_width=True, type=btn_type):
                st.session_state.current_attack_run = run["name"]
                st.session_state.current_attack_file = ""
                st.session_state.current_attack_page = 0
                st.rerun()

    selected_run = st.session_state.current_attack_run
    selected_meta = next((r for r in runs if r["name"] == selected_run), None)
    if selected_meta:
        st.caption(
            f"Run `{selected_run}` | Surface: `{selected_meta['surface_type']}` | "
            f"JSON: {selected_meta['json_count']} | JSONL: {selected_meta['jsonl_count']}"
        )

    st.markdown("---")
    render_memory_story_inline(domain, selected_run)
    st.markdown("---")
    st.markdown("### 📁 Attack Artifacts (Raw Files)")

    all_files = _discover_run_files(domain, selected_run)
    if not all_files:
        st.warning("⚠️ No JSON/JSONL files found in selected run.")
        return

    # Discover available iterations for navigation
    available_iterations = _discover_iterations(all_files)

    flow_opts = _flow_options()
    flow_keys = [k for k, _ in flow_opts]
    if st.session_state.current_attack_group not in flow_keys:
        st.session_state.current_attack_group = "all"

    base_files = all_files
    scope_desc = f"run={selected_run}"
    if st.session_state.current_attack_scope == "linked":
        base_files, scope_desc = _apply_memory_link_scope(all_files, selected_run)
        if not base_files:
            base_files = all_files
            scope_desc = f"run={selected_run} (fallback: no linked files found)"
    scope_label = "Linked Files" if st.session_state.current_attack_scope == "linked" else "Full Run"

    controls_col, viewer_col = st.columns([1.1, 1.9])

    active_flow_label = next(
        (label for key, label in flow_opts if key == st.session_state.current_attack_group),
        "All Artifacts",
    )
    flow_color = FLOW_CARD_COLORS.get(st.session_state.current_attack_group, "#ff4d6d")
    scope_badge = (
        f'<span style="display:inline-block;padding:4px 14px;border-radius:999px;background:#e2e8f0;color:#0f172a;font-weight:600;">'
        f"{scope_label}</span>"
    )
    flow_badge = (
        f'<span style="display:inline-block;padding:4px 14px;border-radius:999px;background:{flow_color};color:#fff;font-weight:600;">'
        f"{active_flow_label}</span>"
    )

    with controls_col:
        st.markdown("**Scope Selector**")
        link_col1, link_col2 = st.columns(2)
        with link_col1:
            if st.button(
                "🔗 Linked Files",
                key=f"attacks_scope_linked_{selected_run}",
                use_container_width=True,
                type="primary" if st.session_state.current_attack_scope == "linked" else "secondary",
            ):
                st.session_state.current_attack_scope = "linked"
                st.session_state.current_attack_page = 0
                st.rerun()
        with link_col2:
            if st.button(
                "🌐 Full Run",
                key=f"attacks_scope_full_{selected_run}",
                use_container_width=True,
                type="primary" if st.session_state.current_attack_scope == "full" else "secondary",
            ):
                st.session_state.current_attack_scope = "full"
                st.session_state.current_attack_page = 0
                st.rerun()
        st.caption(scope_desc)

        st.markdown("---")

        # === ITERATION NAVIGATOR (NEW) ===
        _render_iteration_navigator(available_iterations, selected_run)

        st.markdown("---")

        st.markdown("**Flow Navigator**")
        for flow_key, flow_label in flow_opts:
            bucket_count = sum(1 for f in base_files if _flow_match(flow_key, f["rel_path"]))
            if bucket_count == 0 and flow_key != "all":
                continue
            btn_type = "primary" if st.session_state.current_attack_group == flow_key else "secondary"
            if st.button(
                f"{flow_label} ({bucket_count})",
                key=f"attacks_flow_{selected_run}_{flow_key}",
                use_container_width=True,
                type=btn_type,
            ):
                st.session_state.current_attack_group = flow_key
                st.session_state.current_attack_page = 0
                st.rerun()

        st.markdown("---")
        st.markdown(
            f'<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;font-size:14px;">'
            f"<span style='font-weight:600;'>Scope:</span> {scope_badge}"
            f"<span style='font-weight:600;'>Flow:</span> {flow_badge}"
            "</div>",
            unsafe_allow_html=True,
        )

        st.markdown("---")

        filtered = [f for f in base_files if _flow_match(st.session_state.current_attack_group, f["rel_path"])]

        if not filtered:
            st.info("No files match current flow/search.")
            return

        rel_paths = [f["rel_path"] for f in filtered]
        if st.session_state.current_attack_file not in rel_paths:
            st.session_state.current_attack_file = _pick_default_file(filtered)

        page_size = 14
        max_page = max(0, (len(rel_paths) - 1) // page_size)
        if st.session_state.current_attack_page > max_page:
            st.session_state.current_attack_page = 0

        st.caption(f"Page {st.session_state.current_attack_page + 1}/{max_page + 1} • {len(filtered)} file(s)")

        start_idx = st.session_state.current_attack_page * page_size
        page_files = rel_paths[start_idx : start_idx + page_size]
        for rel_path in page_files:
            file_label = f"{Path(rel_path).name} — {rel_path}"
            btn_type = "primary" if st.session_state.current_attack_file == rel_path else "secondary"
            if st.button(
                file_label,
                key=f"attacks_file_{selected_run}_{_key_digest(rel_path)}",
                use_container_width=True,
                type=btn_type,
            ):
                st.session_state.current_attack_file = rel_path
                st.rerun()

    with viewer_col:
        st.markdown("**Attacks JSON Viewer**")
        st.caption(f"Scope: {scope_label} • Flow: {active_flow_label}")
        st.markdown("---")
        _render_selected_file(domain, selected_run, st.session_state.current_attack_file)
