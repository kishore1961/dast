# streamlit/

A Streamlit dashboard UI (`app.py`, 3488 lines) that independently orchestrates scans
via `subprocess` (see `streamlit_main.py`) — a third scan-orchestration path alongside
`main.py` and `main_attack.py`. Not touched by the automated pipelines; runs via
`streamlit run streamlit/app.py`.

## Files

- **`app.py`** — the whole UI: page routing, session-state, report rendering, chat.
- **`streamlit_main.py`** — "Central Controller" per its own docstring; shells out via
  `subprocess` to `main.py`/`bot_main.py` with real-time log streaming into the UI.
- **`attacks_view.py`**, **`memory_story_view.py`** — report-rendering views.
- **`ui_state.py`** — shared UI state helpers.
- **`_shared_helpers.py`** — `_base_path()`/`_parallel_dir()`/`_run_sort_key()`,
  extracted this pass from `attacks_view.py` and `memory_story_view.py`, which
  previously each defined identical copies of all three independently.

All sibling modules import each other with bare names (`from attacks_view import ...`,
not `from streamlit.attacks_view import ...`) — this only works when Streamlit adds
this directory to `sys.path` (which `streamlit run streamlit/app.py` does
automatically). Don't try to `import streamlit.app` as a package member from outside
this directory; it won't resolve its sibling imports.

## `app.py`'s size — corrected finding

A prior audit flagged `init_session_state()` as an 812-line function. **That was a
measurement artifact**, not a real finding: it was computed as the line range between
`def init_session_state()` and the *next* `def` in the file, which swept in ~770 lines
of unrelated module-level script code (CSS constants, page-routing conditionals) that
sits between the two function definitions — normal, if dense, top-to-bottom Streamlit
script structure. The actual function body is ~40 lines (a flat dict of defaults + a
`setdefault`-style loop) and is not a refactor concern.

Three functions in this file genuinely are large single functions (verified by
confirming indentation stays inside the function body for their full claimed range):

- `render_scanner_page()` — ~484 lines. Core click-flow UI: buttons, conditionals, and
  Streamlit `session_state` reads/writes tightly coupled to render order.
- `convert_recon_report_to_html()` — ~344 lines. A markdown→HTML converter implemented
  as a single-pass state machine (tracks `in_finding`/`in_evidence`/etc. flags across
  the whole function) — internally stateful, not a simple sequence of independent
  steps.
- `render_final_report()` — ~248 lines (before this pass's split, see below).

## Fixed this pass: `render_final_report()` split (low-risk, verified)

`render_final_report()` mixed file I/O (loading and validating
`Output/<domain>/attack_surface.json`) with HTML templating (building the embedded
report document) in one function. Split into two pure helpers with no
Streamlit/`session_state` access — verified safe because neither reads UI state or
depends on render order, and both are independently unit-tested
(`tests/test_streamlit_report_helpers.py`):

- `_load_attack_surface_report_data(domain)` → `(json_display, total_keys, total_items, file_found)`
- `_build_final_report_html(domain, json_display, total_keys, total_items, file_found)` → `html_code`

`render_final_report(domain)` itself is now a 3-line orchestrator calling both, then
`components.html(html_code, ...)`. All 3 existing call sites were confirmed unchanged
(`render_final_report(domain)`, same signature).

## Deliberately left untouched: `render_scanner_page()` and `convert_recon_report_to_html()`

Both were assessed for the same kind of low-risk split as `render_final_report()`, but
unlike it, both have deep internal coupling — `render_scanner_page()` to Streamlit's
`session_state` across the render pass, `convert_recon_report_to_html()` to its own
running parser state — where extracting pieces risks silently changing render order or
parse behavior. There is no way to interactively click through the Streamlit UI in this
environment to catch such a regression, so both were left as-is rather than risk a
silent break. Recommended follow-up: attempt these with browser-based (or Streamlit's
`AppTest`) verification available.
