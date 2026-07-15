# agent_config/

**Confirmed dead/unintegrated code — recommended for removal.** This is a large
(~15 files), fully self-contained parallel framework that duplicates functionality
already provided by other, actively-used packages, and was never wired into the
working pipelines (`main.py`, `main_attack.py --auto`).

Its only caller anywhere in the repo was `agent_main.py`, which is itself confirmed
dead code (see root `README.md` — no other file references it, and it has known bugs
like duplicate function definitions). Once `agent_main.py` is gone, nothing calls into
`agent_config/` at all.

## What it duplicates

- **`src/llms/`** — 3 separate Claude client implementations in one directory
  (`claude.py`, `simple_claude.py`, `simplest_claude.py`) — on top of the already-known
  overlap with `llm/` (the real, consolidated client — see `llm/README.md`) and `llms/`
  (see `llms/README.md`). `zap/analyzer.py` used to call
  `agent_config/src/llms/simple_claude.py` before being migrated onto `llm/simple.py`
  in an earlier pass — this package is fully superseded now.
- **`src/utils/trace_context.py`**'s `TraceContext`/`TraceManager` — an independent,
  incompatible reimplementation of what `observability/tracer.py`'s `TraceContext`
  already does for the real agentic pipeline (`agent/loop.py`).
- **`src/core/logger.py`**'s `JSONFormatter`-based structured logging — duplicates
  `observability/events.py`'s `FileBackend`/`ConsoleBackend` structured event logging.
- **`src/agents/`** (`recon_agent.py` 644 lines, `sub_agents.py` 400 lines,
  `base_agent.py`, `example_agent.py`) — a separate ReAct-style agent framework,
  conceptually overlapping with `agent/loop.py`'s `AgentLoop` (the one actually used).

## A real bug found here (fixed, not deletion)

`src/agents/__init__.py` had a stray unquoted line (`src/agents/__init__.py` instead of
a comment) that made the entire `agents` subpackage unimportable — `NameError` on
import. Fixed in this pass (commented it out) since it was a one-line, obviously-safe
fix, independent of the broader "should this package exist" question above.

Not deleted per explicit instruction to leave files in place this pass — but there is
no live code path that depends on any of it; deleting it (or migrating anything still
wanted, like `recon_agent.py`'s ReAct pattern, onto `agent/loop.py`) is a pure win
whenever approved.
