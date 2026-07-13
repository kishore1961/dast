# agent/

The LLM-driven tool-selection loop for the agentic pipeline: instead of a fixed
ZAP-only sequence (as in `main.py`), an LLM decides which `pentesting_tools/*` scanner
(via the `server/*` MCP wrappers) to invoke next, iteratively, based on results so far.

**Update (Phase 3): fixed.** `main_attack.py` now imports and runs — see "Fixed" below.
It is still a separate, opt-in mode from the primary `main.py` pipeline (single-target
interactive scanning, not the automated ZAP+LLM report flow), not a replacement for it.

## Files

- **`loop.py`** — `AgentLoop`, the main reasoning/tool-use loop. Constructed with a
  `Session` (`state/session.py`), `ToolExecutor`/`ToolRegistry` (`tools/`), a
  `PromptBuilder` (`agent/prompts.py`), an `EventEmitter`/`Tracer`/`MetricsCollector`
  (`observability/`), an `AgentConfig` (`config/schema.py`), and an `LLMClient`
  (`llm/interface.py`). Exposes `run_interactive()` for a REPL-style loop where the user
  types input, the LLM proposes tool calls, and results feed back into the
  conversation.
- **`prompts.py`** — `PromptBuilder`, constructs the system/user prompts fed to the LLM
  each turn.

## Fixed (Phase 3): why it didn't run, and what changed

`agent/loop.py` itself always imported cleanly; the code paths that construct and drive
an `AgentLoop` were what failed:

1. `main_attack.py` imported `servers.manager` (plural, doesn't exist) and
   `scan.layout` (didn't exist at all). Fixed: changed the import to `server.manager`
   (singular, the real package) and created `scan/layout.py` with the run-id/slug/
   atomic-JSON-write helpers `main_attack.py` needed (`build_run_id`, `slugify`,
   `update_latest_pointer`, `utc_now_iso`, `write_json_atomic`) — reconstructed from how
   the call sites use them; no new scanning/attack logic.
2. `server/manager.py`'s `MCPServerManager` would have failed to start any tool server
   because `config_agent.py`'s `SERVERS` dict pointed at nonexistent `servers/...`
   paths. Fixed — see `server/README.md`.

`main_attack.py` now imports successfully (verified with `python -c "import
main_attack"` after installing dependencies). `parallel.py` — the multi-target variant —
still does not run: it additionally imports `scan.runner.ParallelRunner`, a full
concurrent-scan engine that was never implemented anywhere in this repo. Building that
is substantial new orchestration code, not a plumbing fix, and was left undone; see
`PRODUCTION_READINESS.md`.

Depends on: `llm/` (see `llm/README.md` for why the LLM client this uses is not the one
the working pipeline uses), `memory/` (agent memory subsystem), `observability/`
(tracing/metrics), `state/session.py` (scan session/target state), `tools/` (tool
registry/executor abstraction), `core/exceptions.py` (shared exception types).

## Update: real end-to-end run against testfire.net, more bugs found and fixed

`main_attack.py --auto` (new: see root README) now runs `AgentLoop` against **real**
extracted surfaces (not just the hardcoded demo fixture) for all 4 supported types —
cookies/endpoint/forms/params. This was the first time this pipeline was actually
executed end-to-end in this repo's history, and it surfaced two more real bugs beyond
the import/path issues already documented:

1. **`main_attack.py` never called `load_dotenv()`** before building the LLM client, so
   `.env` (AWS Bedrock creds, etc.) was never loaded and `create_llm_client()` failed
   immediately with "Bedrock API key not found" even with a valid `.env` present. Fixed:
   `load_dotenv(override=True)` now runs first thing in `main()`.
2. **AWS Bedrock Converse API crash after the first tool use**: `_agent_loop()` passed
   `tools=None` to `llm.chat()` once every tool for a surface type had already been
   used (`get_available_tools()` returns `[]`). Bedrock's Converse API requires
   `toolConfig` on *every* turn once the conversation history contains any
   `toolUse`/`toolResult` block — passing `None` raised `ValidationException: The
   toolConfig field must be defined when using toolUse and toolResult content blocks`,
   killing the scan right after its first tool call. Fixed by falling back to the full
   registered tool list (`self.registry.get_claude_tools()`) instead of `None` —
   duplicate tool re-selection is already rejected separately via
   `session.is_tool_used()`, so this doesn't risk re-running a tool.

### Result of the real run (testfire.net, one surface per type)

- **`endpoint`** — connected, ran `csrf_endpoint_scan` against the real
  `/sendFeedback` endpoint, found 14 real findings (missing CSRF token accepted,
  9 HTTP method-override bypasses, Content-Type bypass) — see `pentesting_tools/README.md`
  for the tool-level fixes that made this possible.
- **`params`** — connected to 3 tools (`csrf_get_scan`/`xss_reflected`/`ssrf_scan`),
  ran all 3 without crashing the scan loop; each individual tool call failed internally
  (connection error, an undefined variable, a missing URL parameter per the LLM's own
  diagnosis) — these are bugs inside the `pentesting_tools/{csrf,xss,ssrf}` scanner
  implementations themselves, not in the MCP/agent plumbing, and were left unfixed (out
  of scope — fixing them means writing/debugging attack logic, not wiring).
- **`forms`** — connected to `sqli_boolean`, tool crashed internally
  (`asyncio.run()` called from within an already-running event loop — the MCP server
  process is itself async, and `sqli_boolean.run_blind_scan()` unconditionally calls
  `asyncio.run(run_blind_scan_async(...))`, which Python forbids from inside a running
  loop). Also, `sqlmap` is not installed on this system at all, so even without that bug
  this tool couldn't have produced a real scan. Left unfixed (tool-internal).
- **`cookies`** — 0 servers connected: `server/cookies/cookie_Security_server.py`
  imports `pentesting_tools.cookie.cookie_security_flag`, a module that **does not
  exist anywhere in this repo** (no `pentesting_tools/cookie/` directory at all — this
  is a missing implementation, not a naming bug like the 3 fixed in `server/README.md`).
  Left unfixed — writing that scanner is new attack logic, out of scope for this pass.

### Known remaining gap: findings don't reach `report.json`

Every scan report showed `Findings: 0` even when the underlying tool's own stdout
clearly printed real findings (e.g. the endpoint scan's 14 CSRF findings). The tool
servers' `ScanContext.store_result()` (in each `server/*/*.py`) captures
`memory.get("findings", [])` into a local, in-process list that's never surfaced beyond
that subprocess — it doesn't feed into `state/session.py`'s `Session`/`memory/manager.py`'s
`MemoryManager`, which is what `session.to_report()` actually reads from. Wiring tool
results into structured findings the report can see is a real gap worth fixing next.
