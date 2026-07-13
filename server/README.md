# server/

MCP (Model Context Protocol) tool-server wrappers around `pentesting_tools/*`, used by
the agentic pipeline (`agent/loop.py`, driven from `main_attack.py`). **Update (Phase
3): the path bug below is fixed and `main_attack.py` now runs** — see root `README.md`
Status section.

## Structure

Each subfolder wraps one attack-surface category, and each file inside wraps one
`pentesting_tools/*` scanner as a `FastMCP` stdio tool server (`@mcp.tool()` decorated
function that calls the underlying scanner and returns JSON):

- `forms/` — `sqli_error_server.py`, `sqli_boolean_server.py`, `sqli_time_server.py`,
  `sqli_union_server.py`, `csrf_form_server.py`
- `params/` — `xss_reflected_server.py`, `ssrf_server.py`, `csrf_get_param_server.py`
- `cookies/` — `cookie_Security_server.py`
- `endpoint/` — `csrf_endpoint_server.py`

`manager.py` (`MCPServerManager`) spawns these as stdio subprocesses via the `mcp`
Python SDK's `stdio_client`, tracking one `ClientSession` per server and a
`tool → server` / `tool → session` mapping so `tools/executor.py` can dispatch a given
tool call to the right server process. It uses `config.schema.ServerConfig` for typed
per-server config and `core.exceptions.ServerError` for connection failures.

## Resolved (Phase 3): broken path mapping

Which servers get started and their `command`/`args` is driven by `config_agent.py`'s
`SERVERS` dict. That dict pointed at paths like `servers/forms/sqli_error_server.py`
(**plural** `servers/`, didn't exist) instead of `server/forms/sqli_error_server.py`
(**singular**, this directory) — `MCPServerManager.connect_servers()` would have failed
to start every tool server. Some entries (e.g. `csrf_params_scanner`,
`csrf_endpoint_scanner`, `ssrf_params_scanner`, `cookie_security`) also pointed at
filenames that don't match what's actually on disk (e.g. `servers/csrf_params_server.py`
vs. the real `server/params/csrf_get_param_server.py`).

Fixed: every entry in `config_agent.py`'s `SERVERS` dict now points at its real
`server/<subfolder>/<file>.py` path.

## Resolved: 3 servers imported the wrong function/module name from pentesting_tools

Found by actually running `main_attack.py --auto` against real testfire.net data (the
path fix above got servers *addressable*, but 3 of them still crashed the moment their
subprocess tried to import):

- **`server/forms/sqli_boolean_server.py`** imported `run_boolean_scan` from
  `pentesting_tools.sqli.sqli_boolean` — that function doesn't exist there; the real
  entry point is `run_blind_scan`. Fixed.
- **`server/params/xss_reflected_server.py`** imported `run_reflected_xss_scan` from
  `pentesting_tools.xss.xss_reflected` — the real entry point is `run_xss_scan`. Fixed.
- **`server/params/csrf_get_param_server.py`** imported from
  `pentesting_tools.csrf.csrf_param_scanner` (singular "param") — the real module is
  `pentesting_tools.csrf.csrf_params_scanner` (plural, matches the file on disk). Fixed.

All three now import successfully and were confirmed connecting and executing against
real testfire.net surfaces (see `pentesting_tools/README.md` and `agent/README.md` for
what happened once they ran).

## Unresolved: `server/cookies/cookie_Security_server.py` — no implementation exists

Unlike the 3 above, this one isn't a naming mismatch: it imports
`pentesting_tools.cookie.cookie_security_flag.run_cookie_security_scan`, and
**`pentesting_tools/cookie/` doesn't exist anywhere in this repo** — no file, no git
history for one. There's no existing scanner to point this import at. Writing one is new
attack-scanning logic (out of scope for a plumbing/wiring pass) — left broken and
documented here. The `cookies` surface type currently has zero working tools as a
result (`config_agent.py`'s `SURFACE_TYPE_TOOLS["cookies"]` only lists
`cookie_security`).
