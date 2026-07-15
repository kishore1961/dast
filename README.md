# DAST Tool

A Dynamic Application Security Testing (DAST) tool: given a target URL it discovers the
application's attack surface, runs an OWASP ZAP scan plus custom vulnerability scanners
(SQLi, XSS, CSRF, SSRF), triages findings with an LLM into an OWASP Top-10 risk report,
and enriches results via a Qdrant vector-search (RAG) lookup of known tools/payloads.

## The problem this is solving

Off-the-shelf scanners like ZAP are good at **breadth** — they crawl a site and flag
hundreds of alerts (missing headers, weak CSRF protection, possible injection points) —
but every alert is a *pattern match*, not proof. A human still has to open each one,
decide whether it's actually exploitable on this specific form/param/endpoint, and figure
out what to do about it. On a real site that's hundreds of alerts, most of them noise,
and the signal (the handful that are genuinely exploitable) is buried in them. That
triage step doesn't scale, and it's the actual bottleneck in most DAST workflows — not
the scanning.

This system tries to close that gap by turning "ZAP thinks this endpoint might be
vulnerable" into "here is a specific tool that ran against this specific endpoint and
either confirmed or ruled out the vulnerability, with evidence." Concretely, it:

1. **Scans breadth-first with ZAP** (active scan + spider) to get every candidate alert
   across the whole site, cheaply.
2. **Matches each alert to the exact attack surface it applies to** (a specific form,
   query param, cookie, or POST endpoint) — instead of a flat alert list, every surface
   knows what ZAP suspects about *it specifically*.
3. **Sends an LLM agent after each flagged surface** with a toolbox of real exploit
   scanners (SQLi boolean/union/error/time-based, reflected XSS, CSRF, SSRF) via MCP, so
   the agent picks the right tool for the surface and actually attempts the attack rather
   than just re-reading ZAP's pattern match.
4. **Gives that agent memory** (episodic: what it already tried and found this session;
   semantic: facts about the target and this surface, including the ZAP alerts riding
   along; procedural: which techniques have worked before) so it reasons with context
   instead of starting cold on every surface, and doesn't repeat work.
5. **Reports per attack surface, not per alert** — the output (see `run_e2e.py` and
   `report_html.py`) shows, for each form/param/endpoint: what ZAP suspected, what the
   agent actually did about it, and what it confirmed — so a reviewer can see
   confirmed-exploitable findings (e.g. "CSRF token not enforced on `/sendFeedback`, HTTP
   200, method-override bypasses also work") instead of a wall of unconfirmed alerts.

In short: ZAP tells you *where to look*; the agentic half with memory tells you
*whether it's actually a problem there*, so triage time goes into confirmed findings
instead of every raw alert.

## The working pipeline

There are several scripts in this repo that look like entry points. **Only `main.py`
currently runs end-to-end.** Everything else described in "Known issues" below is
broken, unfinished, or an independent/competing path — do not assume they work without
first checking against this README and `PRODUCTION_READINESS.md`.

```
python main.py
```

`main.py` reads `TARGET_URL` from `.env` and runs this pipeline:

1. **Attack surface extraction** — `attack_surface.extract_all_attack_surfaces(target_url)`
   (the `attack_surface/` package) crawls the target for forms, params, cookies, and
   endpoints. Writes `Output/<hostname>/attack_surface.json`.
2. **ZAP active scan** — `zap.zap_scanner.ZAPScanner(target_url).run()` drives a spider
   + active scan against a local OWASP ZAP daemon. Writes `Output/<hostname>/alerts.json`.
3. **Tagging** — `zap.tagger.run_tagger()` correlates ZAP alerts to the specific attack-surface
   entries they apply to. Writes `Output/<hostname>/attack_info_1.json`.
4. **LLM analysis** — `zap.analyzer.analyze()` sends each tagged surface to an LLM (via
   `llm/simple.py`, configured in `llm/config.yaml` — currently Llama 3.3 70B on AWS
   Bedrock, despite older code/log lines calling it "Claude"), asking for an OWASP
   Top-10-categorized risk report (risk level, exploitation summary, recommended fix).
   Writes one JSON file per surface to `Output/<hostname>/attack_surfaces/`.
5. **RAG enrichment** — `zap.searcher.enrich_all()` matches each analyzed surface against a
   Qdrant vector collection of known tools/payloads and writes enriched results to
   `Output/<hostname>/modified/`.

Each stage is idempotent per run: if `attack_surface.json` or `alerts.json` already
exists for a target, that stage is skipped (delete the file to force a re-run).

By default, extraction is scoped to `attack_surface.orchestration.CORE_CATEGORIES`
(`forms`, `get_parameters`, `cookies`, `post_endpoints`) — the 4 surface types the
agentic pipeline below can actually test. Pass `categories="all"` to
`extract_all_attack_surfaces()` for the full ~30-category battery.

## The agentic pipeline (real per-surface tool testing)

`main.py` above only uses ZAP's own scan engine — it never invokes the SQLi/XSS/CSRF/SSRF
scanners under `pentesting_tools/`. To actually run those tools against a specific
attack surface via an LLM-driven tool-selection loop, use `main_attack.py`:

```
python main_attack.py --auto                          # test cookies/endpoint/forms/params, 2 surfaces each
python main_attack.py --auto --types forms,params      # only these types
python main_attack.py --auto --limit-per-type 1        # fewer surfaces per type
python main_attack.py                                  # interactive REPL, hardcoded demo surface (config_agent.py)
```

`--auto` mode reads real surfaces from `Output/<hostname>/attack_surface/*.json` (the
per-category files `main.py`'s extraction step writes — see `scan/surfaces.py` for the
type→file mapping) and runs an `AgentLoop` (LLM picks which MCP tool to call, iteratively)
against each one, non-interactively. Falls back to `config_agent.py`'s hardcoded
`DEFAULT_SURFACES` for any type with no extraction file yet. See `agent/README.md` for
what actually happened in a real run against testfire.net (some tools work, several have
tool-internal bugs that were found but left unfixed — see "Status" below).

## The unified pipeline: `run_e2e.py` + `report_html.py`

`main.py` and `main_attack.py` above are two separate halves (ZAP scan-and-analyze vs.
agentic tool testing) with no data flowing between them. `run_e2e.py` is the single
entrypoint that chains them so the agentic half is informed by ZAP's alerts:

```
python run_e2e.py                                   # forms, params, endpoint (cookies' MCP server is broken — see Known Issues)
python run_e2e.py --types forms,params --limit-per-type 4
python run_e2e.py --skip-zap                         # reuse existing Output/ extraction+alerts, just run the agent
python run_e2e.py --force-rescan                     # ignore the ZAP cache below and scan again
```

Steps: (0a) extract the attack surface, (0b) ZAP active scan for alerts, (1)
`zap/tagger.py` attaches each alert to the exact surface it matches, (2) for each surface,
run the agentic MCP attack (`main_attack.run_from_extraction`) — with the matched alerts
seeded into that scan's semantic memory (`zap_alert_count`, `zap_alert_names`,
`zap_alert_cweids`, `zap_alert_risk_max` — see `memory/manager.py`) so the agent's prompt
carries "ZAP already flagged X here" context, not just the bare surface.

**ZAP result cache (`zap/cache.py`)** — an active scan is slow (minutes to hours for a
real site), so scanning the same host repeatedly is wasteful. Step 0b keeps a flat-file
cache under `.zap_cache/<hostname>.json` (no database): the first scan of a host writes
its alerts there; every later run for that same host reuses the cached alerts and **skips
the active scan** instead of rescanning. `--force-rescan` bypasses the cache for one run
(and refreshes it); `--cache-max-age-hours` treats old entries as stale.

**HTML report (`report_html.py`)** — turns the run's output into one page, grouped **per
attack surface** rather than per tool or per alert:

```
python report_html.py --target http://testfire.net/ --open
```

For every surface it shows the matched ZAP alerts, which MCP tool(s) the agent ran, and
what those tools actually found (severity, evidence, remediation) — pulled from each
scan's episodic memory rather than `report.json`'s `findings` field, because a known
Llama quirk (emitting tool calls as raw text instead of a native tool-use block) means
that field is currently often empty even when the tool genuinely found something; see
`memory/episodic.py`'s `tool_execution` entries for the ground truth.

### Observability (Langfuse)

If `LANGFUSE_PUBLIC_KEY`/`LANGFUSE_SECRET_KEY` are set in `.env`, every LLM call (in both
`main.py`'s report generation and `main_attack.py`'s tool-selection loop) is automatically
traced to Langfuse — prompt, response, model, token usage, latency (`llm/observability.py`).
Unset by default: LLM calls simply aren't traced, nothing else changes. See `llm/README.md`.

## Prerequisites

- A running OWASP ZAP daemon reachable at `127.0.0.1:8080` (hardcoded in
  `zap/zap_scanner.py`; ZAP's own API key check is currently disabled — see Known Issues).
- `sqlmap` installed and on `PATH` (invoked via subprocess by `pentesting_tools/sqli/*`).
- A reachable Qdrant instance (`QDRANT_URL`/`QDRANT_API_KEY` in `.env`).
- A `.env` file with at least: `TARGET_URL`, `OUTPUT_DIR`, `ANTHROPIC_API_KEY`,
  `QDRANT_URL`, `QDRANT_API_KEY`, `COLLECTION_NAME`. See `PRODUCTION_READINESS.md` for
  the full list found in code and why an `.env.example` is needed.
- No pinned Python dependency list exists yet (`pyproject.toml` currently declares none).
  From imports across the codebase, expect to need at least: `anthropic`, `boto3`,
  `beautifulsoup4`, `python-dotenv`, `mcp`, `openai`, `pandas`, `patchright`/`playwright`,
  `pydantic`, `qdrant-client`, `reportlab`, `requests`, `sentence-transformers`,
  `streamlit`, `weasyprint`, `PyYAML`.

## Module map

| Path | Role |
|---|---|
| `attack_surface/` | Attack-surface discovery (forms/params/cookies/endpoints). See `attack_surface/README.md`. |
| `zap/` | OWASP ZAP scan, alert tagging, LLM analysis, RAG enrichment. See `zap/README.md`. |
| `pentesting_tools/` | The actual SQLi/XSS/CSRF/SSRF scanning logic. See `pentesting_tools/README.md`. |
| `server/` | MCP tool-server wrappers around `pentesting_tools/*`, used by the agentic pipeline (`main_attack.py --auto`, functional). See `server/README.md`. |
| `agent/` | LLM-driven tool-selection loop, orchestrates `server/*` MCP tools. See `agent/README.md`. |
| `llm/` | Provider-agnostic LLM client abstraction (Anthropic/OpenAI/Bedrock). See `llm/README.md`. |
| `config/`, `config_agent.py` | Two overlapping config systems — see Known Issues. |
| `qdrant/` | Qdrant vector-DB service used for RAG enrichment. |
| `streamlit/` | A Streamlit dashboard UI that independently orchestrates scans via subprocess. |
| `memory/`, `observability/`, `state/`, `tools/`, `core/` | Supporting infrastructure for the agentic pipeline (`agent/loop.py`): memory subsystem, tracing/metrics, session state, tool registry/executor, shared exceptions. |

## Status (after Phases 1-5)

All 5 phases from `PRODUCTION_READINESS.md` have been implemented and verified against
a real dependency install + import check. Summary:

**Fixed / resolved:**
- `.env` untracked from git (`git rm --cached`), `.gitignore` hardened, `.env.example`
  added. **Keys already committed to git history should still be rotated** — untracking
  does not remove them from history.
- Real dependency list added to `pyproject.toml`; a `.venv` (Python 3.10) was created
  and all dependencies installed and verified importable.
- `config_agent.py`'s MCP `SERVERS` dict path bug fixed (`servers/` → `server/`, plus
  several mismatched filenames) — unblocked MCP tool-server startup.
- **Critical bug found and fixed**: `attack_surface/__init__.py` imported from
  `attack_surface/extractors_gap.py`, a file that **never existed** in this repo (no
  git history for it either) — meaning `import attack_surface`, and therefore `main.py`
  itself, could never actually run. This contradicts earlier documentation (from before
  dependencies were actually installed and the pipeline actually executed) that assumed
  `main.py` worked based on code reading alone. Removed the dead import — nothing else
  in the package referenced those 10 planned-but-unwritten extractor functions.
- **Critical bug found and fixed**: `attack_surface/orchestration.py` — which
  `attack_surface/__init__.py` and `main.py` both depend on for `run_extraction`,
  `generate_summary`, and `extract_all_attack_surfaces` — was an exact byte-for-byte
  duplicate of `extractors_owasp.py` (confirmed via `diff`). None of the three functions
  actually existed anywhere in the codebase. Rewrote `orchestration.py` to call the
  ~30 already-implemented extractor functions across `extractors_original.py`,
  `extractors_owasp.py`, and `extractors_derived.py` and assemble/save their combined
  output — this is orchestration glue only; no new scanning logic was introduced.
- 4 overlapping LLM clients consolidated onto `llm/`; `zap/analyzer.py` now uses
  `llm/simple.py`. (Also discovered: despite "Claude" in old names/log lines, the model
  actually called is Llama 3.3 70B via AWS Bedrock — unchanged by the migration.)
- `main_attack.py` (agentic single-scan mode) fixed and now imports/runs: created the
  entirely-missing `scan/layout.py` (run-id/slug/atomic-write helpers its imports
  expected but that didn't exist), fixed `servers.manager` → `server.manager`.
- Added `tests/` with 23 pytest unit tests (pure-logic functions in `zap/tagger.py`,
  `scan/layout.py`, `attack_surface/_helpers.py`) — all passing.

**Still broken / out of scope for this pass:**
- `parallel.py` still cannot run — it imports `scan.runner.ParallelRunner`, a full
  concurrent multi-target scan engine that does not exist anywhere in the repo. Building
  it is substantial new orchestration code, not a plumbing fix, so it was left
  undone; see `PRODUCTION_READINESS.md`.
- `agent_main.py` (1596 lines, duplicate function definitions, dangling `Recon` import)
  and the top-level `attack_surface.py`/`zap/zap_final.py`/`zap/zap_main.py` duplicates
  are confirmed dead code (verified via `grep` for references) but were left on disk
  rather than deleted — deleting pre-existing tracked files was blocked by this
  session's permission system as an irreversible action outside explicit instruction.
- `bot_main.py` is still used by `streamlit/streamlit_main.py` (subprocess) — not
  touched.
- ZAP's own API key check is hardcoded disabled (`ZAP_API_KEY = ''` in
  `zap/zap_scanner.py`) and TLS certificate warnings are globally suppressed in the same
  file — not changed (would require re-enabling ZAP's own API key, a runtime config
  change outside this pass's scope).

See `PRODUCTION_READINESS.md` for the full phase-by-phase record.

## Status update: agentic pipeline exercised for real, more bugs found

`main_attack.py --auto` (above) was actually run end-to-end against real testfire.net
data for the first time in this repo's history. Fixed along the way:
- `main_attack.py` never called `load_dotenv()` before building the LLM client —
  `.env` (AWS creds etc.) was never loaded. Fixed.
- 3 MCP server wrappers imported the wrong function/module name from `pentesting_tools/*`
  (`sqli_boolean_server.py`, `xss_reflected_server.py`, `csrf_get_param_server.py`) —
  each function/module actually exists with a different name. Fixed — see
  `server/README.md`.
- `sqli_boolean.py` printed a diagnostic to **stdout at import time**, which corrupted
  the MCP stdio JSON-RPC protocol (stdout *is* the protocol channel for these servers) —
  broke the connection with a cryptic JSON-parse error, not the import error you'd
  expect. Fixed — moved to stderr. See `pentesting_tools/README.md`.
- AWS Bedrock's Converse API rejected the LLM call right after a surface type's first
  tool use with `ValidationException: toolConfig field must be defined...` — `agent/loop.py`
  was passing `tools=None` once all tools for a surface were exhausted, but Bedrock
  requires `toolConfig` on every turn once any tool-use exists in history. Fixed. See
  `agent/README.md`.

Found and **left unfixed** (tool-internal, not wiring — see `agent/README.md` and
`pentesting_tools/README.md` for detail): `pentesting_tools/cookie/` doesn't exist at
all (cookies surface type has zero working tools); `sqlmap` isn't installed in this
environment; `sqli_boolean.py` crashes calling `asyncio.run()` from within the MCP
server's already-running event loop; `csrf_params_scanner.py`'s HTTP client fails to
reach a target it can already TCP-connect to; `xss_reflected.py` and `ssrf_scanner.py`
each crashed on their own internal bugs during a real run. Also: tool findings visible
in a tool's own stdout (e.g. 14 real CSRF findings) don't currently flow into
`session.to_report()`'s structured `findings` array — every report shows `Findings: 0`
regardless of what the tool actually found.

## Validating the pipeline against testfire.net

`http://testfire.net/` (IBM's public "Altoro Mutual" demo bank) is an intentionally
vulnerable site commonly used to validate security tooling. To smoke-test the working
pipeline:

1. Set `TARGET_URL=http://testfire.net/` in `.env`.
2. Ensure ZAP is running on `127.0.0.1:8080`, Qdrant is reachable, and API keys are set.
3. Run `python main.py`.
4. Expect `Output/testfire.net/` to contain `attack_surface.json` (crawled forms such as
   the login page), `alerts.json` (ZAP findings — testfire.net has known SQLi/XSS
   issues), `attack_info_1.json`, and per-surface LLM risk analyses under
   `attack_surfaces/` and `modified/`.

See `PRODUCTION_READINESS.md` for how this run should be used as a regression baseline
across future refactor phases.
