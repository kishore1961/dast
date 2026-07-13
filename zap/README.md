# zap/

OWASP ZAP integration and post-scan analysis. This is the core of the working
`main.py` pipeline (see root `README.md`).

## Files

- **`zap_scanner.py`** — `ZAPScanner` class. Drives a ZAP spider + active scan against a
  target via ZAP's REST API. Hardcodes `ZAP_HOST = '127.0.0.1'`, `ZAP_PORT = 8080`,
  `ZAP_API_KEY = ''` (i.e. ZAP's own API-key check is effectively disabled) and calls
  `urllib3.disable_warnings(InsecureRequestWarning)` globally (TLS certificate warnings
  suppressed for the whole process, not just ZAP calls). Used by `main.py` step "STEP 0b".
- **`tagger.py`** — `run_tagger(alerts_data, attack_surfaces_data)`. Pure-logic module
  (URL normalization/cleaning helpers, no I/O) that correlates ZAP alerts to the specific
  attack-surface entries (forms/params/endpoints) they apply to. Used by `main.py`
  "STEP 1".
- **`analyzer.py`** — `analyze(tagged_data, output_dir)`. For each tagged surface, sends
  the ZAP alerts to Claude with a prompt asking for a structured OWASP Top-10 risk
  analysis (risk level per category, exploitation summary, recommended fix, overall risk
  rating) and writes one JSON file per surface. **Calls
  `agent_config.src.llms.simple_claude.ask`** — not the `llm/` package — see
  `llm/README.md` for why this matters. Used by `main.py` "STEP 2".
- **`searcher.py`** — `enrich_all(analysis_dir, enriched_dir)`. Loads a Qdrant vector
  collection (`qdrant/`) and, for each analyzed surface, finds semantically similar known
  tools/payloads to attach as suggested next steps. Uses `sentence-transformers`
  underneath and aggressively silences its logging at import time. Used by `main.py`
  "STEP 3".
- **`config.py`** — small shared config helpers for this package.
- **`zap_final.py`, `zap_main.py`** — **Resolved: confirmed superseded drafts of
  `main.py`.** `zap_final.py` duplicates `main.py`'s full pipeline but resolves its
  `Output/` directory relative to `zap/` (its own `__file__`) instead of the repo root —
  a path bug that would scatter output into `zap/Output/<host>/` instead of
  `Output/<host>/`. `zap_main.py` is an even earlier draft that skips the attack-surface
  extraction and ZAP-scan steps entirely, assuming `alerts.json`/`attack_surface.json`
  already exist. `grep` found no other file in the repo importing either module — they
  are dead code. Left in place rather than deleted (destructive/irreversible, out of
  scope without explicit user sign-off) but safe to remove in a future cleanup pass.
  `main.py` (which uses `zap_scanner.py`) is the authoritative pipeline.

## External dependency

Requires a running OWASP ZAP daemon reachable at `127.0.0.1:8080` (see
`zap_scanner.py`). There is no environment-variable override for host/port/API key
today — they're hardcoded constants.
