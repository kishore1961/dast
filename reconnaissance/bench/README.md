# reconnaissance/bench/

← Back to [reconnaissance/](../README.md) · design rationale & the plan this was built from: [plan.md](plan.md)

A multi-site benchmark harness for `reconnaissance/web_application/`: runs the recon
system against several sites in parallel and produces an HTML comparison report. Built
to stress-test the 17-technique system against diverse, real-world server behavior
(different tech stacks, WAFs, CDNs, response quirks) instead of only ever validating
against one target (testfire.net).

## Why this exists

Testing one target tells you the pipeline runs. Testing ten different ones tells you
whether a technique is *actually correct* or just happened to work on that one site — a
technique that returns empty/errors on every target is a bug; on one target out of ten
it might just be that the site genuinely has nothing there. The comparison report's
"technique health" table exists specifically to make that distinction visible at a
glance.

## Usage

```bash
python -m reconnaissance.bench                         # all 10 default targets, 3 parallel
python -m reconnaissance.bench --site-workers 5         # more parallelism
python -m reconnaissance.bench --targets testfire.net,httpbin.org
python -m reconnaissance.bench --only-passive --open    # force everything passive, open report when done
```

**Not part of `pytest`.** This hits real networks and takes minutes — it's a standalone
script, not a unit test. `tests/test_recon_web.py` stays fast and network-free; run this
manually (or wire it into a separate CI job) when you want to validate against live
sites.

## Targets and safety

See `targets.py`. Ten sites, two categories:
- **`test_target`** (7): sites intentionally built or explicitly blessed for security
  tool testing (testfire.net, testphp.vulnweb.com, zero.webappsecurity.com, Google's
  firing-range/xss-game, httpbin.org, example.com). Runs the full active technique
  suite.
- **`real_company_passive`** (3): real production sites (Salesforce, Wikipedia,
  GitHub) included for tech-stack diversity, but with `force_passive=True` — no
  authorization exists to actively probe them, so only `--only-passive` mode runs.
  After the `http_probe`/`wellknown`/`tech_fingerprint` fix (see
  `reconnaissance/web_application/README.md`'s Passive vs Active section), this sends
  **exactly one HTTP request total** per real-company target.

Do not add other real, unauthorized targets to `DEFAULT_TARGETS` without either
`force_passive=True` or actual authorization — see
`reconnaissance/README.md`'s "Scope, authorization & legal notice."

## Output

Written to `recon_output/` at the repo root (gitignored, sibling to `Output/`) — see
[plan.md](plan.md) for why this is a separate, benchmark-oriented location rather
than replacing `Output/<host>/recon/`, which stays as-is for normal single-target runs.

```
recon_output/
├── index.html          # comparison dashboard across all sites in the run
├── run_summary.json     # machine-readable version of the same
└── <hostname>/
    ├── web_application.json
    ├── report.html
    └── screenshot.png   # if captured
```

## Robustness features

- **Pre-flight reachability check** — a single short-timeout GET before running the
  full technique suite, so a dead target fails fast instead of 17 individual timeouts.
- **Per-site hard timeout** (`--site-timeout`, default 240s) — one hung site can't
  stall the whole batch. Note: Python cannot forcibly kill a running thread, so on
  timeout the harness stops *waiting* and moves on; the underlying recon call may keep
  running a bit longer in the background and will still write its normal `Output/`
  files when it finishes. See the comment in `runner.py::_run_recon_with_timeout`.
- **Request-count telemetry** — every site's summary/report shows how many HTTP
  requests were actually sent, making silently-broken or over-throttled runs visible.
- **Partial-result resilience** — results stream in via `as_completed()` and each
  site's job is wrapped in a broad `try/except`; one site crashing doesn't lose the
  other nine, and killing the harness mid-run leaves completed reports on disk.
- **Technique health matrix** on the index page — cross-site pattern for spotting bugs.

## Follow-ups (not built this pass)

- True `asyncio`-based concurrency instead of threads, for a higher site-parallelism
  ceiling without stacking `ThreadPoolExecutor`s three deep.
- A CI job running this nightly against just the 7 `test_target` sites as a regression
  suite (the `real_company_passive` sites are for tech-stack diversity, not repeated
  automated hammering — even passive, running them nightly forever isn't necessary).
- Per-target rate-limit/backoff if a site starts responding with 429s mid-run.
- Diffing two benchmark runs over time (`run_summary.json` already has everything
  needed for this — just needs a small diff script).
