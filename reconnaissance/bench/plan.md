# Plan — `bench/` (design record)

> `plan.md` = the plan we built from (goals, decisions, **why**, deferred work).
> `README.md` = what exists and how to run it. ← [README.md](README.md) ·
> master plan: [../plan.md](../plan.md)

## Goal

A multi-site benchmark harness for `web_application/`: run the 17-technique suite against
several diverse real-world sites **in parallel** and produce an HTML comparison report.
Stress-test the system against varied server behavior (tech stacks, WAFs, CDNs, quirks)
instead of only ever validating against one target.

## Why it exists (the core rationale)

Testing one target proves the pipeline *runs*. Testing ten proves a technique is *actually
correct* rather than coincidentally working: a technique returning empty/errors on **every**
site is a bug; on **one of ten** it's probably just that site having nothing there. The
**technique-health matrix** on the index page exists specifically to make that distinction
visible at a glance.

## Key design decisions (and why)

- **Two target categories with a safety gate.** `test_target` (7 sites built/blessed for
  security testing — testfire.net, testphp.vulnweb, zero.webappsecurity, Google
  firing-range/xss-game, httpbin, example.com) run the full active suite;
  `real_company_passive` (3: Salesforce, Wikipedia, GitHub) are included only for
  tech-stack diversity and are pinned `force_passive=True` — no authorization to actively
  probe them, so only passive mode runs (exactly one HTTP request each). *Why:* diversity
  without ever actively hitting an unauthorized target. **Rule:** never add a real
  unauthorized target without `force_passive=True` or real authorization.
- **Separate output dir `recon_output/`** (repo root, gitignored, sibling to `Output/`)
  rather than reusing `Output/<host>/recon/`. *Why:* benchmark artifacts are a different
  concern from normal single-target runs; keep the normal path untouched.
- **Thread-based parallelism with a per-site hard timeout.** One hung site can't stall the
  batch. Caveat baked into the design: Python can't forcibly kill a running thread, so on
  timeout the harness stops *waiting* and moves on — the underlying recon call may finish
  later and still write its normal `Output/` files. Documented at
  `runner.py::_run_recon_with_timeout`.
- **Pre-flight reachability check** — one short GET before the full suite, so a dead target
  fails fast instead of via 17 individual timeouts.
- **Partial-result resilience** — results stream via `as_completed()`, each site wrapped in
  a broad `try/except`; one site crashing doesn't lose the other nine, and killing the run
  mid-way leaves completed reports on disk.
- **Not part of `pytest`.** It hits real networks and takes minutes. *Why:*
  `tests/test_recon_web.py` must stay fast and network-free; this is a standalone script to
  run manually (or as a separate CI job).
- **Calls `run_web_recon()` positionally with 4 args** — this constrained coherence Fix G:
  the new `http_timeout` parameter was appended 5th precisely so this call stays unaffected.

## Follow-ups (deliberately not built this pass)

- True `asyncio` concurrency instead of stacking `ThreadPoolExecutor`s three deep.
- A nightly CI regression job over just the 7 `test_target` sites.
- Per-target rate-limit/backoff on mid-run 429s.
- Diffing two benchmark runs over time (`run_summary.json` already carries what's needed).
