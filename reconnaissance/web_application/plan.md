# Plan — `web_application/` (design record)

> `plan.md` = the plan we built from (goals, decisions, **why**, deferred work).
> `README.md` = what exists and how to run it. ← [README.md](README.md) ·
> master plan: [../plan.md](../plan.md)

This was the **first** recon domain built, so it also set the template every later domain
copied (technique contract, orchestrator base, output convention).

## Goal

Map the **web attack surface** of each live host: URLs, hidden paths, params, APIs, tech
stack, auth shape, WAF. Turn "port 443 is open" into "there's a `/actuator`, a `/graphql`,
and an OAuth login."

## Key design decisions (and why)

- **Breadth layer *above* `attack_surface/`, not a replacement.** `attack_surface/`
  already does *deep* per-host extraction (forms/params/cookies/JS). Web recon does the
  *fast, wide* pass that decides **where to point** `attack_surface/`. *Why:* avoid
  duplicating the deep extractor; overlapping techniques (crawl, fingerprint, JS-mine)
  stay lightweight here and defer depth to that package.
- **17 techniques, dependency-ordered.** Consolidated from a longer raw list; each is a
  module declaring `DEPENDS_ON` so the orchestrator topo-sorts (e.g. `crawler` feeds
  `param_discovery`/`js_recon`/`api_discovery`; `tech_fingerprint` feeds `cms_enum`) and
  runs independent techniques concurrently. *Why:* correctness (a technique gets its
  inputs) + speed (parallel within a layer).
- **Hybrid tool-optional, pure-Python floor.** Every technique runs with zero installs
  (`requests`/`bs4`/`httpx`-lib/`playwright`); external tools (`httpx`-PD, `katana`,
  `ffuf`, `wpscan`, …) strengthen results automatically. *Why:* portability first, power
  when available. (See the `httpx` name-collision note in `tools.md` §2 — the Python lib
  CLI vs ProjectDiscovery's prober.)
- **`--only-passive` = exactly one HTTP request total.** A web app can't be fingerprinted
  without loading it once, so "passive" here means the single baseline homepage GET
  (`http_probe`) plus analysis of *that one response* — nothing more. `tech_fingerprint`
  runs but skips its favicon fetch and tool calls; `wellknown` (3 extra requests) is
  skipped entirely. *Why:* an honest, verifiable passive mode (`request_count == 1`).
- **`ScopeGuard` is enforced here** (unlike dns/certs). *Why:* crawling, vhost-fuzzing,
  and redirects can genuinely drift to an unintended host — fail-closed before each active
  request.
- **`request_count` telemetry** as a real `ReconResult` field (in `to_dict()`, printed by
  the CLI). *Why:* "how gentle was this run" must be measurable, not guessed.
- **`--http-timeout` threaded per-call** into `run_web_recon(..., http_timeout=)`, never
  mutating the `_config` global. *Why:* `recon.py` and `bench/` call `run_web_recon()`
  many times per process; a global mutation would cross-contaminate their timeouts.

## Architecture

`orchestrator.py` (`run_web_recon()`: discover → topo-sort → concurrent) · `context.py`
(`WebReconContext`: one shared HTTP session + cross-technique state + scope guard) ·
`techniques/` (17 modules, #1–17) · shared infra (`_config/_helpers/_storage/models`,
`tools/`) one level up in `reconnaissance/`.

## Scope boundaries (deliberately not done here)

- Deep per-host extraction — that's `attack_surface/`.
- Historical-URL passive sourcing (Wayback) — that's `content_discovery/`.
- Multi-site benchmarking — that's [../bench/](../bench/plan.md).
