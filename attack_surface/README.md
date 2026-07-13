# attack_surface/

The attack-surface discovery package used by the working `main.py` pipeline
(`from attack_surface import extract_all_attack_surfaces`), step "STEP 0a".

## Files

- **`orchestration.py`** — top-level coordination: `run_extraction(target, categories=None)`
  runs extractors and populates the shared surface cache, `generate_summary()` builds a
  counts-by-category summary, and `extract_all_attack_surfaces(target, categories=None)`
  (the async function `main.py` calls) runs extraction and writes the combined result to
  `Output/<hostname>/attack_surface.json`. **This file was reconstructed** — as committed
  it was an exact byte-for-byte duplicate of `extractors_owasp.py` (confirmed via
  `diff`), so none of these three functions actually existed anywhere in the repo,
  meaning `main.py` could never have run. See "Resolved: broken/missing orchestration"
  below. **Update: default scope narrowed to `CORE_CATEGORIES`** — see
  "Scoped extraction" below.
- **`discovery.py`** — crawling/discovery logic (finding pages, forms, links to visit).
- **`extractors_original.py`, `extractors_owasp.py`, `extractors_derived.py`** —
  extractor implementations, likely representing different extraction strategies/
  iterations (OWASP-pattern-based matching vs. original/derived logic — exact
  boundaries between these three were not fully traced in this audit; worth clarifying
  before any refactor).
- **`_zap.py`** — uses a ZAP client object for spidering as part of discovery (so this
  package also has a ZAP dependency, separate from `zap/zap_scanner.py`'s own scan).
- **`_config.py`, `_helpers.py`, `_patterns.py`, `_storage.py`** — internal support
  modules (config, shared helpers, regex/pattern definitions, output storage).
- **`cli.py`** — a CLI entry point for running discovery standalone.

Extraction covers forms, query/body parameters, cookies, and endpoints; output is
written to `Output/<hostname>/attack_surface.json` by the caller (`main.py`).

## Resolved: name collision with top-level `attack_surface.py`

A separate, top-level file `attack_surface.py` (1576 lines) also exists at the repo
root, sharing its name with this package. **Confirmed dead code**: `import attack_surface`
always resolves to this package directory (verified directly — Python prefers a regular
package over a same-named `.py` module in the same directory), and `grep` found no other
file in the repo that imports the top-level module. This package's `__init__.py` also
exposes a strict superset of the top-level module's extractors, so it is the more
complete implementation. The top-level `attack_surface.py` was left in place rather than
deleted (destructive/irreversible action, out of scope without explicit user sign-off)
but should be considered safe to remove in a future cleanup pass.

## Resolved: broken/missing orchestration (critical — blocked `main.py` entirely)

Two bugs, found only once dependencies were actually installed and the package was
actually imported (not caught by code reading alone):

1. `__init__.py` imported `extract_xml_xxe_candidates`, `extract_graphql_schema`, and 8
   other functions from `.extractors_gap` — **`attack_surface/extractors_gap.py` never
   existed in this repo, in the current tree or in git history.** `import attack_surface`
   raised `ModuleNotFoundError` unconditionally. Fixed by removing the import block;
   `grep` confirmed none of those 10 "Gap-Fillers" functions were referenced anywhere
   else in the package (`orchestration.py`, `cli.py`), so they were dead/aspirational
   references, not logic silently lost.
2. `orchestration.py` — which defines `run_extraction`, `generate_summary`, and
   `extract_all_attack_surfaces` (imported by `__init__.py` and called by `main.py`) —
   was an exact byte-for-byte duplicate of `extractors_owasp.py` (`diff` showed only a
   header-comment/trailing-newline difference). None of those three functions existed
   anywhere in the codebase, so `main.py`'s very first step could never have run.
   Rewrote `orchestration.py` from scratch to call the ~30 extractor functions that
   *do* already exist (`extractors_original.py`, `extractors_owasp.py`,
   `extractors_derived.py`) and assemble their output into the combined
   `Output/<hostname>/attack_surface.json` file `main.py`/`zap.tagger.run_tagger()`
   expect, plus the existing per-surface `Output/<hostname>/attack_surface/*.json` cache
   files via `_storage._save_surfaces_cache()`. This is orchestration/glue code only —
   every individual extractor it calls already existed and was unmodified.

## Scoped extraction: `CORE_CATEGORIES`

`run_extraction()`/`extract_all_attack_surfaces()` now default to just 4 categories —
`forms`, `get_parameters`, `cookies`, `post_endpoints` (`orchestration.CORE_CATEGORIES`)
— instead of the full ~30-extractor battery. These 4 are exactly the surface types
`main_attack.py`/`config_agent.py`'s `SURFACE_TYPE_TOOLS` can actually test today (see
`server/README.md`), so extracting the other ~26 by default was pure wasted work with
nothing downstream to consume it. Pass `categories="all"` to `run_extraction()`/
`extract_all_attack_surfaces()` to run the full battery again (e.g. once more surface
types get real tool support) — the full-battery code path (`_run_full_extraction()`)
is unchanged, just no longer the default. `main.py` gets this new default automatically
since it doesn't pass `categories` itself.

Confirmed via a real run against testfire.net: scoped extraction took ~25s (down from
several minutes for the full battery) and produced clean data (6 forms, 11 params,
2 cookies, 117 post_endpoints) that `main_attack.py --auto` then consumed directly (see
`scan/surfaces.py` and `agent/README.md`).
