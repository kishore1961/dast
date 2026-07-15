"""End-to-end orchestrator: active ZAP scan + alerts -> alert-tagged surfaces ->
memory-driven agentic MCP attack.

Chains the front half of the ZAP pipeline (attack-surface extraction, active
scan, alert tagging) in front of main_attack.py's agentic loop, so the MCP
tool-picking agent runs with ZAP alerts folded into its episodic/procedural/
semantic memory (see memory/manager.py _seed_semantic_from_surface and
scan/surfaces.py load_real_surfaces).

Reuses existing building blocks — no scanning/agent logic is duplicated here:
  STEP 0a  attack_surface.extract_all_attack_surfaces  (spider + passive + Playwright)
  STEP 0b  zap.zap_scanner.ZAPScanner.run              (spider -> active scan -> alerts.json)
  STEP 1   zap.tagger.run_tagger                       (alerts -> per-surface `alerts`, attack_info_1.json)
  STEP 2   main_attack.run_from_extraction             (agentic MCP loop + memory, per surface)

Deliberately stops after tagging: it does NOT run zap.analyzer.analyze (forms-only)
or zap.searcher.enrich_all (Qdrant) — those belong to the separate main.py report
pipeline. Cookies are skipped for v1 (its MCP server is broken); see the plan.

Usage:
  TARGET_URL=http://testfire.net/  python run_e2e.py
  python run_e2e.py --types forms,params --limit-per-type 3
  python run_e2e.py --skip-zap        # reuse existing alerts/surfaces, just run the agent
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

# ZAP-half building blocks (same ones zap/zap_final.py uses for STEP 0a/0b/1)
from attack_surface import extract_all_attack_surfaces
from zap.zap_scanner import ZAPScanner
from zap.tagger import run_tagger
from zap.cache import ZapScanCache, cache_key

# Agentic-half bootstrap (mirrors main_attack.main())
from config.loader import load_config, load_skills
from llm.factory import create_llm_client
from main_attack import run_from_extraction

# v1 surface types: cookies excluded (its MCP server imports a non-existent module).
E2E_SURFACE_TYPES = ["forms", "params", "endpoint"]


def _output_dir(target_url: str) -> Path:
    hostname = urlparse(target_url).netloc
    if not hostname:
        raise ValueError(f"[!] Could not extract hostname from TARGET_URL: {target_url}")
    return Path(__file__).parent / "Output" / hostname


def _load_json(path: Path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_json(path: Path, data) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def run_zap_fronthalf(target_url: str, skip_zap: bool = False,
                      force_rescan: bool = False,
                      cache_max_age_hours: Optional[float] = None) -> Path:
    """STEP 0a/0b/1: extract surfaces, active-scan for alerts, tag alerts onto
    surfaces. Writes attack_info_1.json and returns the output dir. Each step is
    skipped if its output already exists (delete the file to re-run).

    STEP 0b consults the file-based ZAP cache (zap/cache.py, keyed by hostname):
    a cache hit reuses the stored alerts and skips the active scan; a miss runs
    the scan and populates the cache. `force_rescan` ignores the cache (and
    refreshes it); `cache_max_age_hours` treats older entries as misses."""
    output_dir = _output_dir(target_url)
    output_dir.mkdir(parents=True, exist_ok=True)

    attack_surfaces_file = output_dir / "attack_surface.json"
    alerts_file = output_dir / "alerts.json"
    tagged_file = output_dir / "attack_info_1.json"
    cache = ZapScanCache()

    # ── STEP 0a: Attack surface extraction ────────────────────────
    print("\n" + "=" * 60 + "\nSTEP 0a: Attack Surface Extraction\n" + "=" * 60)
    if attack_surfaces_file.exists():
        print(f"[*] {attack_surfaces_file.name} exists — skipping extraction (delete to re-run).")
    elif skip_zap:
        raise FileNotFoundError(f"[!] --skip-zap set but {attack_surfaces_file} is missing.")
    else:
        print("[*] Running attack surface extractor...")
        asyncio.run(extract_all_attack_surfaces(target_url))
        print("[+] Extraction complete.")

    # ── STEP 0b: ZAP active scan (file-cached by hostname) ────────
    print("\n" + "=" * 60 + "\nSTEP 0b: ZAP Active Scan\n" + "=" * 60)
    key = cache_key(target_url)
    if alerts_file.exists() and not force_rescan:
        print(f"[*] {alerts_file.name} exists in Output/ — skipping scan (delete to re-run).")
    elif skip_zap:
        if not alerts_file.exists():
            cached = cache.get_alerts(target_url, max_age_hours=cache_max_age_hours)
            if cached is None:
                raise FileNotFoundError(
                    f"[!] --skip-zap set but no alerts for '{key}' (Output/ or cache).")
            print(f"[*] --skip-zap: restoring {len(cached)} alerts from cache '{key}'.")
            _save_json(alerts_file, {"alerts": cached})
    else:
        cached = None if force_rescan else cache.get_alerts(target_url, max_age_hours=cache_max_age_hours)
        if cached is not None:
            print(f"[*] ZAP cache HIT for '{key}' ({len(cached)} alerts) — skipping active scan.")
            print(f"    (use --force-rescan to scan again)")
            _save_json(alerts_file, {"alerts": cached})
        else:
            reason = "forced" if force_rescan else f"cache MISS for '{key}'"
            print(f"[*] {reason} — running ZAP active scanner...")
            if not ZAPScanner(target_url).run():
                raise RuntimeError("[!] ZAP scanner failed. Check ZAP is running and target is reachable.")
            scanned = _load_json(alerts_file).get("alerts", [])
            cache.put(target_url, scanned, meta={"source": "run_e2e.py ZAPScanner"})
            print(f"[+] ZAP scan complete — cached {len(scanned)} alerts for '{key}'.")

    # ── STEP 1: Tag alerts onto attack surfaces ───────────────────
    print("\n" + "=" * 60 + "\nSTEP 1: Tagging Alerts to Attack Surfaces\n" + "=" * 60)
    alerts_data = _load_json(alerts_file)
    attack_surfaces_data = _load_json(attack_surfaces_file)
    tagged_data = run_tagger(alerts_data, attack_surfaces_data)
    _save_json(tagged_file, tagged_data)
    print(f"[+] Saved tagged surfaces: {tagged_file}")

    return output_dir


async def run_agentic_half(surface_types, limit_per_type: int) -> None:
    """STEP 2: bootstrap config/LLM/skills and run the memory-driven agentic MCP
    loop over the (now alert-tagged) surfaces via main_attack.run_from_extraction."""
    config_path = Path("config.yaml") if Path("config.yaml").exists() else None
    config = load_config(config_path)
    system_prompt, tool_skills = load_skills(config.skills_path)
    llm_client = create_llm_client(config_path=config.llm_config_path)

    print("\n" + "=" * 60 + "\nSTEP 2: Agentic MCP Attack (memory-driven)\n" + "=" * 60)
    print(f"  LLM: {llm_client.provider_name}/{llm_client.model_name}")

    await run_from_extraction(
        config,
        system_prompt,
        tool_skills,
        llm_client,
        surface_types=surface_types,
        limit_per_type=limit_per_type,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="End-to-end: ZAP active scan + alerts -> memory-driven agentic MCP attack")
    parser.add_argument("--types", type=str, default=None,
                        help="Comma-separated surface types (default: forms,params,endpoint)")
    parser.add_argument("--limit-per-type", type=int, default=2,
                        help="Max surfaces to attack per type (default: 2)")
    parser.add_argument("--skip-zap", action="store_true",
                        help="Reuse existing extraction/alerts; only re-tag and run the agent")
    parser.add_argument("--force-rescan", action="store_true",
                        help="Ignore the ZAP cache and run a fresh active scan (refreshes the cache)")
    parser.add_argument("--cache-max-age-hours", type=float, default=None,
                        help="Treat cached ZAP results older than this many hours as a miss")
    args = parser.parse_args()

    load_dotenv(override=True)
    target_url = os.environ.get("TARGET_URL", "")
    if not target_url:
        raise ValueError("[!] TARGET_URL is not set (env or .env).")

    surface_types = args.types.split(",") if args.types else E2E_SURFACE_TYPES

    print("=" * 60 + f"\nEnd-to-End DAST Pipeline\n  Target: {target_url}\n" + "=" * 60)

    run_zap_fronthalf(target_url, skip_zap=args.skip_zap,
                      force_rescan=args.force_rescan,
                      cache_max_age_hours=args.cache_max_age_hours)
    asyncio.run(run_agentic_half(surface_types, args.limit_per_type))

    print("\n[+] End-to-end run complete.")


if __name__ == "__main__":
    main()
