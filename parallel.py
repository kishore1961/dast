## paralle.py

from __future__ import annotations
import asyncio
import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from config.loader import load_config, load_skills, load_targets
from llm.factory import create_llm_client
from scan.runner import ParallelRunner
from scan.layout import target_folder_from_url


logger = logging.getLogger("parallel_scan")

# Default values
DEFAULT_MAX_CONCURRENT = 5
DEFAULT_PROMPT = ""
DEFAULT_SURFACE_TYPES = "params,forms,endpoints"


def setup_logging(level: str) -> None:
    """Configure logging with file and console handlers."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        handlers=[
            logging.FileHandler("parallel.log"),
            logging.StreamHandler(),
        ],
    )


def sanitize_url_to_folder(url: str) -> str:
    """
    Convert target URL into Output folder name.

    https://dast.cf.adapid.link/  →  dast.cf.adapid.link
    http://example.com:8080/path  →  example.com
    """
    return target_folder_from_url(url, default="default")


def get_env_config() -> dict:
    """Load configuration from environment variables."""
    load_dotenv()

    max_concurrent_str = os.getenv("MAX_CONCURRENT", str(DEFAULT_MAX_CONCURRENT))
    try:
        max_concurrent = int(max_concurrent_str)
    except ValueError:
        logger.warning(
            "Invalid MAX_CONCURRENT value '%s', using default: %d",
            max_concurrent_str,
            DEFAULT_MAX_CONCURRENT,
        )
        max_concurrent = DEFAULT_MAX_CONCURRENT

    prompt = os.getenv("SCAN_PROMPT", DEFAULT_PROMPT)
    target_url = os.getenv("TARGET_URL", "")

    surface_types_str = os.getenv("SURFACE_TYPES", DEFAULT_SURFACE_TYPES)
    surface_types = [s.strip() for s in surface_types_str.split(",") if s.strip()]

    return {
        "max_concurrent": max_concurrent,
        "prompt": prompt,
        "target_url": target_url,
        "surface_types": surface_types,
    }


def discover_surface_files(
    base_dir: Path,
    whitelist: list[str],
) -> list[tuple[str, Path]]:
    """
    Auto-discover .json files in the attack_surface directory,
    filter by the whitelist, and preserve whitelist order.
    """
    if not base_dir.exists():
        logger.warning("Attack surface directory not found: %s", base_dir)
        return []

    available = {f.stem: f for f in base_dir.glob("*.json")}
    logger.info("Discovered surface files: %s", list(available.keys()))

    matched: list[tuple[str, Path]] = []
    for surface_type in whitelist:
        if surface_type in available:
            matched.append((surface_type, available[surface_type]))
        else:
            logger.warning(
                "Surface type '%s' not found in %s — skipping",
                surface_type,
                base_dir,
            )

    return matched


async def main() -> None:
    """Main entry point for sequential, multi-surface parallel scanning."""
    env_config = get_env_config()
    max_concurrent = env_config["max_concurrent"]
    prompt = env_config["prompt"]
    target_url = env_config["target_url"]
    surface_types = env_config["surface_types"]

    # --- Validations --------------------------------------------------------
    if not target_url:
        print("  ❌ TARGET_URL not set in .env")
        sys.exit(1)

    # Sanitize URL to folder name
    folder_name = sanitize_url_to_folder(target_url)
    attack_surface_dir = Path("Output") / folder_name / "attack_surface"

    logger.info("TARGET_URL: %s → folder: %s", target_url, folder_name)

    surface_files = discover_surface_files(attack_surface_dir, surface_types)

    if not surface_files:
        print(f"  ❌ No matching surface files found in: {attack_surface_dir}")
        print(f"     Whitelist from .env: {surface_types}")
        sys.exit(1)

    # --- Config & LLM -------------------------------------------------------
    config_path = Path("config.yaml") if Path("config.yaml").exists() else None
    config = load_config(config_path)

    setup_logging(config.observability.log_level)

    system_prompt, tool_skills = load_skills(config.skills_path)

    if prompt:
        system_prompt = prompt
        logger.info("Using prompt from environment variable")

    llm_client = create_llm_client(config_path=config.llm_config_path)

    # --- Banner -------------------------------------------------------------
    print("\n" + "=" * 60)
    print("  DAST Agent — Parallel Security Testing")
    print("=" * 60)
    print(f"  LLM:             {llm_client.provider_name}/{llm_client.model_name}")
    print(f"  Target URL:      {target_url}")
    print(f"  Output folder:   {folder_name}")
    print(f"  Surface types:   {[s for s, _ in surface_files]}")
    print(f"  Max concurrent:  {max_concurrent}")
    if prompt:
        display = f"{prompt[:50]}..." if len(prompt) > 50 else prompt
        print(f"  Custom prompt:   {display}")
    print()

    # --- Sequential loop over surface types ---------------------------------
    all_results: list[dict] = []

    try:
        for surface_type, targets_path in surface_files:
            print("\n" + "-" * 60)
            print(f"  🔎 Surface: {surface_type}")
            print(f"     File:    {targets_path}")
            print("-" * 60)

            targets = load_targets(targets_path)

            # ⭐ SIMPLE FIX: Override surface_type to match .env
            targets.surface_type = surface_type

            if not targets.targets:
                print(f"  ⚠️  No targets in {targets_path} — skipping")
                continue

            print(f"     Targets loaded: {len(targets.targets)}")

            runner = ParallelRunner(config, system_prompt, tool_skills, llm_client)
            runner.load_targets(targets)

            results = await runner.run_all(max_concurrent=max_concurrent)

            for r in results:
                r["surface_type"] = surface_type

            all_results.extend(results)

            completed = sum(1 for r in results if r.get("status") == "completed")
            failed = sum(1 for r in results if r.get("status") == "failed")
            findings = sum(len(r.get("findings", [])) for r in results)
            print(
                f"     ✅ {completed} completed  |  "
                f"❌ {failed} failed  |  "
                f"🔍 {findings} findings"
            )

        # --- Final summary --------------------------------------------------
        print("\n" + "=" * 60)
        print("  Final Scan Summary")
        print("=" * 60)

        if all_results:
            total_completed = sum(
                1 for r in all_results if r.get("status") == "completed"
            )
            total_failed = sum(
                1 for r in all_results if r.get("status") == "failed"
            )
            total_findings = sum(
                len(r.get("findings", [])) for r in all_results
            )

            print(f"  Surfaces scanned:  {len(surface_files)}")
            print(f"  ✅ Completed:      {total_completed}")
            print(f"  ❌ Failed:         {total_failed}")
            print(f"  🔍 Total findings: {total_findings}")

            print("\n  Per-surface breakdown:")
            for surface_type, _ in surface_files:
                sr = [
                    r for r in all_results
                    if r.get("surface_type") == surface_type
                ]
                if sr:
                    sf = sum(len(r.get("findings", [])) for r in sr)
                    print(f"    • {surface_type}: {len(sr)} targets, {sf} findings")
        else:
            print("  No results collected.")

    except KeyboardInterrupt:
        print("\n\n  ⚠️  Scan interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.exception("Parallel scan failed: %s", e)
        print(f"\n  ❌ Scan failed: {e}")
        sys.exit(1)

    print("\nDone!")

if __name__ == "__main__":
    asyncio.run(main())

