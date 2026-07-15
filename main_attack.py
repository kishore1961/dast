## main_Attack.py

from __future__ import annotations
import argparse
import os
import asyncio
import logging
from pathlib import Path
from typing import Dict, List
from urllib.parse import urlparse

from dotenv import load_dotenv

from config.loader import load_config, load_skills
from config.schema import AppConfig, MemoryConfig
from llm.factory import create_llm_client
from llm.interface import LLMClient
from observability.events import EventEmitter, FileBackend, ConsoleBackend
from observability.tracer import Tracer
from observability.collector import MetricsCollector
from memory.manager import MemoryManager
from state.session import Session
from tools.registry import ToolRegistry
from tools.executor import ToolExecutor
from server.manager import MCPServerManager
from agent.loop import AgentLoop
from agent.prompts import PromptBuilder
from scan.layout import build_run_id, target_folder_from_url, update_latest_pointer, utc_now_iso, write_json_atomic
from scan.surfaces import load_real_surfaces

# Surface types real extraction + testing currently cover. Matches
# attack_surface/orchestration.py's CORE_CATEGORIES and config_agent.py's
# SURFACE_TYPE_TOOLS keys — expand alongside those as more categories are added.
CORE_SURFACE_TYPES = ["cookies", "endpoint", "forms", "params"]
DEFAULT_AUTOMATED_PROMPT = "Perform a security scan of this attack surface and report any findings."


logger = logging.getLogger("tool_pick")

DATA_DIR = Path(__file__).parent / "data"


def setup_logging(level: str) -> None:
    """Configure logging with file and console handlers."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        handlers=[
            logging.FileHandler("agent.log"),
            logging.StreamHandler(),
        ],
    )


def create_observability(config: AppConfig, output_dir: Path | None = None):
    """Create observability components (emitter, tracer, metrics)."""
    backends = []
    obs = config.observability
    obs_dir = output_dir or obs.storage_dir
    obs_dir.mkdir(parents=True, exist_ok=True)

    if "file" in obs.backends:
        backends.append(FileBackend(obs_dir))
    if "console" in obs.backends:
        backends.append(ConsoleBackend())

    emitter = EventEmitter(backends)
    tracer = Tracer(emitter, enabled=obs.trace_enabled)
    metrics = MetricsCollector(enabled=obs.metrics_enabled)
    return emitter, tracer, metrics


async def run_interactive(
    config: AppConfig,
    system_prompt: str,
    tool_skills: Dict,
    llm_client: LLMClient,
) -> None:
    """Run interactive mode - user selects surface type manually."""
    valid_types = list(config.surface_type_tools.keys())
    print(f"  Surface types: {valid_types}\n")

    while True:
        surface_type = input("Surface type (or 'quit'): ").strip().lower()

        if surface_type in ("exit", "quit", "q"):
            break
        if not surface_type:
            continue
        if surface_type not in config.surface_type_tools:
            print(f"  ❌ Unknown type. Valid: {valid_types}")
            continue

        surface = config.default_surfaces.get(surface_type)
        if not surface:
            print(f"  ❌ No default surface for '{surface_type}'")
            continue

        await run_single_scan(
            config,
            surface,
            surface_type,
            system_prompt,
            tool_skills,
            llm_client,
        )


async def run_single_scan(
    config: AppConfig,
    attack_surface: Dict,
    surface_type: str,
    system_prompt: str,
    tool_skills: Dict,
    llm_client: LLMClient,
    scan_label: str = "",
    automated: bool = False,
    automated_prompt: str = DEFAULT_AUTOMATED_PROMPT,
) -> None:
    """Execute a single security scan against a target."""
    url_from_env = os.environ.get("TARGET_URL", "default")

    # Unified with main.py's Output/<hostname>/ convention (was a separate
    # outputs/<slug>/single/ tree with a different slug scheme — e.g.
    # "http-testfire.net" vs main.py's "testfire.net" — before this fix).
    target_slug = target_folder_from_url(url_from_env, default="default")
    mode_root = Path(__file__).parent / "Output" / target_slug / "agentic" / "single"
    run_id = build_run_id("single", scan_label or surface_type)
    scan_dir = mode_root / run_id
    scan_dir.mkdir(parents=True, exist_ok=True)

    observability_dir = scan_dir / "observability"
    memory_config = MemoryConfig(
        storage_dir=scan_dir / "memory",
        working_memory_max_tokens=config.memory.working_memory_max_tokens,
        consolidation_enabled=config.memory.consolidation_enabled,
    )

    emitter, tracer, metrics = create_observability(config, output_dir=observability_dir)
    trace_ctx = tracer.new_trace()

    memory = MemoryManager(
        memory_config,
        emitter,
        debug_dir=scan_dir / "debug",
        iterations_dir=scan_dir / "iterations",
    )

    session = Session(
        attack_surface=attack_surface,
        surface_type=surface_type,
        scan_config=config.scan,
        memory=memory,
        emitter=emitter,
        trace_ctx=trace_ctx,
        debug_dir=scan_dir / "debug",
        scan_label=scan_label or f"scan_{trace_ctx.trace_id[:8]}",
    )

    await memory.initialize(
        session_id=session.id,
        target=session.environment.get_target(),
        surface_type=surface_type,
        base_data_dir=DATA_DIR,
        attack_surface=session.environment.to_tool_input(),
        scan_label=session.scan_label,
    )

    run_manifest = {
        "run_id": run_id,
        "mode": "single",
        "status": "running",
        "target": session.environment.get_target(),
        "target_slug": target_slug,
        "surface_type": surface_type,
        "scan_label": session.scan_label,
        "started_at": utc_now_iso(),
        "paths": {
            "run_dir": str(scan_dir),
            "memory_dir": str(scan_dir / "memory"),
            "iterations_dir": str(scan_dir / "iterations"),
            "debug_dir": str(scan_dir / "debug"),
            "observability_dir": str(observability_dir),
            "report": str(scan_dir / "report.json"),
        },
    }
    write_json_atomic(scan_dir / "run.json", run_manifest)
    update_latest_pointer(mode_root, {
        "run_id": run_id,
        "mode": "single",
        "path": str(scan_dir),
        "updated_at": utc_now_iso(),
    })

    registry = ToolRegistry()
    server_manager = MCPServerManager(registry, tool_skills)

    allowed_servers = config.surface_type_tools.get(surface_type, [])
    server_configs = {
        name: config.servers[name]
        for name in allowed_servers
        if name in config.servers
    }

    connected = await server_manager.connect_servers(server_configs, allowed_servers)
    if not connected:
        run_manifest["status"] = "failed"
        run_manifest["completed_at"] = utc_now_iso()
        run_manifest["error"] = "No servers connected"
        write_json_atomic(scan_dir / "run.json", run_manifest)
        print("  ❌ No servers connected.")
        await server_manager.close()
        return

    await memory.refresh_working_memory(
        target=session.environment.get_target(),
        surface_type=surface_type,
        allowed_skill_ids=registry.get_registered_skill_ids(),
        tech_stack=session.environment.discovered.technology_stack,
    )

    print(f"  Connected  : {connected}")
    print(f"  Output Dir : {scan_dir}")

    executor = ToolExecutor(
        server_manager=server_manager,
        registry=registry,
        emitter=emitter,
        tracer=tracer,
        metrics=metrics,
        timeout=config.agent.tool_timeout,
    )

    prompt_builder = PromptBuilder(system_prompt, registry)

    agent = AgentLoop(
        session=session,
        executor=executor,
        prompt_builder=prompt_builder,
        registry=registry,
        emitter=emitter,
        tracer=tracer,
        metrics=metrics,
        agent_config=config.agent,
        llm_client=llm_client,
    )

    try:
        if automated:
            await agent.run_automated(automated_prompt)
        else:
            await agent.run_interactive()
    except Exception as e:
        logger.exception("Agent failed: %s", e)
        await session.fail(str(e))
    finally:
        await emitter.close()
        await server_manager.close()

    report = session.to_report()
    run_manifest["status"] = report["status"]
    run_manifest["completed_at"] = utc_now_iso()
    run_manifest["iterations"] = report["iterations"]
    run_manifest["tools_used"] = report["tools_used"]
    run_manifest["findings_count"] = len(report["findings"])
    run_manifest["memory_health"] = report.get("memory_health", {})
    write_json_atomic(scan_dir / "run.json", run_manifest)
    write_json_atomic(scan_dir / "report.json", report)

    print(f"\n  📁 Scan output: {scan_dir}")


async def run_from_extraction(
    config: AppConfig,
    system_prompt: str,
    tool_skills: Dict,
    llm_client: LLMClient,
    surface_types: List[str] = None,
    limit_per_type: int = 2,
    automated_prompt: str = DEFAULT_AUTOMATED_PROMPT,
) -> None:
    """Non-interactive mode: test real extracted attack surfaces (from
    attack_surface/orchestration.py's output, via main.py) instead of
    config_agent.py's hardcoded DEFAULT_SURFACES fixture.

    For each surface_type, loads Output/<hostname>/attack_surface/<file>.json
    (scan/surfaces.py) and runs an automated AgentLoop scan (no interactive
    input()) against up to `limit_per_type` real surfaces of that type. Falls
    back to config.default_surfaces for a type if no extraction file exists
    for it yet.
    """
    surface_types = surface_types or CORE_SURFACE_TYPES

    load_dotenv(override=True)
    target_url = os.environ.get("TARGET_URL", "")
    hostname = urlparse(target_url).netloc if target_url else ""
    output_dir = Path(__file__).parent / "Output" / hostname if hostname else None

    print(f"  Target     : {target_url or '(TARGET_URL not set)'}")
    print(f"  Extraction : {output_dir if output_dir and output_dir.exists() else '(none found — using DEFAULT_SURFACES fallback)'}")

    for surface_type in surface_types:
        if surface_type not in config.surface_type_tools:
            print(f"\n  ⚠ Skipping unknown surface type '{surface_type}' (not in surface_type_tools)")
            continue

        real_surfaces = (
            load_real_surfaces(output_dir, surface_type, target_url)
            if output_dir else []
        )

        if real_surfaces:
            surfaces = real_surfaces[:limit_per_type]
            source = "extracted"
        else:
            default = config.default_surfaces.get(surface_type)
            surfaces = [default] if default else []
            source = "DEFAULT_SURFACES fallback"

        if not surfaces:
            print(f"\n  ⚠ No surfaces available for '{surface_type}' — skipping")
            continue

        print(f"\n{'='*60}\n  Surface type: {surface_type} ({source}, {len(surfaces)} surface(s))\n{'='*60}")

        for i, surface in enumerate(surfaces):
            await run_single_scan(
                config,
                surface,
                surface_type,
                system_prompt,
                tool_skills,
                llm_client,
                scan_label=f"{surface_type}_{i}",
                automated=True,
                automated_prompt=automated_prompt,
            )


async def main() -> None:
    """Entry point. `--auto` runs non-interactively against real extracted
    surfaces (cookies/endpoint/forms/params); default is the interactive REPL
    against config_agent.py's hardcoded DEFAULT_SURFACES."""
    parser = argparse.ArgumentParser(description="DAST agentic tool-picking scanner")
    parser.add_argument("--auto", action="store_true",
                         help="Non-interactive: test real extracted surfaces instead of hardcoded defaults")
    parser.add_argument("--limit-per-type", type=int, default=2,
                         help="Max surfaces to test per type in --auto mode (default: 2)")
    parser.add_argument("--types", type=str, default=None,
                         help="Comma-separated surface types for --auto mode (default: cookies,endpoint,forms,params)")
    args = parser.parse_args()

    # Bug found in this session's first live run: .env was never loaded before
    # create_llm_client(), so AWS_SESSION_TOKEN/API keys were never in os.environ
    # and BedrockClient() raised "Bedrock API key not found" even with a valid .env.
    load_dotenv(override=True)

    config_path = Path("config.yaml") if Path("config.yaml").exists() else None
    config = load_config(config_path)

    setup_logging(config.observability.log_level)

    system_prompt, tool_skills = load_skills(config.skills_path)

    llm_client = create_llm_client(config_path=config.llm_config_path)

    print("\n" + "=" * 60)
    print("  DAST Agent — " + ("Automated Security Testing" if args.auto else "Interactive Security Testing"))
    print("=" * 60)
    print(f"  LLM: {llm_client.provider_name}/{llm_client.model_name}")

    if args.auto:
        types = args.types.split(",") if args.types else None
        await run_from_extraction(config, system_prompt, tool_skills, llm_client,
                                   surface_types=types, limit_per_type=args.limit_per_type)
    else:
        await run_interactive(config, system_prompt, tool_skills, llm_client)

    print("\nBye!")


if __name__ == "__main__":
    asyncio.run(main())