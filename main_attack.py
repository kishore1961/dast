## main_Attack.py

from __future__ import annotations
import os
import asyncio
import logging
from pathlib import Path
from typing import Dict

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
from servers.manager import MCPServerManager
from agent.loop import AgentLoop
from agent.prompts import PromptBuilder
from scan.layout import build_run_id, slugify, update_latest_pointer, utc_now_iso, write_json_atomic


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
) -> None:
    """Execute a single security scan against a target."""
    url_from_env = os.environ.get("TARGET_URL", "default")

    target_slug = slugify(url_from_env, default="default")
    mode_root = Path("outputs") / target_slug / "single"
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


async def main() -> None:
    """Main entry point for interactive mode."""
    config_path = Path("config.yaml") if Path("config.yaml").exists() else None
    config = load_config(config_path)

    setup_logging(config.observability.log_level)

    system_prompt, tool_skills = load_skills(config.skills_path)

    llm_client = create_llm_client(config_path=config.llm_config_path)

    print("\n" + "=" * 60)
    print("  DAST Agent — Interactive Security Testing")
    print("=" * 60)
    print(f"  LLM: {llm_client.provider_name}/{llm_client.model_name}")

    await run_interactive(config, system_prompt, tool_skills, llm_client)

    print("\nBye!")


if __name__ == "__main__":
    asyncio.run(main())