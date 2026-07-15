
## state/session.py
from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from uuid import uuid4

from config.schema import ScanConfig
from memory.manager import MemoryManager
from observability.events import EventEmitter, EventType
from observability.tracer import TraceContext
from .environment import Environment

logger = logging.getLogger(__name__)


class SessionStatus(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Session:
    """Represents a single scan session."""

    def __init__(
        self,
        attack_surface: Dict[str, Any],
        surface_type: str,
        scan_config: ScanConfig,
        memory: MemoryManager,
        emitter: EventEmitter,
        trace_ctx: TraceContext,
        debug_dir: Path | None = None,
        scan_label: str = "",
    ):
        self.id = str(uuid4())
        self.created_at = datetime.now(timezone.utc)
        self.status = SessionStatus.CREATED

        self.surface_type = surface_type
        self.scan_config = scan_config
        self.environment = Environment(attack_surface, surface_type)
        self.memory = memory
        self.emitter = emitter
        self.trace = trace_ctx
        self.scan_label = scan_label or self.id

        self.iteration = 0
        self.used_tools: Set[str] = set()
        self.tool_history: List[str] = []
        self.decision_log: List[Dict[str, Any]] = []

        self.debug_dir = debug_dir or Path("debug") / self.id[:8]
        self.debug_dir.mkdir(parents=True, exist_ok=True)
        self.run_dir = self.debug_dir.parent
        self.memory_health: Dict[str, Any] = {}

    async def start(self) -> None:
        self.status = SessionStatus.RUNNING
        await self.emitter.emit(EventType.SESSION_CREATED, {
                                                            "session_id": self.id,
                                                            "target": self.environment.get_target(),
                                                            "surface_type": self.surface_type,
                                                            "label": self.scan_label,
                                                        })

        self.environment.save_debug(self.debug_dir / "env_000_initial.json")

        logger.info("Session %s started: target=%s, label=%s",
                     self.id[:8], self.environment.get_target(), self.scan_label)

    def mark_tool_used(self, tool_name: str) -> None:
        self.used_tools.add(tool_name)
        self.tool_history.append(tool_name)

    def is_tool_used(self, tool_name: str) -> bool:
        return tool_name in self.used_tools

    def get_available_tools(self, all_tools: List[Dict]) -> List[Dict]:
        excluded = self.used_tools | set(self.scan_config.excluded_tools)
        return [t for t in all_tools if t["name"] not in excluded]

    def log_decision(self, tool_name: str, server: str, reason: str) -> None:
        decision = {
            "iteration": self.iteration,
            "tool": tool_name,
            "server": server,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.decision_log.append(decision)

        path = self.debug_dir / f"decision_{self.iteration:03d}_{tool_name}.json"
        try:
            with open(path, "w") as f:
                json.dump(decision, f, indent=2)
        except OSError as e:
            logger.warning("Failed to write decision debug file %s: %s", path, e)

    def get_state_summary(self, total_tools: int) -> str:
        env = self.environment
        display = env.get_display_fields()

        # Build a readable surface description from whatever fields exist
        if display:
            surface_lines = "\n".join(
                f"  {k}: {v}" for k, v in display.items()
            )
        else:
            surface_lines = "  (no surface details)"

        # Only show method/params if they exist
        method_line = f"Method: {env.initial.method}" if env.initial.method else ""
        params_line = f"Params: {env.initial.params}" if env.initial.params else ""

        return f"""
    === CURRENT STATE ===
    Session: {self.id[:8]}
    Label: {self.scan_label}
    Iteration: {self.iteration}
    Tools Used: {list(self.used_tools) if self.used_tools else 'None'}
    Tools Remaining: {total_tools - len(self.used_tools)}

    Target:
    URL: {env.get_target()}
    {method_line}
    {params_line}
    Surface Data:
    {surface_lines}
    WAF: {env.discovered.detected_waf or 'Unknown'}
    Tech: {env.discovered.technology_stack or 'Unknown'}
    === END STATE ==="""

    async def complete(self) -> None:
        self.status = SessionStatus.COMPLETED

        # Final persist (no consolidation — updates happened in real-time)
        await self.memory.persist_all()
        self.memory_health = await self.memory.get_memory_health()

        # Save final debug snapshots
        await self.memory.save_debug_snapshot(
            "final",
            target=self.environment.get_target(),
            surface_type=self.surface_type,
            iteration=self.iteration,
        )
        self.environment.save_debug(self.debug_dir / "env_final.json")

        await self.emitter.emit(EventType.SCAN_COMPLETED, {
            "session_id": self.id,
            "label": self.scan_label,
            "iterations": self.iteration,
            "tools_used": self.tool_history,
            "findings_count": len(self.memory.get_findings()),
        })
        logger.info("Session %s (%s) completed: %d iterations, %d findings",
                     self.id[:8], self.scan_label,
                     self.iteration, len(self.memory.get_findings()))

    async def fail(self, error: str) -> None:
        self.status = SessionStatus.FAILED
        await self.emitter.emit(EventType.SCAN_FAILED, {
            "session_id": self.id,
            "label": self.scan_label,
            "error": error,
        })
        try:
            await self.memory.persist_all()
            self.memory_health = await self.memory.get_memory_health()
            await self.memory.save_debug_snapshot(
                "failed",
                target=self.environment.get_target(),
                surface_type=self.surface_type,
                iteration=self.iteration,
            )
        except Exception as e:
            logger.error("Failed to persist memory on failure: %s", e)

    def to_report(self) -> Dict[str, Any]:
        return {
            "session_id": self.id,
            "label": self.scan_label,
            "created_at": self.created_at.isoformat(),
            "status": self.status.value,
            "surface_type": self.surface_type,
            "target": self.environment.get_target(),
            "iterations": self.iteration,
            "tools_used": self.tool_history,
            "findings": [f.model_dump(mode="json") for f in self.memory.get_findings()],
            "decisions": self.decision_log,
            "environment": self.environment.get_summary(),
            "run_dir": str(self.run_dir),
            "debug_dir": str(self.debug_dir),
            "memory_health": self.memory_health,
        }

