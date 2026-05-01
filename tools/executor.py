
## tools/executor.py
from __future__ import annotations
import json
import logging
import time
import asyncio
from typing import Any, Dict, Optional

from core.exceptions import ToolError
from observability.events import EventEmitter, EventType
from observability.tracer import Tracer
from observability.collector import MetricsCollector
from memory.manager import MemoryManager
from memory.models import SemanticEntry, SemanticCategory
from state.session import Session
from .contracts import ToolResult
from .registry import ToolRegistry

logger = logging.getLogger(__name__)


class ToolExecutor:
    """Executes tools with validation, timing, error handling, and observability."""

    def __init__(
        self,
        server_manager: Any,
        registry: ToolRegistry,
        emitter: EventEmitter,
        tracer: Tracer,
        metrics: MetricsCollector,
        timeout: int = 120,
    ):
        self._servers = server_manager
        self._registry = registry
        self._emitter = emitter
        self._tracer = tracer
        self._metrics = metrics
        self._timeout = timeout

    async def execute(
        self,
        tool_name: str,
        reason: str,
        session: Session,
    ) -> ToolResult:
        manifest = self._registry.get_manifest(tool_name)
        if not manifest:
            raise ToolError(f"Unknown tool: {tool_name}", tool_name=tool_name)

        server_name = self._servers.get_server_for_tool(tool_name)

        await self._emitter.emit(EventType.TOOL_SELECTED, {
            "tool": tool_name,
            "server": server_name,
            "reason": reason,
            "summary": f"{tool_name}: {reason[:100]}",
        })

        session.log_decision(tool_name, server_name, reason)

        attack_surface_json = json.dumps(session.environment.to_tool_input())
        arguments = {
            "attack_surface_json": attack_surface_json,
            "reason": reason,
        }

        async with self._tracer.span(f"tool:{tool_name}"):
            start = time.monotonic()
            await self._emitter.emit(EventType.TOOL_STARTED, {
                "tool": tool_name,
                "server": server_name,
                "summary": tool_name,
            })

            try:
                raw_data = await asyncio.wait_for(
                    self._servers.call_tool(tool_name, arguments),
                    timeout=self._timeout,
                )
                duration_ms = (time.monotonic() - start) * 1000

                result = ToolResult(
                    tool_name=tool_name,
                    server_name=server_name,
                    success=True,
                    env_updates=raw_data.get("env", {}),
                    memory_updates=raw_data.get("memory", {}),
                    response=raw_data.get("response", {}),
                    stdout=raw_data.get("stdout", ""),
                    duration_ms=duration_ms,
                )

                # Get target for fact storage
                target = session.environment.get_target()

                # 1. Update environment (existing)
                session.environment.apply_tool_output(result.env_updates, tool_name)
                session.environment.save_debug(
                    session.debug_dir / f"env_{session.iteration:03d}_{tool_name}.json"
                )

                # 2. Mark tool as used (existing)
                session.mark_tool_used(tool_name)

                # 3. Record episodic entry (existing)
                await session.memory.record_tool_execution(
                    tool_name=tool_name,
                    server_name=server_name,
                    reason=reason,
                    input_data={"attack_surface": "..."},
                    output_data=raw_data,
                    duration_ms=duration_ms,
                    success=True,
                    target=target,
                    surface_type=session.surface_type,
                )

                # 4. Process memory updates (findings, notes) (existing)
                await session.memory.process_tool_memory_output(
                    tool_name=tool_name,
                    raw_memory=result.memory_updates,
                    target=target,
                    surface_type=session.surface_type,
                )

                # 5. NEW: Update semantic memory from env_updates
                await self._update_semantic_from_env(
                    session.memory,
                    result.env_updates,
                    target,
                    tool_name,
                    session.id,
                    session.scan_label,
                )

                # 6. NEW: Update procedural memory (skill effectiveness)
                await self._update_procedural_skill(
                    session.memory,
                    tool_name,
                    success=True,
                )

                # 7. NEW: Refresh working memory so next prompt has updated facts
                await session.memory.refresh_working_memory(
                    target=target,
                    surface_type=session.surface_type,
                    allowed_skill_ids=self._registry.get_registered_skill_ids(),
                    tech_stack=session.environment.discovered.technology_stack,
                )
                await session.memory.save_debug_snapshot(
                    f"iteration_{session.iteration:03d}_{tool_name}",
                    target=target,
                    surface_type=session.surface_type,
                    iteration=session.iteration,
                )

                # Metrics
                self._metrics.increment("tools.executed")
                self._metrics.observe("tools.duration_ms", duration_ms)
                self._metrics.increment(f"tools.{tool_name}.success")

                await self._emitter.emit(EventType.TOOL_COMPLETED, {
                    "tool": tool_name,
                    "duration_ms": round(duration_ms, 2),
                    "success": True,
                    "summary": f"{tool_name} completed in {duration_ms:.0f}ms",
                })

                logger.info("Tool %s completed in %.0fms", tool_name, duration_ms)
                return result

            except asyncio.TimeoutError:
                duration_ms = (time.monotonic() - start) * 1000
                error_msg = f"Timeout after {self._timeout}s"

                session.mark_tool_used(tool_name)
                self._metrics.increment("tools.timeout")
                self._metrics.increment(f"tools.{tool_name}.failure")

                await session.memory.record_tool_execution(
                    tool_name=tool_name,
                    server_name=server_name,
                    reason=reason,
                    input_data=None,
                    output_data=None,
                    duration_ms=duration_ms,
                    success=False,
                    error=error_msg,
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                )

                # NEW: Update procedural skill (failure)
                await self._update_procedural_skill(
                    session.memory,
                    tool_name,
                    success=False,
                )

                # NEW: Refresh working memory
                await session.memory.refresh_working_memory(
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                    allowed_skill_ids=self._registry.get_registered_skill_ids(),
                    tech_stack=session.environment.discovered.technology_stack,
                )
                await session.memory.save_debug_snapshot(
                    f"iteration_{session.iteration:03d}_{tool_name}_timeout",
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                    iteration=session.iteration,
                )

                await self._emitter.emit(EventType.TOOL_FAILED, {
                    "tool": tool_name, "error": error_msg,
                    "summary": f"{tool_name} timed out",
                })

                logger.error("Tool %s timed out after %ds", tool_name, self._timeout)
                return ToolResult(
                    tool_name=tool_name, server_name=server_name,
                    success=False, duration_ms=duration_ms, error=error_msg,
                )

            except Exception as e:
                duration_ms = (time.monotonic() - start) * 1000
                error_msg = str(e)

                session.mark_tool_used(tool_name)
                self._metrics.increment("tools.error")
                self._metrics.increment(f"tools.{tool_name}.failure")

                await session.memory.record_tool_execution(
                    tool_name=tool_name,
                    server_name=server_name,
                    reason=reason,
                    input_data=None,
                    output_data=None,
                    duration_ms=duration_ms,
                    success=False,
                    error=error_msg,
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                )

                # NEW: Update procedural skill (failure)
                await self._update_procedural_skill(
                    session.memory,
                    tool_name,
                    success=False,
                )

                # NEW: Refresh working memory
                await session.memory.refresh_working_memory(
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                    allowed_skill_ids=self._registry.get_registered_skill_ids(),
                    tech_stack=session.environment.discovered.technology_stack,
                )
                await session.memory.save_debug_snapshot(
                    f"iteration_{session.iteration:03d}_{tool_name}_error",
                    target=session.environment.get_target(),
                    surface_type=session.surface_type,
                    iteration=session.iteration,
                )

                await self._emitter.emit(EventType.TOOL_FAILED, {
                    "tool": tool_name, "error": error_msg,
                    "summary": f"{tool_name} failed: {error_msg[:100]}",
                })

                logger.error("Tool %s failed: %s", tool_name, e)
                return ToolResult(
                    tool_name=tool_name, server_name=server_name,
                    success=False, duration_ms=duration_ms, error=error_msg,
                )

    async def _update_semantic_from_env(
        self,
        memory: MemoryManager,
        env_updates: Dict[str, Any],
        target: str,
        tool_name: str,
        session_id: str,
        scan_label: str | None,
    ) -> None:
        """Upsert env_updates as semantic facts about the target."""
        if not env_updates:
            return

        # Map known env keys to semantic categories
        category_map = {
            "detected_waf": SemanticCategory.WAF_SIGNATURE,
            "waf_confidence": SemanticCategory.WAF_SIGNATURE,
            "server_fingerprint": SemanticCategory.TECHNOLOGY,
            "technology_stack": SemanticCategory.TECHNOLOGY,
            "reflection_points": SemanticCategory.RESPONSE_PATTERN,
            "injection_points": SemanticCategory.VULNERABILITY,
        }

        for key, value in env_updates.items():
            if value is None:
                continue

            category = category_map.get(key, SemanticCategory.TARGET_INFO)

            await memory.semantic.upsert(SemanticEntry(
                category=category,
                target=target,
                key=key,
                value=value,
                confidence=0.8,
                evidence=[f"Detected by {tool_name}"],
                source_session=session_id,
                scan_label=scan_label,
            ))

            logger.debug("Semantic upsert: [%s] %s = %s", target, key, value)

    async def _update_procedural_skill(
        self,
        memory: MemoryManager,
        tool_name: str,
        success: bool,
    ) -> None:
        """Update procedural skill effectiveness based on tool outcome."""
        skill_id = self._registry.get_skill_for_tool(tool_name)
        if not skill_id:
            logger.debug("No skill linked to tool %s", tool_name)
            return

        await memory.procedural.record_outcome(skill_id, success)
        logger.debug("Procedural update: skill %s, success=%s", skill_id, success)
