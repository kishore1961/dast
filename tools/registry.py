
## tools/registry.py
from __future__ import annotations
import logging
from typing import Any, Dict, List, Optional

from .contracts import ToolManifest

logger = logging.getLogger(__name__)


class ToolRegistry:
    """Catalog of all available tools with metadata."""

    def __init__(self):
        self._manifests: Dict[str, ToolManifest] = {}
        self._claude_tools: List[Dict[str, Any]] = []
        self._tool_to_skill: Dict[str, str] = {}  # NEW: tool_name → skill_id

    def register(
        self,
        name: str,
        server: str,
        description: str,
        tool_skills: Dict[str, Any] | None = None,
    ) -> None:
        skill = tool_skills or {}
        manifest = ToolManifest(
            name=name,
            server=server,
            description=description,
            skill_class=skill.get("class"),
            skill_order=skill.get("order"),
            surface_types=skill.get("surface_types", []),
            use_when=skill.get("use_when"),
        )
        self._manifests[name] = manifest

        # NEW: Map tool to procedural skill
        skill_id = skill.get("skill_id")
        if skill_id:
            self._tool_to_skill[name] = skill_id
            logger.debug("Mapped tool %s → skill %s", name, skill_id)

        claude_def = {
            "name": name,
            "description": self._build_tool_description(
                server=server,
                description=description,
                manifest=manifest,
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "reason": {
                        "type": "string",
                        "description": "Why this tool is being selected given current state",
                    }
                },
                "required": ["reason"],
            },
        }
        self._claude_tools.append(claude_def)
        logger.debug("Registered tool: %s from %s", name, server)

    def get_skill_for_tool(self, tool_name: str) -> Optional[str]:
        """Get the procedural skill ID linked to a tool."""
        return self._tool_to_skill.get(tool_name)

    def get_manifest(self, name: str) -> Optional[ToolManifest]:
        return self._manifests.get(name)

    def get_all_manifests(self) -> List[ToolManifest]:
        return list(self._manifests.values())

    def get_claude_tools(self) -> List[Dict[str, Any]]:
        return list(self._claude_tools)

    def get_tool_names(self) -> List[str]:
        return list(self._manifests.keys())

    def get_registered_skill_ids(self) -> set[str]:
        return set(self._tool_to_skill.values())

    def _build_tool_description(
        self,
        server: str,
        description: str,
        manifest: ToolManifest,
    ) -> str:
        parts = [f"[{server}] {description}"]
        meta = []
        if manifest.surface_types:
            meta.append(f"Surface types: {', '.join(manifest.surface_types)}")
        if manifest.skill_class:
            meta.append(f"Class: {manifest.skill_class}")
        if manifest.use_when:
            meta.append(f"Use when: {manifest.use_when}")
        if meta:
            parts.append(" | ".join(meta))
        return "\n".join(parts)

    def format_available_tools(
        self,
        exclude: set[str] | None = None,
    ) -> str:
        exclude = exclude or set()
        lines = []
        for name, manifest in self._manifests.items():
            if name in exclude:
                continue
            line = f"  - {name}: {manifest.description}"
            parts = []
            if manifest.surface_types:
                parts.append(f"Surface types: {', '.join(manifest.surface_types)}")
            if manifest.skill_class:
                parts.append(f"Class: {manifest.skill_class}")
            if manifest.skill_order is not None:
                parts.append(f"Order: {manifest.skill_order}")
            if manifest.use_when:
                parts.append(f"Use when: {manifest.use_when}")
            if parts:
                line += f"\n    [{' | '.join(parts)}]"
            lines.append(line)
        return "\n".join(lines) if lines else "No tools available."

    def count(self) -> int:
        return len(self._manifests)
