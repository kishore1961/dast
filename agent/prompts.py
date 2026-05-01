## prompts.py

from __future__ import annotations
import json
from typing import Any, Dict, List, Optional

from state.session import Session
from tools.registry import ToolRegistry
from tools.contracts import ToolResult


class PromptBuilder:
    """Constructs all prompts sent to Claude."""

    def __init__(self, system_prompt: str, registry: ToolRegistry):
        self._system_prompt = system_prompt
        self._registry = registry

    def get_system_prompt(self) -> str:
        return self._system_prompt

    def build_user_message(self, user_input: str, session: Session) -> str:
        state_summary = session.get_state_summary(self._registry.count())
        used = list(session.used_tools)
        memory_context = session.memory.get_working_context()
        available_tools_text = self._registry.format_available_tools(exclude=session.used_tools)

        parts = [
            f"USER INPUT: {user_input}",
            state_summary,
            f"SURFACE TYPE: {session.surface_type}",
        ]

        if memory_context and memory_context != "No memory context available.":
            parts.append(f"MEMORY CONTEXT:\n{memory_context}")

        parts.append(f"AVAILABLE TOOLS (not yet used):\n{available_tools_text}")

        if used:
            parts.append(f"ALREADY USED (DO NOT pick again): {used}")

        parts.append(
            "\nRespond to the user's input. "
            "ONLY use tools if the user is explicitly requesting a security scan/test. "
            "The current surface type is authoritative: choose only from the tools shown for that surface, "
            "and use each tool's surface metadata and use_when guidance when deciding. "
            "Otherwise respond with text only."
        )

        return "\n\n".join(parts)

    def build_continuation_context(self, session: Session) -> str:
        state_summary = session.get_state_summary(self._registry.count())
        used = list(session.used_tools)
        memory_context = session.memory.get_working_context()
        available_tools_text = self._registry.format_available_tools(
            exclude=session.used_tools
        )

        return f"""{state_summary}

            SURFACE TYPE:
            {session.surface_type}

            MEMORY CONTEXT:
            {memory_context}

            AVAILABLE TOOLS (not yet used):
            {available_tools_text}

            ALREADY USED (DO NOT pick again): {used}

            Analyze the results so far. The current surface type is authoritative, so stay within the tools shown for that surface.
            Continue testing if justified, or provide your findings."""

    def format_tool_result(self, result: ToolResult) -> str:
        return result.to_prompt_text()