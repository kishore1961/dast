## interface.py
"""
Provider-agnostic LLM interface.

All concrete clients (Anthropic, OpenAI, Bedrock) implement `LLMClient` and
speak the same Anthropic-style message/tool vocabulary so the agent loop
(`agent/loop.py`) and runners never depend on a specific provider.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ToolCall:
    """A single tool/function call requested by the model."""

    id: str
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)

    def get_reason(self) -> str:
        """Best-effort human-readable reason the model gave for this call.

        Tools in this project conventionally include a ``reason`` argument.
        Falls back to an empty string when absent.
        """
        if isinstance(self.arguments, dict):
            return str(self.arguments.get("reason", ""))
        return ""


@dataclass
class LLMResponse:
    """Normalized response returned by every provider's ``chat()``."""

    text_blocks: List[str] = field(default_factory=list)
    tool_calls: List[ToolCall] = field(default_factory=list)
    is_done: bool = False
    raw: Any = None
    usage: Optional[Dict[str, int]] = None

    @property
    def has_tool_calls(self) -> bool:
        return bool(self.tool_calls)


class LLMClient(ABC):
    """Abstract base class for all LLM providers."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        ...

    @property
    @abstractmethod
    def model_name(self) -> str:
        ...

    @abstractmethod
    def chat(
        self,
        messages: List[Dict[str, Any]],
        system: str = "",
        tools: List[Dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send a conversation turn and return a normalized response."""
        ...

    @abstractmethod
    def format_tool_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool = False,
    ) -> Dict[str, Any]:
        """Build a single tool-result block (Anthropic-style)."""
        ...

    @abstractmethod
    def format_assistant_message(self, response: LLMResponse) -> Dict[str, Any]:
        """Build the assistant message to append to history."""
        ...

    @abstractmethod
    def format_tool_results_message(
        self,
        tool_results: List[Dict[str, Any]],
        continuation_text: str = "",
    ) -> Dict[str, Any]:
        """Wrap tool results (+ optional text) into a user message."""
        ...
