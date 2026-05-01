from __future__ import annotations
import logging
import os
from typing import Any, Dict, List, Optional

from anthropic import Anthropic

from .interface import LLMClient, LLMResponse, ToolCall

logger = logging.getLogger(__name__)


class AnthropicClient(LLMClient):
    """Anthropic Claude implementation."""

    def __init__(
        self,
        model: str = "claude-3-5-haiku-20241022",
        api_key: str | None = None,
        api_key_env: str = "ANTHROPIC_API_KEY",
        base_url: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.0,
    ):
        self._model = model
        self._max_tokens = max_tokens
        self._temperature = temperature

        # Resolve API key
        resolved_key = api_key or os.environ.get(api_key_env)
        if not resolved_key:
            raise ValueError(
                f"Anthropic API key not found. Set {api_key_env} environment variable "
                f"or pass api_key parameter."
            )

        kwargs: Dict[str, Any] = {"api_key": resolved_key}
        if base_url:
            kwargs["base_url"] = base_url

        self._client = Anthropic(**kwargs)

        logger.info("AnthropicClient initialized: model=%s", self._model)

    @property
    def provider_name(self) -> str:
        return "anthropic"

    @property
    def model_name(self) -> str:
        return self._model

    def chat(
        self,
        messages: List[Dict[str, Any]],
        system: str = "",
        tools: List[Dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        kwargs: Dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens or self._max_tokens,
            "messages": messages,
        }

        if system:
            kwargs["system"] = system

        if tools:
            kwargs["tools"] = tools

        if self._temperature > 0:
            kwargs["temperature"] = self._temperature

        response = self._client.messages.create(**kwargs)

        return self._parse_response(response)

    def _parse_response(self, response: Any) -> LLMResponse:
        text_blocks: List[str] = []
        tool_calls: List[ToolCall] = []

        for block in response.content:
            if hasattr(block, "text") and block.text:
                text_blocks.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(ToolCall(
                    id=block.id,
                    name=block.name,
                    arguments=block.input or {},
                ))

        is_done = response.stop_reason == "end_turn"

        usage = None
        if hasattr(response, "usage") and response.usage:
            usage = {
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
            }

        return LLMResponse(
            text_blocks=text_blocks,
            tool_calls=tool_calls,
            is_done=is_done,
            raw=response,
            usage=usage,
        )

    def format_tool_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool = False,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "type": "tool_result",
            "tool_use_id": tool_call_id,
            "content": content,
        }
        if is_error:
            result["is_error"] = True
        return result

    def format_assistant_message(self, response: LLMResponse) -> Dict[str, Any]:
        """Anthropic needs the raw content blocks."""
        return {
            "role": "assistant",
            "content": response.raw.content,
        }

    def format_tool_results_message(
        self,
        tool_results: List[Dict[str, Any]],
        continuation_text: str = "",
    ) -> Dict[str, Any]:
        content = list(tool_results)
        if continuation_text:
            content.append({
                "type": "text",
                "text": continuation_text,
            })
        return {
            "role": "user",
            "content": content,
        }