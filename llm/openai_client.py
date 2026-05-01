## openai_client.py
from __future__ import annotations
import json
import logging
import os
from typing import Any, Dict, List, Optional
from uuid import uuid4

from openai import OpenAI

from .interface import LLMClient, LLMResponse, ToolCall

logger = logging.getLogger(__name__)


class OpenAIClient(LLMClient):
    """OpenAI GPT implementation. Also works for vLLM, Ollama, Together, etc."""

    def __init__(
        self,
        model: str = "gpt-4o",
        api_key: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        base_url: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.0,
    ):
        self._model = model
        self._max_tokens = max_tokens
        self._temperature = temperature

        resolved_key = api_key or os.environ.get(api_key_env)
        if not resolved_key:
            raise ValueError(
                f"OpenAI API key not found. Set {api_key_env} environment variable "
                f"or pass api_key parameter."
            )

        kwargs: Dict[str, Any] = {"api_key": resolved_key}
        if base_url:
            kwargs["base_url"] = base_url

        self._client = OpenAI(**kwargs)

        logger.info("OpenAIClient initialized: model=%s, base_url=%s",
                     self._model, base_url or "default")

    @property
    def provider_name(self) -> str:
        return "openai"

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
        # Convert messages to OpenAI format
        oai_messages = self._convert_messages(messages, system)

        kwargs: Dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens or self._max_tokens,
            "messages": oai_messages,
        }

        if self._temperature >= 0:
            kwargs["temperature"] = self._temperature

        if tools:
            kwargs["tools"] = self._convert_tools(tools)

        response = self._client.chat.completions.create(**kwargs)

        return self._parse_response(response)

    def _convert_messages(
        self,
        messages: List[Dict[str, Any]],
        system: str = "",
    ) -> List[Dict[str, Any]]:
        """Convert from Anthropic-style messages to OpenAI format."""
        oai_messages: List[Dict[str, Any]] = []

        if system:
            oai_messages.append({
                "role": "system",
                "content": system,
            })

        for msg in messages:
            role = msg["role"]
            content = msg["content"]

            if role == "user":
                if isinstance(content, str):
                    oai_messages.append({"role": "user", "content": content})
                elif isinstance(content, list):
                    # Mixed content: tool results + text
                    # Extract tool results and text separately
                    tool_results = []
                    text_parts = []

                    for item in content:
                        if isinstance(item, dict):
                            if item.get("type") == "tool_result":
                                tool_results.append({
                                    "role": "tool",
                                    "tool_call_id": item.get("tool_use_id", ""),
                                    "content": item.get("content", ""),
                                })
                            elif item.get("type") == "text":
                                text_parts.append(item.get("text", ""))
                        elif isinstance(item, str):
                            text_parts.append(item)

                    # Add tool results first
                    oai_messages.extend(tool_results)

                    # Then add text as user message
                    if text_parts:
                        oai_messages.append({
                            "role": "user",
                            "content": "\n".join(text_parts),
                        })

            elif role == "assistant":
                if isinstance(content, str):
                    oai_messages.append({"role": "assistant", "content": content})
                elif isinstance(content, list):
                    # Anthropic-style content blocks
                    text_parts = []
                    tool_calls = []

                    for block in content:
                        if hasattr(block, "text"):
                            text_parts.append(block.text)
                        elif hasattr(block, "type") and block.type == "tool_use":
                            tool_calls.append({
                                "id": block.id,
                                "type": "function",
                                "function": {
                                    "name": block.name,
                                    "arguments": json.dumps(block.input or {}),
                                },
                            })
                        elif isinstance(block, dict):
                            if block.get("type") == "text":
                                text_parts.append(block.get("text", ""))
                            elif block.get("type") == "tool_use":
                                tool_calls.append({
                                    "id": block.get("id", str(uuid4())),
                                    "type": "function",
                                    "function": {
                                        "name": block.get("name", ""),
                                        "arguments": json.dumps(block.get("input", {})),
                                    },
                                })

                    assistant_msg: Dict[str, Any] = {
                        "role": "assistant",
                        "content": "\n".join(text_parts) if text_parts else None,
                    }
                    if tool_calls:
                        assistant_msg["tool_calls"] = tool_calls

                    oai_messages.append(assistant_msg)
                else:
                    # Raw response object from previous call
                    oai_messages.append({"role": "assistant", "content": str(content)})

        return oai_messages

    def _convert_tools(self, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Convert from Anthropic tool format to OpenAI function format."""
        oai_tools = []
        for tool in tools:
            oai_tools.append({
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("input_schema", {
                        "type": "object",
                        "properties": {},
                    }),
                },
            })
        return oai_tools

    def _parse_response(self, response: Any) -> LLMResponse:
        choice = response.choices[0]
        message = choice.message

        text_blocks: List[str] = []
        tool_calls: List[ToolCall] = []

        if message.content:
            text_blocks.append(message.content)

        if message.tool_calls:
            for tc in message.tool_calls:
                try:
                    args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    args = {"raw": tc.function.arguments}

                tool_calls.append(ToolCall(
                    id=tc.id,
                    name=tc.function.name,
                    arguments=args,
                ))

        is_done = choice.finish_reason == "stop"

        usage = None
        if response.usage:
            usage = {
                "input_tokens": response.usage.prompt_tokens,
                "output_tokens": response.usage.completion_tokens,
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
        # OpenAI uses "tool" role for results
        return {
            "type": "tool_result",
            "tool_use_id": tool_call_id,
            "content": content,
            "is_error": is_error,
        }

    def format_assistant_message(self, response: LLMResponse) -> Dict[str, Any]:
        """Store in Anthropic-compatible format. Conversion happens in chat()."""
        raw = response.raw
        choice = raw.choices[0]
        message = choice.message

        # Build content blocks similar to Anthropic format
        content: List[Dict[str, Any]] = []

        if message.content:
            content.append({"type": "text", "text": message.content})

        if message.tool_calls:
            for tc in message.tool_calls:
                try:
                    args = json.loads(tc.function.arguments)
                except json.JSONDecodeError:
                    args = {"raw": tc.function.arguments}
                content.append({
                    "type": "tool_use",
                    "id": tc.id,
                    "name": tc.function.name,
                    "input": args,
                })

        return {
            "role": "assistant",
            "content": content,
        }

    def format_tool_results_message(
        self,
        tool_results: List[Dict[str, Any]],
        continuation_text: str = "",
    ) -> Dict[str, Any]:
        # Same format as Anthropic — conversion happens in _convert_messages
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