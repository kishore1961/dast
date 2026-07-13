## bedrock.py
"""
AWS Bedrock (Llama) implementation of the provider-agnostic LLMClient.

Uses the Bedrock **Converse** API, which supports multi-turn messages, system
prompts, and tool use — so it maps cleanly onto the same Anthropic-style
vocabulary the rest of the codebase speaks.

Authentication: the credential in .env is an Amazon Bedrock API key (a bearer
token, prefix "ABSK..."). boto3 reads it from AWS_BEARER_TOKEN_BEDROCK. For
convenience we also accept it under AWS_SESSION_TOKEN (where this project
historically stored it) and promote it automatically.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

import boto3

from .interface import LLMClient, LLMResponse, ToolCall

logger = logging.getLogger(__name__)

# Friendly aliases → Bedrock inference-profile IDs. A full model/profile ID
# passed straight through is also accepted.
MODEL_ALIASES = {
    "llama3-3-70b": "us.meta.llama3-3-70b-instruct-v1:0",
    "llama3-1-70b": "us.meta.llama3-1-70b-instruct-v1:0",
}

DEFAULT_MODEL = "us.meta.llama3-3-70b-instruct-v1:0"
DEFAULT_REGION = "us-east-1"


def _ensure_bearer_token() -> Optional[str]:
    """Promote an ABSK Bedrock API key to AWS_BEARER_TOKEN_BEDROCK for boto3."""
    token = os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("AWS_SESSION_TOKEN", "")
    if token and token.startswith("ABSK"):
        os.environ["AWS_BEARER_TOKEN_BEDROCK"] = token
        # Prevent boto3 from treating the bearer token as a SigV4 session token.
        os.environ.pop("AWS_SESSION_TOKEN", None)
        return token
    return os.getenv("AWS_BEARER_TOKEN_BEDROCK") or None


class BedrockClient(LLMClient):
    """AWS Bedrock Llama implementation (Converse API)."""

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        region: str | None = None,
        max_tokens: int = 2048,
        temperature: float = 0.0,
    ):
        self._model = MODEL_ALIASES.get(model, model)
        self._region = region or os.getenv("BEDROCK_REGION", DEFAULT_REGION)
        self._max_tokens = max_tokens
        self._temperature = temperature

        token = _ensure_bearer_token()
        if not token:
            raise ValueError(
                "Bedrock API key not found. Set AWS_BEARER_TOKEN_BEDROCK (or "
                "AWS_SESSION_TOKEN with an ABSK... key) in the environment/.env."
            )

        self._client = boto3.client("bedrock-runtime", region_name=self._region)

        logger.info(
            "BedrockClient initialized: model=%s, region=%s", self._model, self._region
        )

    @property
    def provider_name(self) -> str:
        return "bedrock"

    @property
    def model_name(self) -> str:
        return self._model

    # ── Chat ──────────────────────────────────────────────────────────────
    def chat(
        self,
        messages: List[Dict[str, Any]],
        system: str = "",
        tools: List[Dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        kwargs: Dict[str, Any] = {
            "modelId": self._model,
            "messages": self._convert_messages(messages),
            "inferenceConfig": {
                "maxTokens": max_tokens or self._max_tokens,
                "temperature": self._temperature,
            },
        }

        if system:
            kwargs["system"] = [{"text": system}]

        if tools:
            kwargs["toolConfig"] = {"tools": self._convert_tools(tools)}

        response = self._client.converse(**kwargs)
        return self._parse_response(response)

    # ── Anthropic-style → Bedrock Converse conversion ─────────────────────
    def _convert_messages(
        self, messages: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        converted: List[Dict[str, Any]] = []

        for msg in messages:
            role = msg.get("role")
            content = msg.get("content")

            tool_result_blocks: List[Dict[str, Any]] = []
            other_blocks: List[Dict[str, Any]] = []

            if isinstance(content, str):
                if content:
                    other_blocks.append({"text": content})
            elif isinstance(content, list):
                for item in content:
                    if not isinstance(item, dict):
                        text = str(item)
                        if text:
                            other_blocks.append({"text": text})
                        continue

                    itype = item.get("type")
                    if itype == "text":
                        text = item.get("text", "")
                        if text:
                            other_blocks.append({"text": text})
                    elif itype == "tool_use":
                        other_blocks.append({
                            "toolUse": {
                                "toolUseId": item.get("id", ""),
                                "name": item.get("name", ""),
                                "input": item.get("input", {}) or {},
                            }
                        })
                    elif itype == "tool_result":
                        tr: Dict[str, Any] = {
                            "toolResult": {
                                "toolUseId": item.get("tool_use_id", ""),
                                "content": [{"text": str(item.get("content", ""))}],
                            }
                        }
                        if item.get("is_error"):
                            tr["toolResult"]["status"] = "error"
                        tool_result_blocks.append(tr)

            # Bedrock rejects a turn that mixes toolResult blocks with any other
            # block type. When both are present (the agent loop appends
            # continuation text alongside tool results), fold that text into the
            # last tool result's content so the turn stays valid.
            if tool_result_blocks:
                if other_blocks:
                    extra_text = "\n".join(
                        b["text"] for b in other_blocks if "text" in b
                    )
                    if extra_text:
                        tool_result_blocks[-1]["toolResult"]["content"].append(
                            {"text": extra_text}
                        )
                converted.append({"role": role, "content": tool_result_blocks})
            elif other_blocks:
                converted.append({"role": role, "content": other_blocks})

        return converted

    def _convert_tools(self, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        bedrock_tools: List[Dict[str, Any]] = []
        for tool in tools:
            bedrock_tools.append({
                "toolSpec": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "inputSchema": {
                        "json": tool.get(
                            "input_schema",
                            {"type": "object", "properties": {}},
                        )
                    },
                }
            })
        return bedrock_tools

    def _parse_response(self, response: Any) -> LLMResponse:
        text_blocks: List[str] = []
        tool_calls: List[ToolCall] = []

        message = response.get("output", {}).get("message", {})
        for block in message.get("content", []):
            if "text" in block and block["text"]:
                text_blocks.append(block["text"])
            elif "toolUse" in block:
                tu = block["toolUse"]
                tool_calls.append(ToolCall(
                    id=tu.get("toolUseId", ""),
                    name=tu.get("name", ""),
                    arguments=tu.get("input", {}) or {},
                ))

        # Converse stop reasons: end_turn, tool_use, max_tokens, stop_sequence
        is_done = response.get("stopReason") == "end_turn"

        usage = None
        raw_usage = response.get("usage")
        if raw_usage:
            usage = {
                "input_tokens": raw_usage.get("inputTokens", 0),
                "output_tokens": raw_usage.get("outputTokens", 0),
            }

        return LLMResponse(
            text_blocks=text_blocks,
            tool_calls=tool_calls,
            is_done=is_done,
            raw=response,
            usage=usage,
        )

    # ── History formatting (kept in Anthropic-style; converted in chat) ───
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
        """Rebuild assistant turn as Anthropic-style blocks from the raw output."""
        content: List[Dict[str, Any]] = []
        message = (response.raw or {}).get("output", {}).get("message", {})
        for block in message.get("content", []):
            if "text" in block and block["text"]:
                content.append({"type": "text", "text": block["text"]})
            elif "toolUse" in block:
                tu = block["toolUse"]
                content.append({
                    "type": "tool_use",
                    "id": tu.get("toolUseId", ""),
                    "name": tu.get("name", ""),
                    "input": tu.get("input", {}) or {},
                })
        return {"role": "assistant", "content": content}

    def format_tool_results_message(
        self,
        tool_results: List[Dict[str, Any]],
        continuation_text: str = "",
    ) -> Dict[str, Any]:
        content = list(tool_results)
        if continuation_text:
            content.append({"type": "text", "text": continuation_text})
        return {"role": "user", "content": content}
