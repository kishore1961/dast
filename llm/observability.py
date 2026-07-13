"""Optional Langfuse tracing for LLM calls.

Wraps any LLMClient so every chat() call is logged to Langfuse as a
generation (prompt, response, model, token usage, latency) — the DAST
pipelines were previously calling LLMs (Bedrock/Anthropic/OpenAI) with no
visibility into prompts, costs, or failures beyond plain-text logging.

Activates automatically if LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY are
set in the environment; otherwise wrap_with_observability() returns the
client unmodified — never blocks or errors on missing credentials. Any
Langfuse-side failure (network, bad key, SDK error) is caught and logged,
never allowed to break a scan.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional

from .interface import LLMClient, LLMResponse

logger = logging.getLogger(__name__)

_warned_missing_creds = False


def _langfuse_client():
    """Build a Langfuse client from env vars, or None if unconfigured/unavailable."""
    global _warned_missing_creds

    public_key = os.getenv("LANGFUSE_PUBLIC_KEY")
    secret_key = os.getenv("LANGFUSE_SECRET_KEY")
    if not public_key or not secret_key:
        if not _warned_missing_creds:
            logger.info(
                "LANGFUSE_PUBLIC_KEY/LANGFUSE_SECRET_KEY not set — LLM calls will not "
                "be traced to Langfuse. Set both in .env to enable observability."
            )
            _warned_missing_creds = True
        return None

    try:
        from langfuse import Langfuse
    except ImportError:
        logger.warning("langfuse package not installed — skipping LLM tracing.")
        return None

    try:
        return Langfuse(
            public_key=public_key,
            secret_key=secret_key,
            host=os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com"),
        )
    except Exception as e:
        logger.warning("Failed to initialize Langfuse client: %s", e)
        return None


class ObservedLLMClient(LLMClient):
    """LLMClient decorator that logs every chat() call to Langfuse.

    Transparent passthrough for everything else (provider_name, model_name,
    format_* helpers) — only chat() is instrumented.
    """

    def __init__(self, inner: LLMClient, langfuse_client: Any, trace_name: str = "dast-scan"):
        self._inner = inner
        self._langfuse = langfuse_client
        self._trace_name = trace_name

    @property
    def provider_name(self) -> str:
        return self._inner.provider_name

    @property
    def model_name(self) -> str:
        return self._inner.model_name

    def chat(
        self,
        messages: List[Dict[str, Any]],
        system: str = "",
        tools: Optional[List[Dict[str, Any]]] = None,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        start = time.monotonic()
        try:
            observation = self._langfuse.start_observation(
                name=f"{self._trace_name}:{self._inner.provider_name}",
                as_type="generation",
                input=messages,
                model=self._inner.model_name,
                metadata={"system_prompt": system} if system else None,
            )
        except Exception as e:
            logger.warning("Langfuse start_observation failed (continuing without tracing): %s", e)
            observation = None

        try:
            response = self._inner.chat(messages, system=system, tools=tools, max_tokens=max_tokens)
        except Exception as e:
            if observation is not None:
                try:
                    observation.update(level="ERROR", status_message=str(e))
                    observation.end()
                except Exception:
                    pass
            raise

        if observation is not None:
            latency_ms = int((time.monotonic() - start) * 1000)
            usage = response.usage or {}
            try:
                observation.update(
                    output="\n".join(response.text_blocks) or [c.name for c in response.tool_calls],
                    usage_details={
                        "input": usage.get("input_tokens", 0),
                        "output": usage.get("output_tokens", 0),
                    },
                    metadata={"latency_ms": latency_ms, "tool_calls": [c.name for c in response.tool_calls]},
                )
                observation.end()
            except Exception as e:
                logger.warning("Langfuse observation.update/end failed: %s", e)

        return response

    def format_tool_result(self, tool_call_id: str, content: str, is_error: bool = False) -> Dict[str, Any]:
        return self._inner.format_tool_result(tool_call_id, content, is_error=is_error)

    def format_assistant_message(self, response: LLMResponse) -> Dict[str, Any]:
        return self._inner.format_assistant_message(response)

    def format_tool_results_message(
        self, tool_results: List[Dict[str, Any]], continuation_text: str = ""
    ) -> Dict[str, Any]:
        return self._inner.format_tool_results_message(tool_results, continuation_text=continuation_text)


def wrap_with_observability(client: LLMClient, trace_name: str = "dast-scan") -> LLMClient:
    """Wrap `client` with Langfuse tracing if LANGFUSE_* env vars are set.

    Returns `client` unchanged if Langfuse isn't configured or unavailable —
    always safe to call unconditionally.
    """
    langfuse_client = _langfuse_client()
    if langfuse_client is None:
        return client
    return ObservedLLMClient(client, langfuse_client, trace_name=trace_name)
