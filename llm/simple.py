"""Simple prompt -> text-response helper built on the provider-agnostic LLMClient.

Behavior-equivalent replacement for agent_config/src/llms/simple_claude.py's
``ask()`` for non-tool-use, single-turn prompts (e.g. zap/analyzer.py's report
generation). Uses whichever provider is configured in llm/config.yaml.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from llm.factory import create_llm_client

_client = None


def _get_client(config_path: Optional[Path] = None):
    global _client
    if _client is None:
        _client = create_llm_client(config_path=config_path)
    return _client


def ask(prompt: str, config_path: Optional[Path] = None) -> str:
    """Send a single-turn prompt and return the model's text response."""
    client = _get_client(config_path)
    response = client.chat(messages=[{"role": "user", "content": prompt}])
    return "\n".join(response.text_blocks)
