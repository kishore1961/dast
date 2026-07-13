## factory.py

from __future__ import annotations
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from llm.interface import LLMClient

# NOTE: provider clients are imported lazily inside create_llm_client() so that
# using one provider does not require the others' SDKs (openai/anthropic/boto3)
# to be installed.


logger = logging.getLogger(__name__)

# Default config path
LLM_CONFIG_PATH = Path(__file__).parent / "config.yaml"


def load_llm_config(config_path: Path | None = None) -> Dict[str, Any]:
    """Load LLM configuration from YAML."""
    path = config_path or LLM_CONFIG_PATH

    if path.exists():
        with open(path) as f:
            config = yaml.safe_load(f) or {}
        logger.info("Loaded LLM config from %s: provider=%s, model=%s",
                     path, config.get("provider"), config.get("model"))
        return config

    logger.warning("LLM config not found at %s, using defaults", path)
    return {
        "provider": "anthropic",
        "model": "claude-3-5-haiku-20241022",
        "api_key_env": "ANTHROPIC_API_KEY",
        "max_tokens": 2048,
        "temperature": 0.0,
    }


def create_llm_client(
    config: Dict[str, Any] | None = None,
    config_path: Path | None = None,
    observe: bool = True,
) -> LLMClient:
    """Create LLM client from config.

    Usage:
        # From config dict
        client = create_llm_client({"provider": "anthropic", "model": "claude-3-5-haiku-20241022"})

        # From YAML file
        client = create_llm_client(config_path=Path("llm/config.yaml"))

        # From defaults
        client = create_llm_client()

    If `observe` is True (default) and LANGFUSE_PUBLIC_KEY/LANGFUSE_SECRET_KEY
    are set in the environment, the returned client is wrapped so every
    chat() call is traced to Langfuse — see llm/observability.py. No-op
    (returns the plain client) if those env vars aren't set.
    """
    if config is None:
        config = load_llm_config(config_path)

    provider = config.get("provider", "anthropic")
    model = config.get("model", "")
    api_key_env = config.get("api_key_env", "")
    base_url = config.get("base_url")
    region = config.get("region")
    max_tokens = config.get("max_tokens", 2048)
    temperature = config.get("temperature", 0.0)

    # Resolve API key
    api_key = os.environ.get(api_key_env, "") if api_key_env else ""

    if provider == "anthropic":
        from llm.anthropic import AnthropicClient

        client: LLMClient = AnthropicClient(
            model=model or "claude-3-5-haiku-20241022",
            api_key=api_key or None,
            api_key_env=api_key_env or "ANTHROPIC_API_KEY",
            base_url=base_url,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    elif provider == "openai":
        from llm.openai_client import OpenAIClient

        client = OpenAIClient(
            model=model or "gpt-4o",
            api_key=api_key or None,
            api_key_env=api_key_env or "OPENAI_API_KEY",
            base_url=base_url,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    elif provider == "bedrock":
        from llm.bedrock import BedrockClient

        client = BedrockClient(
            model=model or "us.meta.llama3-3-70b-instruct-v1:0",
            region=region,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    else:
        raise ValueError(
            f"Unknown LLM provider: '{provider}'. "
            f"Supported: anthropic, openai, bedrock. "
            f"For vLLM/Ollama, use provider='openai' with base_url."
        )

    if observe:
        from llm.observability import wrap_with_observability
        client = wrap_with_observability(client)

    return client