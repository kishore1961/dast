## llm folder

from .interface import LLMClient, LLMResponse, ToolCall
from .factory import create_llm_client

# Concrete clients are optional — each needs its own SDK (anthropic / openai /
# boto3). Import what's available; don't fail the whole package if one is missing.
__all__ = ["LLMClient", "LLMResponse", "ToolCall", "create_llm_client"]

try:
    from .anthropic import AnthropicClient
    __all__.append("AnthropicClient")
except ImportError:
    pass

try:
    from .openai_client import OpenAIClient
    __all__.append("OpenAIClient")
except ImportError:
    pass

try:
    from .bedrock import BedrockClient
    __all__.append("BedrockClient")
except ImportError:
    pass