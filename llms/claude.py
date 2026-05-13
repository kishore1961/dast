## llms folder

# __init__.py

# src/llms/__init__.py
"""LLM modules"""
from agent_config.src.llms.simple_claude import ask, ask_detailed, claude_prompt, claude_prompt_with_metadata

__all__ = ["ask", "ask_detailed", "claude_prompt", "claude_prompt_with_metadata"]


## claude.py

"""
claude.py - Claude API wrapper with automatic key rotation
"""

import time
import os
from typing import Dict, Any, List, Optional
from anthropic import Anthropic, RateLimitError, APIError


class Claude:
    """Claude API client with key rotation"""
    
    def __init__(self, config: Dict[str, Any]):
        """
        Initialize Claude client
        
        Args:
            config: Configuration dict with keys:
                - keys: List of API keys for rotation
                - default_model: Model to use
                - timeout: Request timeout in seconds
                - max_tokens: Max tokens to generate
        """
        self.keys = config.get('keys', [])
        self.model = config.get('default_model', 'claude-3-5-sonnet-20241022')
        self.timeout = config.get('timeout', 30)
        self.max_tokens = config.get('max_tokens', 4096)
        
        self.current_key_index = 0
        self.client = None
        
        self._init_client()
    
    def _init_client(self) -> None:
        """Initialize Anthropic client with current key"""
        if not self.keys:
            raise ValueError("No API keys provided in configuration")
        
        current_key = self.keys[self.current_key_index]
        self.client = Anthropic(api_key=current_key)
    
    def _rotate_key(self) -> str:
        """
        Rotate to next API key
        
        Returns:
            New current key index
        """
        self.current_key_index = (self.current_key_index + 1) % len(self.keys)
        self._init_client()
        return str(self.current_key_index)
    
    def send_message(
        self,
        messages: List[Dict[str, str]],
        model: Optional[str] = None,
        temperature: float = 0.7
    ) -> Dict[str, Any]:
        """
        Send message to Claude API
        
        Returns standardized response format:
        {
            "response": "text",
            "input_tokens": 100,
            "output_tokens": 50,
            "total_tokens": 150,
            "model": "claude-3-5-sonnet",
            "latency_ms": 1234,
            "provider": "claude",
            "current_key_index": 0,
            "status": "success",
            "messages": [...]  # Input messages
        }
        
        Args:
            messages: List of messages
            model: Model to use (defaults to configured model)
            temperature: Temperature for generation
            
        Returns:
            Standardized response dict
        """
        model = model or self.model
        start_time = time.time()
        
        try:
            response = self.client.messages.create(
                model=model,
                max_tokens=self.max_tokens,
                messages=messages,
                temperature=temperature,
                timeout=self.timeout
            )
            
            latency_ms = int((time.time() - start_time) * 1000)
            
            return {
                "response": response.content[0].text,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "total_tokens": response.usage.input_tokens + response.usage.output_tokens,
                "model": model,
                "latency_ms": latency_ms,
                "provider": "claude",
                "current_key_index": self.current_key_index,
                "status": "success",
                "messages": messages  # Include input messages
            }
        
        except RateLimitError as e:
            # Rate limit hit - rotate key
            latency_ms = int((time.time() - start_time) * 1000)
            new_key_index = self._rotate_key()
            
            return {
                "status": "rate_limited",
                "error": str(e),
                "provider": "claude",
                "previous_key_index": self.current_key_index - 1 if self.current_key_index > 0 else len(self.keys) - 1,
                "current_key_index": self.current_key_index,
                "latency_ms": latency_ms,
                "error_type": "rate_limit",
                "messages": messages
            }
        
        except APIError as e:
            # Other API errors
            latency_ms = int((time.time() - start_time) * 1000)
            
            return {
                "status": "error",
                "error": str(e),
                "provider": "claude",
                "current_key_index": self.current_key_index,
                "latency_ms": latency_ms,
                "error_type": "api_error",
                "messages": messages
            }
        
        except Exception as e:
            # Unexpected error
            latency_ms = int((time.time() - start_time) * 1000)
            
            return {
                "status": "error",
                "error": str(e),
                "provider": "claude",
                "current_key_index": self.current_key_index,
                "latency_ms": latency_ms,
                "error_type": "unexpected_error",
                "messages": messages
            }


def send_message(
    messages: List[Dict[str, str]],
    model: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None,
    temperature: float = 0.7
) -> Dict[str, Any]:
    """
    Entry point called by api_client.py
    
    Args:
        messages: List of messages
        model: Model to use
        config: Configuration dict
        temperature: Temperature
        
    Returns:
        Standardized response dict
    """
    if not config:
        raise ValueError("Configuration required")
    
    claude = Claude(config)
    return claude.send_message(messages, model, temperature)

## simple_claude.py

"""
simple.py - Simple wrapper for prompt->response with automatic logging
Now powered by Llama on AWS Bedrock

Usage:
    from src.llms import ask, ask_detailed
    
    response = ask("What is the capital of France?")
    print(response)  # "The capital of France is Paris."
"""

import os
import time
import boto3
from pathlib import Path
from typing import Optional, Dict, Any
from dotenv import load_dotenv

# Load .env from current working directory (project root when running from there)
load_dotenv()

from agent_config.src.utils.config_loader import load_config
from agent_config.src.utils.trace_context import create_trace, get_context


# ============================================================
# BEDROCK CONFIG
# ============================================================
REGION = "us-east-1"

MODELS = {
    "llama3-3-70b": "us.meta.llama3-3-70b-instruct-v1:0",
    "llama3-1-70b": "us.meta.llama3-1-70b-instruct-v1:0",
}

DEFAULT_MODEL = "llama3-3-70b"

# Initialize Bedrock client
bedrock_client = boto3.client(
    service_name="bedrock-runtime",
    region_name=REGION
)


# ============================================================
# CONFIG PATH RESOLVER
# ============================================================
def _get_config_path() -> str:
    """
    Find config/settings.yaml dynamically.
    Searches in order:
    1. Environment variable DAST_CONFIG_PATH
    2. Current working directory
    3. Relative to this file's package
    """
    # Option 1: Check environment variable
    if os.environ.get("DAST_CONFIG_PATH"):
        return os.environ["DAST_CONFIG_PATH"]

    # Option 2: Check current working directory
    cwd_config = Path.cwd() / "config" / "settings.yaml"
    if cwd_config.exists():
        return str(cwd_config)

    # Option 3: Search upward from this file to find project root
    current = Path(__file__).resolve()
    for parent in current.parents:
        config_path = parent / "config" / "settings.yaml"
        if config_path.exists():
            return str(config_path)

    # Fallback: relative path (works if running from project root)
    return "config/settings.yaml"


# ============================================================
# BEDROCK CALL — Core Internal Function
# ============================================================
def _call_bedrock(
    prompt: str,
    model: str = DEFAULT_MODEL,
    system: str = "",
    max_tokens: int = 1024,
    temperature: float = 0.7,
) -> Dict[str, Any]:
    """
    Internal function — calls Bedrock Llama and returns raw parsed result.

    Args:
        prompt      : User prompt string
        model       : Model key from MODELS dict
        system      : Optional system prompt
        max_tokens  : Max tokens to generate
        temperature : Generation temperature

    Returns:
        {
            "response"      : "...",
            "input_tokens"  : 32,
            "output_tokens" : 56,
            "total_tokens"  : 88,
            "latency_ms"    : 2113,
            "model"         : "us.meta.llama3-3-70b-instruct-v1:0",
            "status"        : "success" or "error",
            "error"         : None or "error message"
        }
    """
    # Resolve model ID
    model_id = MODELS.get(model, MODELS[DEFAULT_MODEL])

    # Build request payload
    kwargs = {
        "modelId": model_id,
        "messages": [
            {
                "role": "user",
                "content": [{"text": prompt}]
            }
        ],
        "inferenceConfig": {
            "maxTokens": max_tokens,
            "temperature": temperature,
        }
    }

    # Add system prompt if provided
    if system:
        kwargs["system"] = [{"text": system}]

    # Track latency manually (Bedrock doesn't return this)
    start_time = time.time()

    # Call Bedrock
    raw_response = bedrock_client.converse(**kwargs)

    # Calculate latency
    latency_ms = int((time.time() - start_time) * 1000)

    # Extract response text
    response_text = raw_response["output"]["message"]["content"][0]["text"]

    # Extract token usage
    usage = raw_response.get("usage", {})
    input_tokens = usage.get("inputTokens", 0)
    output_tokens = usage.get("outputTokens", 0)
    total_tokens = input_tokens + output_tokens

    return {
        "response": response_text,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        "latency_ms": latency_ms,
        "model": model_id,
        "status": "success",
        "error": None
    }


# ============================================================
# PUBLIC FUNCTIONS — Same Names, Same Signatures as Before
# ============================================================
def claude_prompt(
    prompt: str,
    agent_id: str = "simple_agent",
    model: Optional[str] = None,
    temperature: float = 0.7
) -> str:
    """
    Simple prompt -> response wrapper with automatic logging.
    Powered by Llama on AWS Bedrock.

    Args:
        prompt      : The question/prompt to send
        agent_id    : Optional agent identifier (for logs)
        model       : Optional model key — "llama3-3-70b" or "llama3-1-70b"
        temperature : Temperature for generation

    Returns:
        Llama's response as a string

    Example:
        >>> from src.llms import ask
        >>> response = ask("What is the capital of France?")
        >>> print(response)
        "The capital of France is Paris."
    """
    try:
        # Load config (still used for logging/tracing)
        config_path = _get_config_path()
        config = load_config(config_path)

        # Create trace for this prompt
        trace_id = create_trace(agent_id)
        context = get_context(trace_id, agent_id)

        # Resolve model
        selected_model = model if model else DEFAULT_MODEL

        # Call Bedrock Llama
        result = _call_bedrock(
            prompt=prompt,
            model=selected_model,
            temperature=temperature,
        )

        # Return just the response text
        if result["status"] == "success":
            return result["response"]
        else:
            return f"Error: {result['error']}"

    except Exception as e:
        return f"Error: {str(e)}"


def claude_prompt_with_metadata(
    prompt: str,
    agent_id: str = "simple_agent",
    model: Optional[str] = None,
    temperature: float = 0.7
) -> Dict[str, Any]:
    """
    Returns both response AND metadata (tokens, latency, status, etc.)
    Powered by Llama on AWS Bedrock.

    Args:
        prompt      : The question/prompt to send
        agent_id    : Optional agent identifier (for logs)
        model       : Optional model key — "llama3-3-70b" or "llama3-1-70b"
        temperature : Temperature for generation

    Returns:
        Dictionary with:
        {
            "response"   : "Llama's answer",
            "tokens"     : 88,
            "latency_ms" : 2113,
            "status"     : "success",
            "model"      : "us.meta.llama3-3-70b-instruct-v1:0",
            "trace_id"   : "trace-...",
            "call_id"    : "call-001",
            "error"      : None
        }
    """
    try:
        # Load config (still used for logging/tracing)
        config_path = _get_config_path()
        config = load_config(config_path)

        # Create trace for this prompt
        trace_id = create_trace(agent_id)
        context = get_context(trace_id, agent_id)

        # Resolve model
        selected_model = model if model else DEFAULT_MODEL

        # Call Bedrock Llama
        result = _call_bedrock(
            prompt=prompt,
            model=selected_model,
            temperature=temperature,
        )

        # Return response with metadata — same structure as before
        return {
            "response": result["response"],
            "tokens": result["total_tokens"],
            "input_tokens": result["input_tokens"],
            "output_tokens": result["output_tokens"],
            "latency_ms": result["latency_ms"],
            "status": result["status"],
            "model": result["model"],
            "trace_id": trace_id,
            "call_id": context.call_id,
            "error": result["error"]
        }

    except Exception as e:
        return {
            "response": "",
            "tokens": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "latency_ms": 0,
            "status": "error",
            "model": "",
            "trace_id": "",
            "call_id": "",
            "error": str(e)
        }


# ============================================================
# ALIASES — Same as Before
# ============================================================
def ask(prompt: str, agent_id: str = "simple_agent") -> str:
    """Alias for claude_prompt(). Shorter name for quick usage."""
    return claude_prompt(prompt, agent_id)


def ask_detailed(prompt: str, agent_id: str = "simple_agent") -> Dict[str, Any]:
    """Alias for claude_prompt_with_metadata(). Get response + metadata."""
    return claude_prompt_with_metadata(prompt, agent_id)


# ============================================================
# MAIN — Test
# ============================================================
if __name__ == "__main__":

    PROMPT = "What are the 5 largest planets in our solar system?"

    print("=" * 60)
    print("  Llama on AWS Bedrock — simple.py Test")
    print("=" * 60)

    # --------------------------------------------------------
    # Test 1: ask() — simple response
    # --------------------------------------------------------
    print("\n[Test 1] ask() — Simple Response")
    print(f"  Prompt : {PROMPT}")
    print(f"  {'-' * 55}")

    response = ask(PROMPT)
    print(f"  Response:\n")
    print(f"  {response}")

    # --------------------------------------------------------
    # Test 2: ask_detailed() — response + metadata
    # --------------------------------------------------------
    print(f"\n[Test 2] ask_detailed() — Response + Metadata")
    print(f"  Prompt : {PROMPT}")
    print(f"  {'-' * 55}")

    result = ask_detailed(PROMPT)

    print(f"  Response    : {result['response'][:80]}...")
    print(f"  Status      : {result['status']}")
    print(f"  Model       : {result['model']}")
    print(f"  Tokens      : {result['tokens']} "
          f"(in={result['input_tokens']}, out={result['output_tokens']})")
    print(f"  Latency     : {result['latency_ms']} ms")
    print(f"  Trace ID    : {result['trace_id']}")
    print(f"  Call ID     : {result['call_id']}")
    print(f"  Error       : {result['error']}")

    # --------------------------------------------------------
    # Test 3: Both Models
    # --------------------------------------------------------
    print(f"\n[Test 3] Both Models")
    print(f"  {'-' * 55}")

    for model_key in MODELS:
        print(f"\n  Model Key : {model_key}")
        result = claude_prompt_with_metadata(
            prompt=PROMPT,
            agent_id="test_agent",
            model=model_key,
        )
        print(f"  Status    : {result['status']}")
        print(f"  Model ID  : {result['model']}")
        print(f"  Tokens    : {result['tokens']}")
        print(f"  Latency   : {result['latency_ms']} ms")
        print(f"  Response  : {result['response'][:60]}...")

    print("\n" + "=" * 60)
    print("  Done!")
    print("=" * 60)


## simplest_claude.py

"""
simple_claude.py - Simple wrapper for prompt->response with automatic logging

Usage:
    from src.llms import ask, ask_detailed
    
    response = ask("What is the capital of France?")
    print(response)  # "The capital of France is Paris."
"""

import os
from pathlib import Path
from typing import Optional, Dict, Any
from dotenv import load_dotenv
import importlib.resources

# Load .env from current working directory (project root when running from there)
load_dotenv()

from agent_config.src.utils.config_loader import load_config
from agent_config.src.core.api_client import get_api_client
from agent_config.src.utils.trace_context import create_trace, get_context


def _get_config_path() -> str:
    """
    Find config/settings.yaml dynamically.
    Searches in order:
    1. Current working directory
    2. Environment variable DAST_CONFIG_PATH
    3. Relative to this file's package
    """
    # Option 1: Check environment variable
    if os.environ.get("DAST_CONFIG_PATH"):
        return os.environ["DAST_CONFIG_PATH"]
    
    # Option 2: Check current working directory
    cwd_config = Path.cwd() / "config" / "settings.yaml"
    if cwd_config.exists():
        return str(cwd_config)
    
    # Option 3: Search upward from this file to find project root
    current = Path(__file__).resolve()
    for parent in current.parents:
        config_path = parent / "config" / "settings.yaml"
        if config_path.exists():
            return str(config_path)
    
    # Fallback: relative path (works if running from project root)
    return "config/settings.yaml"


def claude_prompt(
    prompt: str,
    agent_id: str = "simple_agent",
    model: Optional[str] = None,
    temperature: float = 0.7
) -> str:
    """
    Simple prompt -> response wrapper with automatic logging.
    
    Args:
        prompt: The question/prompt to ask Claude
        agent_id: Optional agent identifier (for logs)
        model: Optional model to use
        temperature: Temperature for generation
        
    Returns:
        Claude's response as a string
        
    Example:
        >>> from src.llms import ask
        >>> response = ask("What is the capital of France?")
        >>> print(response)
        "The capital of France is Paris."
    """
    try:
        config_path = _get_config_path()
        config = load_config(config_path)
        
        # Create API client
        api_client = get_api_client(config)
        
        # Create trace for this prompt
        trace_id = create_trace(agent_id)
        context = get_context(trace_id, agent_id)
        
        # Format prompt as messages
        messages = [
            {
                "role": "user",
                "content": prompt
            }
        ]
        
        # Send to Claude (automatic logging happens inside)
        response = api_client.send_message(
            llm='claude',
            messages=messages,
            model=model,
            trace_id=trace_id,
            agent_id=agent_id,
            call_id=context.call_id,
            parent_call_id=context.parent_call_id,
            temperature=temperature
        )
        
        # Return just the response text
        if response.get('status') == 'success':
            return response.get('response', '')
        else:
            error_msg = response.get('error', 'Unknown error')
            return f"Error: {error_msg}"
    
    except Exception as e:
        return f"Error: {str(e)}"


def claude_prompt_with_metadata(
    prompt: str,
    agent_id: str = "simple_agent",
    model: Optional[str] = None,
    temperature: float = 0.7
) -> Dict[str, Any]:
    """
    Returns both response AND metadata (tokens, latency, status, etc.)
    
    Args:
        prompt: The question/prompt to ask Claude
        agent_id: Optional agent identifier (for logs)
        model: Optional model to use
        temperature: Temperature for generation
        
    Returns:
        Dictionary with:
        {
            "response": "Claude's answer",
            "tokens": 88,
            "latency_ms": 2113,
            "status": "success",
            "model": "claude-sonnet-4-5",
            "trace_id": "trace-...",
            "call_id": "call-001"
        }
    """
    try:
        config_path = _get_config_path()
        config = load_config(config_path)
        
        # Create API client
        api_client = get_api_client(config)
        
        # Create trace for this prompt
        trace_id = create_trace(agent_id)
        context = get_context(trace_id, agent_id)
        
        # Format prompt as messages
        messages = [
            {
                "role": "user",
                "content": prompt
            }
        ]
        
        # Send to Claude (automatic logging happens inside)
        response = api_client.send_message(
            llm='claude',
            messages=messages,
            model=model,
            trace_id=trace_id,
            agent_id=agent_id,
            call_id=context.call_id,
            parent_call_id=context.parent_call_id,
            temperature=temperature
        )
        
        # Return response with metadata
        return {
            "response": response.get('response', ''),
            "tokens": response.get('total_tokens', 0),
            "latency_ms": response.get('latency_ms', 0),
            "status": response.get('status', 'unknown'),
            "model": response.get('model', ''),
            "trace_id": trace_id,
            "call_id": context.call_id,
            "error": response.get('error') if response.get('status') != 'success' else None
        }
    
    except Exception as e:
        return {
            "response": "",
            "tokens": 0,
            "latency_ms": 0,
            "status": "error",
            "model": "",
            "trace_id": "",
            "call_id": "",
            "error": str(e)
        }


# Quick aliases for convenience
def ask(prompt: str, agent_id: str = "simple_agent") -> str:
    """Alias for claude_prompt(). Shorter name for quick usage."""
    return claude_prompt(prompt, agent_id)


def ask_detailed(prompt: str, agent_id: str = "simple_agent") -> Dict[str, Any]:
    """Alias for claude_prompt_with_metadata(). Get response + metadata."""
    return claude_prompt_with_metadata(prompt, agent_id)


if __name__ == "__main__":
    print(f"Config path: {_get_config_path()}")
    answer = ask("What are the 5 largest planets?")
    print(answer)