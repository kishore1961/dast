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