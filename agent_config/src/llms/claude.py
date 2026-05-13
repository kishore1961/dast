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