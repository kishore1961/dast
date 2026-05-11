
## exceptions.py

from __future__ import annotations
from typing import Any, Dict, Optional


class DASTAgentError(Exception):
    """Base exception for all DAST agent errors."""

    def __init__(self, message: str, code: str | None = None,
                 context: Dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code or "AGENT_ERROR"
        self.context = context or {}

    def to_dict(self) -> dict:
        return {
            "error": self.__class__.__name__,
            "message": str(self),
            "code": self.code,
            "context": self.context,
        }

class ToolError(DASTAgentError):
    def __init__(self, message: str, tool_name: str = "",
                 retryable: bool = False, **ctx: Any):
        super().__init__(message, code="TOOL_ERROR",
                         context={"tool": tool_name, "retryable": retryable, **ctx})
        self.retryable = retryable

## ----------------------------------- NOT USED ------------------------------------------------------ 

class ConfigError(DASTAgentError):
    def __init__(self, message: str, **ctx: Any):
        super().__init__(message, code="CONFIG_ERROR", context=ctx)


class MemoryError(DASTAgentError):
    def __init__(self, message: str, store: str = "", **ctx: Any):
        super().__init__(message, code="MEMORY_ERROR",
                         context={"store": store, **ctx})

class StateError(DASTAgentError):
    def __init__(self, message: str, **ctx: Any):
        super().__init__(message, code="STATE_ERROR", context=ctx)


class ServerError(DASTAgentError):
    def __init__(self, message: str, server: str = "",
                 retryable: bool = False, **ctx: Any):
        super().__init__(message, code="SERVER_ERROR",
                         context={"server": server, "retryable": retryable, **ctx})
        self.retryable = retryable


class ValidationError(DASTAgentError):
    def __init__(self, message: str, field: str = "", **ctx: Any):
        super().__init__(message, code="VALIDATION_ERROR",
                         context={"field": field, **ctx})