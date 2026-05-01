## tools/contracts.py
from __future__ import annotations
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    AGGRESSIVE = "aggressive"


class ToolManifest(BaseModel):
    """Declares what a tool needs and produces."""
    name: str
    server: str = ""
    description: str = ""

    requires_env: List[str] = Field(default_factory=list)
    produces_env: List[str] = Field(default_factory=list)
    depends_on: List[str] = Field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.ACTIVE
    estimated_duration: str = "medium"       # fast, medium, slow

    # From skills.json
    skill_class: Optional[str] = None
    skill_order: Optional[int] = None
    surface_types: List[str] = Field(default_factory=list)
    use_when: Optional[str] = None


class ToolResult(BaseModel):
    """Structured result from tool execution."""
    tool_name: str
    server_name: str
    success: bool = True
    env_updates: Dict[str, Any] = Field(default_factory=dict)
    memory_updates: Dict[str, Any] = Field(default_factory=dict)
    response: Dict[str, Any] = Field(default_factory=dict)
    stdout: str = ""
    duration_ms: float = 0
    error: Optional[str] = None

    def to_prompt_text(self) -> str:
        import json
        return f"""
=== TOOL RESULT: {self.tool_name} (from {self.server_name}) ===
ENV UPDATES: {json.dumps(self.env_updates, indent=2, default=str)}
MEMORY: {json.dumps(self.memory_updates, indent=2, default=str)}
RESPONSE: {json.dumps(self.response, indent=2, default=str)}
SUCCESS: {self.success}
DURATION: {self.duration_ms:.0f}ms
{f"ERROR: {self.error}" if self.error else ""}
=== END ==="""

