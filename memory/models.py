## memory/models.py

from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _uid() -> str:
    return str(uuid4())


# ── Enums ─────────────────────────────────────────────

class EventCategory(str, Enum):
    TOOL_EXECUTION = "tool_execution"
    FINDING = "finding"
    DECISION = "decision"
    STATE_CHANGE = "state_change"
    ERROR = "error"
    NOTE = "note"
    ITERATION_START = "iteration_start"   # Agent loop iteration
    ITERATION_END = "iteration_end"
    PROMPT_SENT = "prompt_sent"           # What we sent to Claude
    RESPONSE_RECEIVED = "response_received"  # What Claude returned


class SemanticCategory(str, Enum):
    TARGET_INFO = "target_info"
    TECHNOLOGY = "technology"
    WAF_SIGNATURE = "waf_signature"
    VULNERABILITY = "vulnerability"
    RESPONSE_PATTERN = "response_pattern"
    ENDPOINT = "endpoint"           # Discovered URLs/paths
    CREDENTIAL = "credential"       # Found credentials
    SESSION_INFO = "session_info"   # Cookies, tokens
    ERROR_PATTERN = "error_pattern" # Error messages that reveal info


class SkillType(str, Enum):
    TOOL_SEQUENCE = "tool_sequence"
    PAYLOAD_PATTERN = "payload_pattern"
    BYPASS_TECHNIQUE = "bypass_technique"
    DETECTION_METHOD = "detection_method"
    EXPLOITATION_STRATEGY = "exploitation_strategy"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ── Episodic ──────────────────────────────────────────

class EpisodicEntry(BaseModel):
    id: str = Field(default_factory=_uid)
    session_id: str = ""
    scan_label: Optional[str] = None
    timestamp: datetime = Field(default_factory=_now)
    sequence: int = 0

    category: EventCategory = EventCategory.NOTE
    tool_name: Optional[str] = None
    server_name: Optional[str] = None
    reason: Optional[str] = None

    input_summary: Optional[Dict[str, Any]] = None
    output_summary: Optional[Dict[str, Any]] = None

    duration_ms: Optional[float] = None
    success: bool = True
    error: Optional[str] = None

    importance: float = 0.5
    tags: List[str] = Field(default_factory=list)


# ── Semantic ──────────────────────────────────────────

class SemanticEntry(BaseModel):
    id: str = Field(default_factory=_uid)
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    source_session: Optional[str] = None
    scan_label: Optional[str] = None

    category: SemanticCategory = SemanticCategory.TARGET_INFO
    target: Optional[str] = None          # None = global fact

    key: str = ""
    value: Any = None
    confidence: float = 0.5
    evidence: List[str] = Field(default_factory=list)

    superseded_by: Optional[str] = None


# ── Procedural ────────────────────────────────────────

class ProceduralEntry(BaseModel):
    id: str = Field(default_factory=_uid)
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)
    owner_session_id: Optional[str] = None
    scan_label: Optional[str] = None

    skill_type: SkillType = SkillType.DETECTION_METHOD
    name: str = ""
    description: str = ""

    surface_types: List[str] = Field(default_factory=lambda: ["*"])
    waf_vendors: List[str] = Field(default_factory=lambda: ["*"])
    tech_stacks: List[str] = Field(default_factory=lambda: ["*"])
    conditions: List[str] = Field(default_factory=list)

    steps: List[str] = Field(default_factory=list)
    template: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)

    times_used: int = 0
    success_count: int = 0
    failure_count: int = 0
    avg_effectiveness: float = 0.0
    last_used: Optional[datetime] = None


# ── Finding ───────────────────────────────────────────

class Finding(BaseModel):
    id: str = Field(default_factory=_uid)
    timestamp: datetime = Field(default_factory=_now)
    session_id: str = ""

    tool_name: str = ""
    severity: Severity = Severity.INFO
    title: str = ""
    description: str = ""
    evidence: Dict[str, Any] = Field(default_factory=dict)

    url: Optional[str] = None
    parameter: Optional[str] = None
    payload: Optional[str] = None
    response_snippet: Optional[str] = None