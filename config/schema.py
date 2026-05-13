## schema.py

## config/schema.py
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Any
from pathlib import Path


class ServerConfig(BaseModel):
    command: str
    args: List[str] = []
    env: Optional[Dict[str, str]] = None


class AgentConfig(BaseModel):
    max_iterations: int = 25
    tool_timeout: int = 12000
    # LLM config is now in llm/config.yaml
    # These are kept for backward compatibility only
    model: str = ""
    max_tokens: int = 2048


class MemoryConfig(BaseModel):
    storage_dir: Path = Path("data/memory")
    working_memory_max_tokens: int = 4000
    max_episodic_per_session: int = 500
    max_semantic_entries: int = 1000
    consolidation_enabled: bool = True


class ObservabilityConfig(BaseModel):
    log_level: str = "INFO"
    storage_dir: Path = Path("data/observability")
    trace_enabled: bool = True
    metrics_enabled: bool = True
    backends: List[str] = Field(default_factory=lambda: ["file", "console"])


class ScanConfig(BaseModel):
    risk_tolerance: str = "active"
    excluded_tools: List[str] = Field(default_factory=list)
    required_tools: List[str] = Field(default_factory=list)
    max_duration_seconds: int = 3600


class TargetsFile(BaseModel):
    surface_type: str = "form"
    prompt: str = "Perform a complete security scan of this target."
    max_concurrent: int = 5
    targets: List[Dict[str, Any]] = Field(default_factory=list)


class AppConfig(BaseModel):
    agent: AgentConfig = Field(default_factory=AgentConfig)
    memory: MemoryConfig = Field(default_factory=MemoryConfig)
    observability: ObservabilityConfig = Field(default_factory=ObservabilityConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    servers: Dict[str, ServerConfig] = Field(default_factory=dict)
    surface_type_tools: Dict[str, List[str]] = Field(default_factory=dict)
    default_surfaces: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    skills_path: Path = Path("skills.json")
    llm_config_path: Path = Path("llm/config.yaml")