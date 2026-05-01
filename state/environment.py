
## state/environment.py
from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class ParamInfo(BaseModel):
    name: str
    value: Optional[str] = None
    param_type: str = "query"


# ── Keys used to find a target URL from any surface ──
_URL_KEYS = ("target_url", "url", "base_url", "action_full", "source_url")

# ── Keys that are metadata, not surface-specific content ──
_META_KEYS = {"surface_type", "description", "extracted_at", "detected_waf", "waf_type"}


def _extract_url(surface: Dict[str, Any]) -> str:
    """Try common URL keys in priority order."""
    for key in _URL_KEYS:
        val = surface.get(key, "")
        if val:
            return val
    return ""


def _extract_display_fields(surface: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract the most meaningful fields for display,
    regardless of surface type.
    """
    display = {}
    for key, val in surface.items():
        if key in _META_KEYS or key in _URL_KEYS:
            continue
        # Skip large blobs, keep readable fields
        if isinstance(val, (str, bool, int, float)):
            display[key] = val
        elif isinstance(val, list) and len(val) <= 20:
            display[key] = val
    return display


class InitialContext(BaseModel):
    """Immutable scan input — generic across all surface types."""
    target_url: str = ""
    source_url: str = ""
    action_full: str = ""
    method: str = ""
    params: List[Any] = Field(default_factory=list)
    headers: Dict[str, str] = Field(default_factory=dict)
    surface_type: str = ""
    raw: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        frozen = True


class DiscoveredContext(BaseModel):
    """Mutable context discovered during scanning."""
    detected_waf: Optional[str] = None
    waf_confidence: float = 0.0
    server_fingerprint: Optional[str] = None
    technology_stack: List[str] = Field(default_factory=list)
    session_tokens: Dict[str, str] = Field(default_factory=dict)
    discovered_endpoints: List[str] = Field(default_factory=list)
    reflection_points: List[Dict[str, Any]] = Field(default_factory=list)
    injection_points: List[Dict[str, Any]] = Field(default_factory=list)
    custom: Dict[str, Any] = Field(default_factory=dict)


class Environment:
    """Typed environment wrapping initial + discovered context.
    
    Generic: works with any surface shape (forms, params, cookies, endpoints, etc.).
    No surface-type-specific logic.
    """

    def __init__(self, attack_surface: Dict[str, Any], surface_type: str):
        target_url = _extract_url(attack_surface)

        self.initial = InitialContext(
            target_url=target_url,
            source_url=attack_surface.get("source_url", ""),
            action_full=attack_surface.get("action_full", ""),
            method=attack_surface.get("method", ""),
            params=attack_surface.get("params", []),
            headers=attack_surface.get("headers", {}),
            surface_type=surface_type,
            raw=dict(attack_surface),
        )
        self.discovered = DiscoveredContext()
        self._raw_attack_surface = dict(attack_surface)
        self._history: List[Dict[str, Any]] = []

    def apply_tool_output(self, env_updates: Dict[str, Any], tool_name: str = "") -> None:
        """Merge tool-returned env updates into discovered context."""
        if not env_updates or not isinstance(env_updates, dict):
            return

        self._history.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name,
            "updates": dict(env_updates),
        })

        field_map = {
            "detected_waf": "detected_waf",
            "waf_confidence": "waf_confidence",
            "server_fingerprint": "server_fingerprint",
            "technology_stack": "technology_stack",
            "session_tokens": "session_tokens",
        }

        for tool_key, model_field in field_map.items():
            if tool_key in env_updates:
                val = env_updates[tool_key]
                current = getattr(self.discovered, model_field)
                if isinstance(current, list) and isinstance(val, list):
                    current.extend(v for v in val if v not in current)
                elif isinstance(current, dict) and isinstance(val, dict):
                    current.update(val)
                else:
                    setattr(self.discovered, model_field, val)

        known_fields = set(field_map.keys())
        for k, v in env_updates.items():
            if k not in known_fields:
                self.discovered.custom[k] = v
                self._raw_attack_surface[k] = v

        logger.debug("Environment updated by %s: %s", tool_name, list(env_updates.keys()))

    def to_tool_input(self) -> Dict[str, Any]:
        """Return the raw surface dict for passing to MCP tools.
        
        Tools are responsible for understanding their own input format.
        We just pass through what was given + any discovered context.
        """
        data = dict(self._raw_attack_surface)
        if self.discovered.detected_waf:
            data["detected_waf"] = self.discovered.detected_waf
        data.update(self.discovered.custom)
        return data

    def get_target(self) -> str:
        return _extract_url(self._raw_attack_surface)

    def get_display_fields(self) -> Dict[str, Any]:
        """Return human-readable surface fields for prompts/banners."""
        return _extract_display_fields(self._raw_attack_surface)

    def get_summary(self) -> Dict[str, Any]:
        return {
            "target": self.get_target(),
            "surface_type": self.initial.surface_type,
            "method": self.initial.method or None,
            "params": self.initial.params or None,
            "surface_fields": self.get_display_fields(),
            "waf": self.discovered.detected_waf,
            "tech_stack": self.discovered.technology_stack,
            "custom_keys": list(self.discovered.custom.keys()),
        }

    def to_debug_json(self) -> Dict[str, Any]:
        return {
            "initial": self.initial.model_dump(mode="json"),
            "discovered": self.discovered.model_dump(mode="json"),
            "raw_attack_surface": self._raw_attack_surface,
            "change_history": self._history,
        }

    def save_debug(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.to_debug_json(), f, indent=2, default=str)
        logger.debug("Saved environment debug to %s", path)