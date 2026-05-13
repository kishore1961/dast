## loader.py

## config/loader.py
from __future__ import annotations
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import yaml

from config.schema import AppConfig, TargetsFile
import config_agent as legacy

logger = logging.getLogger(__name__)


def _load_yaml(path: Path) -> Dict[str, Any]:
    if path.exists():
        with open(path) as f:
            return yaml.safe_load(f) or {}
    return {}


def _load_legacy_config() -> Dict[str, Any]:
    try:
        
        data: Dict[str, Any] = {}

        if hasattr(legacy, "SERVERS"):
            data["servers"] = {}
            for name, v in legacy.SERVERS.items():
                data["servers"][name] = {
                    "command": v["command"],
                    "args": v.get("args", []),
                }

        if hasattr(legacy, "SURFACE_TYPE_TOOLS"):
            data["surface_type_tools"] = dict(legacy.SURFACE_TYPE_TOOLS)

        if hasattr(legacy, "DEFAULT_SURFACES"):
            data["default_surfaces"] = dict(legacy.DEFAULT_SURFACES)

        logger.info("Loaded config_agent: servers=%d, surfaces=%s",
                    len(data.get("servers", {})),
                    list(data.get("surface_type_tools", {}).keys()))

        return data

    except ImportError as e:
        logger.warning("Failed to import config_agent: %s", e)
        return {}
    except Exception as e:
        logger.error("Error loading config_agent: %s", e)
        return {}

def load_skills(path: Path) -> Tuple[str, Dict[str, Any]]:
    candidates = [path, Path.cwd() / "skills.json"]

    for p in candidates:
        if p.exists():
            with open(p) as f:
                skills = json.load(f)
            system_skills = {k: v for k, v in skills.items() if k != "tool_skills"}
            tool_skills = skills.get("tool_skills", {})
            logger.info("Loaded skills: %d tools, system prompt %d chars",
                        len(tool_skills), len(json.dumps(system_skills)))
            return json.dumps(system_skills, indent=2), tool_skills

    logger.warning("skills.json not found")
    return "{}", {}


def load_targets(targets_path: Path) -> TargetsFile:
    """
    Load targets from a JSON file.

    Handles all formats:
      - A dict with a "targets" key:       {"targets": [...]}
      - A dict with a surface-type key:    {"forms": [...]}
      - A bare list of targets:            [...]
    """
    with open(targets_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Bare list → wrap it
    if isinstance(data, list):
        data = {"targets": data}

    # Dict but no "targets" key → find the surface array by key name
    if isinstance(data, dict) and "targets" not in data:
        # Try to find a list value among the keys
        # Priority: use the key that matches the filename stem (e.g. "forms")
        stem = targets_path.stem  # "forms"
        if stem in data and isinstance(data[stem], list):
            logger.info(
                "Mapping key '%s' → 'targets' (file: %s)", stem, targets_path.name
            )
            data = {**data, "targets": data[stem]}
        else:
            # Fallback: pick the first list value found
            for key, value in data.items():
                if isinstance(value, list):
                    logger.info(
                        "Mapping first list key '%s' → 'targets' (file: %s)",
                        key,
                        targets_path.name,
                    )
                    data = {**data, "targets": value}
                    break

    targets = TargetsFile.model_validate(data)
    return targets


def load_config(config_path: Optional[Path] = None) -> AppConfig:
    data: Dict[str, Any] = {}

    if config_path and config_path.exists():
        yaml_data = _load_yaml(config_path)
        data.update(yaml_data)
        logger.info("Loaded YAML config from %s", config_path)

    legacy = _load_legacy_config()
    if legacy:
        for k, v in legacy.items():
            if k not in data or not data[k]:
                data[k] = v

    config = AppConfig(**data)

    logger.info("Config ready: model=%s, servers=%d, surface_types=%s",
                config.agent.model,
                len(config.servers),
                list(config.surface_type_tools.keys()))

    return config