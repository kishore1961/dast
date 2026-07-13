"""Loads real extracted attack surfaces (from attack_surface/orchestration.py's
output) for use by main_attack.py, instead of config_agent.py's hardcoded
DEFAULT_SURFACES fixture data.

Maps each of the 4 surface types main_attack.py/config_agent.py's
SURFACE_TYPE_TOOLS supports to the per-category JSON file
attack_surface/_storage.py writes under Output/<hostname>/attack_surface/.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

# surface_type (as used by SURFACE_TYPE_TOOLS/AgentLoop) -> extraction category filename
SURFACE_TYPE_FILES = {
    "forms": "forms.json",
    "params": "get_parameters.json",
    "cookies": "cookies.json",
    "endpoint": "post_endpoints.json",
}


def load_real_surfaces(
    output_dir: Path,
    surface_type: str,
    target_url: str = "",
) -> List[Dict[str, Any]]:
    """Load the extracted surfaces of `surface_type` for a target.

    `output_dir` is Output/<hostname>/ (as written by main.py /
    attack_surface.extract_all_attack_surfaces). Returns [] if the surface
    type is unknown or the file doesn't exist/is empty — callers should fall
    back to config_agent.py's DEFAULT_SURFACES in that case.

    Cookie entries have no URL field of their own (attack_surface/_storage.py's
    "cookies" category is name/value/flags only) — state/environment.py's
    Environment needs one of target_url/url/base_url/action_full/source_url to
    resolve a target, so `target_url` is injected onto each cookie entry here.
    """
    filename = SURFACE_TYPE_FILES.get(surface_type)
    if not filename:
        return []

    path = Path(output_dir) / "attack_surface" / filename
    if not path.exists():
        return []

    with open(path, "r", encoding="utf-8") as f:
        surfaces = json.load(f)

    if not isinstance(surfaces, list):
        return []

    if surface_type == "cookies" and target_url:
        surfaces = [
            {**s, "target_url": s.get("target_url") or target_url}
            for s in surfaces
        ]

    return surfaces
