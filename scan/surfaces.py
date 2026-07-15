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

# surface_type -> the category key used inside the combined, alert-tagged
# attack_info_1.json (produced by zap/tagger.py run_tagger). This mirrors
# SURFACE_TYPE_FILES but keys into the in-memory tagged dict rather than the
# per-category flat files. NOTE: params maps to "get_parameters" — an incorrect
# key here silently yields [] and falls back to the untagged/default path.
SURFACE_TYPE_CATEGORY = {
    "forms": "forms",
    "params": "get_parameters",
    "cookies": "cookies",
    "endpoint": "post_endpoints",
}


def _load_tagged_surfaces(output_dir: Path, surface_type: str) -> List[Dict[str, Any]]:
    """Return alert-tagged surfaces of `surface_type` from
    Output/<hostname>/attack_info_1.json (written by run_tagger via run_e2e.py /
    zap_final.py), or [] if that file is absent, malformed, or has no surfaces of
    this type. Each returned surface already carries its matched `alerts` list
    (attached in-place by zap/tagger.py)."""
    category = SURFACE_TYPE_CATEGORY.get(surface_type)
    if not category:
        return []

    path = Path(output_dir) / "attack_info_1.json"
    if not path.exists():
        return []

    try:
        with open(path, "r", encoding="utf-8") as f:
            tagged = json.load(f)
    except (json.JSONDecodeError, OSError):
        return []

    surfaces = tagged.get(category) if isinstance(tagged, dict) else None
    if not isinstance(surfaces, list):
        return []

    return surfaces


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

    When the alert-tagged combined file (attack_info_1.json, produced by the
    ZAP scan + tagger front half of run_e2e.py) exists, its surfaces are
    preferred — they are identical to the per-category surfaces but each carries
    a matched `alerts` list, so the agentic loop / memory become alert-informed.
    Falls back to the per-category flat file when no tagged file is present
    (preserves plain `main_attack.py --auto` behavior when ZAP hasn't run).

    Cookie entries have no URL field of their own (attack_surface/_storage.py's
    "cookies" category is name/value/flags only) — state/environment.py's
    Environment needs one of target_url/url/base_url/action_full/source_url to
    resolve a target, so `target_url` is injected onto each cookie entry here.
    """
    surfaces = _load_tagged_surfaces(output_dir, surface_type)

    if not surfaces:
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
