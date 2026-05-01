### _storage.py

import os
import json
from typing import List, Union, Dict

from ._config import SURFACES_DIR, log

_surfaces: Dict[str, Union[list, dict]] = {}
_cache_loaded: bool = False


def _surface_path(name: str) -> str:
    return os.path.join(SURFACES_DIR, f"{name}.json")


def _load_surfaces_cache():
    global _surfaces, _cache_loaded
    if _cache_loaded:
        return
    if not os.path.isdir(SURFACES_DIR):
        return
    loaded = 0
    for fname in os.listdir(SURFACES_DIR):
        if not fname.endswith(".json"):
            continue
        name = fname[:-5]
        try:
            with open(os.path.join(SURFACES_DIR, fname), "r") as f:
                _surfaces[name] = json.load(f)
            loaded += 1
        except Exception as e:
            log.warning(f"  ⚠ Could not load {fname}: {e}")
    if loaded:
        _cache_loaded = True
        log.info(f"  📦 Loaded {loaded} surfaces from {SURFACES_DIR}")


def _save_surfaces_cache():
    saved = 0
    total_bytes = 0
    for name, data in _surfaces.items():
        path = _surface_path(name)
        try:
            with open(path, "w") as f:
                json.dump(data, f, indent=2, default=str)
            total_bytes += os.path.getsize(path)
            saved += 1
        except Exception as e:
            log.warning(f"  ⚠ Could not save {name}.json: {e}")
    log.info(f"  💾 Saved {saved} surfaces to {SURFACES_DIR}")
    log.info(f"     Total size: {total_bytes / (1024 * 1024):.2f} MB")


def get_attack_surface(name: str) -> Union[list, dict]:
    global _cache_loaded
    if not _cache_loaded:
        _load_surfaces_cache()
    # Try in-memory first, then load from individual file
    if name in _surfaces:
        return _surfaces[name]
    path = _surface_path(name)
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                _surfaces[name] = json.load(f)
            return _surfaces[name]
        except Exception as e:
            log.warning(f"  ⚠ Could not load {name}.json: {e}")
    log.warning(f"  ⚠ Surface '{name}' not found or empty.")
    return []


def list_available_surfaces() -> List[str]:
    global _cache_loaded
    if not _cache_loaded:
        _load_surfaces_cache()
    # Also check what files exist on disk in case memory is partially populated
    if os.path.isdir(SURFACES_DIR):
        disk = {f[:-5] for f in os.listdir(SURFACES_DIR) if f.endswith(".json")}
        return sorted(disk | set(_surfaces.keys()))
    return list(_surfaces.keys())


def clear_surfaces_cache():
    global _surfaces, _cache_loaded
    if os.path.isdir(SURFACES_DIR):
        for fname in os.listdir(SURFACES_DIR):
            if fname.endswith(".json"):
                try:
                    os.remove(os.path.join(SURFACES_DIR, fname))
                except Exception:
                    pass
    _surfaces = {}
    _cache_loaded = False
    log.info(f"  🗑️ Cleared cache: {SURFACES_DIR}")


