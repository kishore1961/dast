## _storage.py
#
# Writes recon output under Output/<hostname>/recon/, mirroring how
# attack_surface/_storage.py writes per-surface files under Output/<hostname>/attack_surface/.
# Reuses scan/layout.py's atomic-write helper rather than re-implementing it (see
# reconnaissance/README.md section 6, "Reuse, don't reinvent").

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

from scan.layout import write_json_atomic

from ._config import domain_dir, log


def save_technique_result(target: str, domain: str, technique: str, data: Dict[str, Any]) -> str:
    """Write Output/<hostname>/recon/<domain>/<technique>.json. Returns the path written."""
    path = Path(domain_dir(target, domain)) / f"{technique}.json"
    write_json_atomic(path, data)
    log.info(f"  saved {domain}/{technique} -> {path}")
    return str(path)


def save_consolidated(target: str, domain: str, data: Dict[str, Any]) -> str:
    """Write Output/<hostname>/recon/<domain>.json — the single consolidated result for
    a whole recon domain (e.g. web_application.json), sitting alongside the
    Output/<hostname>/recon/<domain>/ per-technique files."""
    from ._config import output_dir_for

    path = Path(output_dir_for(target)) / f"{domain}.json"
    write_json_atomic(path, data)
    log.info(f"  saved consolidated {domain} -> {path}")
    return str(path)


def load_technique_result(target: str, domain: str, technique: str) -> Dict[str, Any] | None:
    import json

    path = Path(domain_dir(target, domain)) / f"{technique}.json"
    if not path.exists():
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        log.warning(f"  ⚠ Could not load {path}: {e}")
        return None
