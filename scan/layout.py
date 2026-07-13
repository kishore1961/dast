"""Filesystem/run-id layout helpers for the agentic pipeline (main_attack.py / parallel.py).

This module was missing entirely as committed — main_attack.py and parallel.py
imported `scan.layout` but no `scan/` package existed anywhere in the repo, so
neither script could even start. These are plumbing utilities reconstructed
from how their call sites use them (run-id/slug formatting, atomic JSON
writes), not new scanning/attack logic.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse
from uuid import uuid4


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def slugify(text: str, default: str = "default") -> str:
    """Convert arbitrary text into a filesystem-safe slug."""
    if not text:
        return default
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", text).strip("-").lower()
    return slug or default


def target_folder_from_url(url: str, default: str = "default") -> str:
    """Resolve a target URL to its hostname, matching the Output/<hostname>/ convention main.py uses."""
    hostname = urlparse(url).netloc
    return slugify(hostname, default=default) if hostname else default


def build_run_id(mode: str, label: str = "") -> str:
    """Build a sortable, unique run id: <timestamp>_<mode>[_<label>]_<short-uuid>."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    parts = [timestamp, mode]
    if label:
        parts.append(slugify(label))
    parts.append(uuid4().hex[:8])
    return "_".join(parts)


def write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    """Write JSON to `path` atomically (write to a temp file, then rename)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + f".tmp-{os.getpid()}")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    os.replace(tmp_path, path)


def update_latest_pointer(mode_root: Path, data: Dict[str, Any]) -> None:
    """Write `data` to <mode_root>/latest.json so callers can find the most recent run."""
    write_json_atomic(Path(mode_root) / "latest.json", data)
