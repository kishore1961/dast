"""File-based cache for ZAP active-scan results — no database, plain JSON files.

Keyed by the target's hostname, the cache persists ZAP alerts under a single
directory (default: <repo>/.zap_cache/<hostname>.json) that survives clearing
Output/. When a website has already been scanned, callers can reuse the stored
alerts and skip the (slow) active scan instead of recomputing it.

Typical use (see run_e2e.py STEP 0b):

    cache = ZapScanCache()
    alerts = cache.get_alerts(target_url, max_age_hours=24)   # None on miss/stale
    if alerts is None:
        ...run ZAPScanner...            # miss -> scan
        cache.put(target_url, alerts)   # then populate the cache
    # else: reuse `alerts`, no scan
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / ".zap_cache"


def cache_key(target_url: str) -> str:
    """Normalize a target URL/host to a stable, filesystem-safe cache key.
    http://Testfire.NET:80/login -> 'testfire.net_80' ; bare hosts work too."""
    netloc = urlparse(target_url).netloc or urlparse("//" + target_url).netloc or target_url
    netloc = netloc.split("@")[-1].strip().lower()  # drop any user:pass@
    return re.sub(r"[^a-z0-9._-]", "_", netloc).strip("_") or "unknown"


class ZapScanCache:
    """Plain-JSON cache of ZAP active-scan alerts, keyed by hostname."""

    def __init__(self, cache_dir: Optional[Path | str] = None) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, target_url: str) -> Path:
        return self.cache_dir / f"{cache_key(target_url)}.json"

    # ── reads ────────────────────────────────────────────────────────────
    def get(self, target_url: str, max_age_hours: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Return the full cache entry ({target, hostname, scanned_at, alert_count,
        alerts, meta}) for this host, or None on miss / unreadable / stale."""
        path = self.path_for(target_url)
        if not path.exists():
            return None
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        if max_age_hours is not None and self._age_hours(entry) > max_age_hours:
            return None
        return entry

    def get_alerts(self, target_url: str, max_age_hours: Optional[float] = None) -> Optional[List[Dict[str, Any]]]:
        """Cached alert list for this host, or None on miss/stale."""
        entry = self.get(target_url, max_age_hours=max_age_hours)
        return entry.get("alerts") if entry else None

    def has(self, target_url: str, max_age_hours: Optional[float] = None) -> bool:
        return self.get(target_url, max_age_hours=max_age_hours) is not None

    # ── writes ───────────────────────────────────────────────────────────
    def put(self, target_url: str, alerts: List[Dict[str, Any]],
            meta: Optional[Dict[str, Any]] = None) -> Path:
        """Store this host's alerts. Written atomically (.tmp + replace)."""
        entry = {
            "target": target_url,
            "hostname": cache_key(target_url),
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "alert_count": len(alerts),
            "alerts": alerts,
            "meta": meta or {},
        }
        path = self.path_for(target_url)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(entry, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        return path

    def invalidate(self, target_url: str) -> bool:
        """Drop this host's cache entry. Returns True if something was removed."""
        path = self.path_for(target_url)
        if path.exists():
            path.unlink()
            return True
        return False

    def list_entries(self) -> List[Dict[str, Any]]:
        out = []
        for p in sorted(self.cache_dir.glob("*.json")):
            try:
                e = json.loads(p.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            out.append({"hostname": e.get("hostname"), "target": e.get("target"),
                        "scanned_at": e.get("scanned_at"), "alert_count": e.get("alert_count")})
        return out

    # ── helpers ──────────────────────────────────────────────────────────
    @staticmethod
    def _age_hours(entry: Dict[str, Any]) -> float:
        ts = entry.get("scanned_at")
        if not ts:
            return float("inf")
        try:
            scanned = datetime.fromisoformat(ts)
        except ValueError:
            return float("inf")
        if scanned.tzinfo is None:
            scanned = scanned.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - scanned).total_seconds() / 3600.0
