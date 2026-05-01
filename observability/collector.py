## collector.py

from __future__ import annotations
import time
import json
from collections import defaultdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List


class MetricType(str, Enum):
    COUNTER = "counter"
    HISTOGRAM = "histogram"
    GAUGE = "gauge"


class MetricsCollector:
    def __init__(self, enabled: bool = True):
        self._enabled = enabled
        self._counters: Dict[str, float] = defaultdict(float)
        self._histograms: Dict[str, List[float]] = defaultdict(list)
        self._gauges: Dict[str, float] = {}
        self._start_time = time.monotonic()

    def increment(self, name: str, value: float = 1.0) -> None:
        if self._enabled:
            self._counters[name] += value

    def observe(self, name: str, value: float) -> None:
        if self._enabled:
            self._histograms[name].append(value)

    def set_gauge(self, name: str, value: float) -> None:
        if self._enabled:
            self._gauges[name] = value

    def get_counter(self, name: str) -> float:
        return self._counters.get(name, 0)

    def get_histogram_summary(self, name: str) -> Dict[str, float]:
        values = self._histograms.get(name, [])
        if not values:
            return {"count": 0}
        return {
            "count": len(values),
            "min": min(values),
            "max": max(values),
            "avg": sum(values) / len(values),
            "sum": sum(values),
        }

    def snapshot(self) -> Dict[str, Any]:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "uptime_seconds": round(time.monotonic() - self._start_time, 2),
            "counters": dict(self._counters),
            "histograms": {
                k: self.get_histogram_summary(k)
                for k in self._histograms
            },
            "gauges": dict(self._gauges),
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.snapshot(), f, indent=2, default=str)

    def reset(self) -> None:
        self._counters.clear()
        self._histograms.clear()
        self._gauges.clear()
        self._start_time = time.monotonic()