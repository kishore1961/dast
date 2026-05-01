## events.py

## observability/events.py
from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from observability.interfaces import ObservabilityBackend

logger = logging.getLogger(__name__)


class EventType(str, Enum):
    SCAN_STARTED = "scan.started"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    TOOL_SELECTED = "tool.selected"
    TOOL_STARTED = "tool.started"
    TOOL_COMPLETED = "tool.completed"
    TOOL_FAILED = "tool.failed"
    FINDING_DISCOVERED = "finding.discovered"
    MEMORY_UPDATED = "memory.updated"
    STATE_CHANGED = "state.changed"
    SESSION_CREATED = "session.created"
    SESSION_PAUSED = "session.paused"
    SESSION_RESUMED = "session.resumed"
    ERROR_OCCURRED = "error.occurred"


class Event:
    __slots__ = (
        "id", "timestamp", "trace_id", "span_id",
        "event_type", "payload",
    )

    def __init__(self, event_type: EventType, payload: Dict[str, Any],
                 trace_id: str = "", span_id: str = ""):
        self.id = str(uuid4())
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.trace_id = trace_id
        self.span_id = span_id
        self.event_type = event_type
        self.payload = payload

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "event_type": self.event_type.value,
            "payload": self.payload,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


# ── Backends ──────────────────────────────────────────

class FileBackend(ObservabilityBackend):
    def __init__(self, directory: Path):
        self._dir = directory
        self._dir.mkdir(parents=True, exist_ok=True)
        self._file = open(self._dir / "events.jsonl", "a")

    async def write_event(self, event: Event) -> None:
        self._file.write(event.to_json() + "\n")

    async def flush(self) -> None:
        self._file.flush()

    async def close(self) -> None:
        self._file.close()


class ConsoleBackend(ObservabilityBackend):
    ICONS = {
        EventType.SCAN_STARTED: "[START]",
        EventType.SCAN_COMPLETED: "[DONE]",
        EventType.SCAN_FAILED: "[FAIL]",
        EventType.TOOL_SELECTED: "[TOOL]",
        EventType.TOOL_STARTED: "[>>]",
        EventType.TOOL_COMPLETED: "[OK]",
        EventType.TOOL_FAILED: "[ERR]",
        EventType.FINDING_DISCOVERED: "[FIND]",
        EventType.ERROR_OCCURRED: "[WARN]",
    }

    async def write_event(self, event: Event) -> None:
        icon = self.ICONS.get(event.event_type, "•")
        summary = event.payload.get("summary", event.payload.get("tool", ""))
        logger.info("%s [%s] %s", icon, event.event_type.value, summary)

    async def flush(self) -> None:
        pass

    async def close(self) -> None:
        pass


# ── Emitter ───────────────────────────────────────────

class EventEmitter:
    def __init__(self, backends: List[ObservabilityBackend] | None = None):
        self._backends: List[ObservabilityBackend] = backends or []
        self._tracer_ref: Any = None  # set by Tracer after init

    def set_tracer(self, tracer: Any) -> None:
        self._tracer_ref = tracer

    async def emit(self, event_type: EventType,
                   payload: Dict[str, Any] | None = None) -> Event:
        trace_id = ""
        span_id = ""
        if self._tracer_ref:
            ctx = self._tracer_ref.current_context()
            trace_id = ctx.trace_id
            span_id = ctx.span_id

        event = Event(event_type, payload or {}, trace_id, span_id)
        for backend in self._backends:
            try:
                await backend.write_event(event)
            except Exception as e:
                logger.warning("Backend %s failed: %s",
                               backend.__class__.__name__, e)
        return event

    async def flush(self) -> None:
        for b in self._backends:
            await b.flush()

    async def close(self) -> None:
        await self.flush()
        for b in self._backends:
            await b.close()