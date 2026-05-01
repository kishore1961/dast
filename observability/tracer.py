##  tracer.py

from __future__ import annotations
import contextvars
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import AsyncIterator, Optional
from uuid import uuid4

from observability.events import EventEmitter, EventType


@dataclass
class TraceContext:
    trace_id: str = field(default_factory=lambda: str(uuid4()))
    span_id: str = field(default_factory=lambda: str(uuid4()))
    parent_span_id: Optional[str] = None

    def child(self) -> TraceContext:
        return TraceContext(
            trace_id=self.trace_id,
            span_id=str(uuid4()),
            parent_span_id=self.span_id,
        )


_current_ctx: contextvars.ContextVar[TraceContext] = contextvars.ContextVar(
    "trace_context"
)


class Tracer:
    def __init__(self, emitter: EventEmitter, enabled: bool = True):
        self._emitter = emitter
        self._enabled = enabled
        emitter.set_tracer(self)

    def new_trace(self) -> TraceContext:
        ctx = TraceContext()
        _current_ctx.set(ctx)
        return ctx

    def current_context(self) -> TraceContext:
        try:
            return _current_ctx.get()
        except LookupError:
            return self.new_trace()

    @asynccontextmanager
    async def span(self, name: str) -> AsyncIterator[TraceContext]:
        if not self._enabled:
            yield self.current_context()
            return

        parent = self.current_context()
        child = parent.child()
        _current_ctx.set(child)

        start = time.monotonic()
        await self._emitter.emit(EventType.TOOL_STARTED, {
            "span": name,
            "trace_id": child.trace_id,
            "span_id": child.span_id,
            "parent_span_id": child.parent_span_id,
        })
        try:
            yield child
        finally:
            duration = (time.monotonic() - start) * 1000
            await self._emitter.emit(EventType.TOOL_COMPLETED, {
                "span": name,
                "duration_ms": round(duration, 2),
                "span_id": child.span_id,
            })
            _current_ctx.set(parent)