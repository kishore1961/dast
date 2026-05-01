## interfaces.py

from __future__ import annotations
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from events import Event


class ObservabilityBackend(ABC):

    @abstractmethod
    async def write_event(self, event: Event) -> None:
        ...

    @abstractmethod
    async def flush(self) -> None:
        ...

    @abstractmethod
    async def close(self) -> None:
        ...