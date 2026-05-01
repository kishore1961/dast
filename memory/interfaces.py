## memory/interfaces.py

from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any, Dict, Generic, List, Optional, TypeVar

T = TypeVar("T")


class MemoryStore(ABC, Generic[T]):

    @abstractmethod
    async def add(self, entry: T) -> str:
        ...

    @abstractmethod
    async def get(self, entry_id: str) -> Optional[T]:
        ...

    @abstractmethod
    async def query(
        self,
        filters: Dict[str, Any] | None = None,
        limit: int | None = None,
        order_desc: bool = True,
    ) -> List[T]:
        ...

    @abstractmethod
    async def update(self, entry_id: str, updates: Dict[str, Any]) -> Optional[T]:
        ...

    @abstractmethod
    async def delete(self, entry_id: str) -> bool:
        ...

    @abstractmethod
    async def count(self) -> int:
        ...

    @abstractmethod
    async def persist(self) -> None:
        ...

    @abstractmethod
    async def load_from_disk(self) -> None:
        ...

    @abstractmethod
    async def clear(self) -> None:
        ...


class MemoryRetriever(ABC):

    @abstractmethod
    async def get_relevant_context(
        self,
        session_id: str,
        target: str | None = None,
        surface_type: str | None = None,
        max_tokens: int = 4000,
    ) -> str:
        ...