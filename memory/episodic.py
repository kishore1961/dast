## memory/episodic.py

from __future__ import annotations
import json
import asyncio
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from memory.interfaces import MemoryStore
from memory.models import EpisodicEntry

logger = logging.getLogger(__name__)


class EpisodicMemoryStore(MemoryStore[EpisodicEntry]):
    """Append-only event store backed by JSONL file."""

    def __init__(self, storage_dir: Path):
        self._dir = storage_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._entries: Dict[str, EpisodicEntry] = {}
        self._sequence = 0
        self._owner_session_id: str | None = None
        self._scan_label: str | None = None
        logger.debug("EpisodicMemoryStore initialized: %s", self._dir.absolute())

    def set_directory(self, new_dir: Path) -> None:
        """Change storage directory."""
        self._dir = new_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        logger.debug("Episodic directory changed to: %s", self._dir.absolute())

    def set_owner(self, session_id: str, scan_label: str | None = None) -> None:
        self._owner_session_id = session_id
        self._scan_label = scan_label

    def get_owner(self) -> tuple[str | None, str | None]:
        return self._owner_session_id, self._scan_label

    async def add(self, entry: EpisodicEntry) -> str:
        if self._owner_session_id and entry.session_id and entry.session_id != self._owner_session_id:
            raise ValueError(
                f"Episodic owner mismatch: expected session {self._owner_session_id}, "
                f"got {entry.session_id}"
            )
        if not entry.session_id and self._owner_session_id:
            entry.session_id = self._owner_session_id
        if self._scan_label and not entry.scan_label:
            entry.scan_label = self._scan_label

        self._sequence += 1
        entry.sequence = self._sequence
        self._entries[entry.id] = entry
        logger.debug("Episodic entry added: id=%s, category=%s, tool=%s, total=%d",
                      entry.id[:8], entry.category.value, entry.tool_name, len(self._entries))
        return entry.id

    async def get(self, entry_id: str) -> Optional[EpisodicEntry]:
        return self._entries.get(entry_id)

    async def query(
        self,
        filters: Dict[str, Any] | None = None,
        limit: int | None = None,
        order_desc: bool = True,
    ) -> List[EpisodicEntry]:
        results = list(self._entries.values())

        if filters:
            for key, val in filters.items():
                results = [
                    e for e in results
                    if getattr(e, key, None) == val
                ]

        results.sort(key=lambda e: e.sequence, reverse=order_desc)

        if limit:
            results = results[:limit]
        return results

    async def update(self, entry_id: str, updates: Dict[str, Any]) -> Optional[EpisodicEntry]:
        entry = self._entries.get(entry_id)
        if not entry:
            return None
        for k, v in updates.items():
            if hasattr(entry, k):
                setattr(entry, k, v)
        return entry

    async def delete(self, entry_id: str) -> bool:
        return self._entries.pop(entry_id, None) is not None

    async def count(self) -> int:
        return len(self._entries)

    def _path(self) -> Path:
        """Always use simple 'episodic.jsonl' filename."""
        return self._dir / "episodic.jsonl"

    @property
    def storage_path(self) -> Path:
        """Public accessor for the store's persistence file (see _path())."""
        return self._path()

    async def persist(self) -> None:
        if not self._entries:
            logger.info("Episodic: No entries to persist")
            return

        self._dir.mkdir(parents=True, exist_ok=True)

        # Combine all entries into single file
        all_entries = sorted(self._entries.values(), key=lambda x: x.sequence)
        path = self._path()
        lines = [e.model_dump_json() for e in all_entries]
        try:
            await asyncio.to_thread(self._write_lines_atomic, path, lines)
        except OSError as e:
            logger.warning("Episodic: Failed to persist %d entries to %s: %s", len(all_entries), path, e)
            return
        logger.info("Episodic: Persisted %d entries to %s", len(all_entries), path)

    @staticmethod
    def _write_lines_atomic(path: Path, lines: List[str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            for line in lines:
                f.write(line + "\n")
            f.flush()
        tmp_path.replace(path)

    async def load_from_disk(self, session_id: str | None = None) -> None:
        """Load from single episodic.jsonl file."""
        path = self._path()
        if path.exists():
            await self._load_file(path)

    async def _load_file(self, path: Path) -> None:
        try:
            text = await asyncio.to_thread(path.read_text, encoding="utf-8")
            count = 0
            for line in text.strip().split("\n"):
                if line:
                    entry = EpisodicEntry.model_validate_json(line)
                    if self._owner_session_id and entry.session_id and entry.session_id != self._owner_session_id:
                        logger.warning(
                            "Episodic: skipping foreign entry %s from session %s (owner %s)",
                            entry.id[:8],
                            entry.session_id[:8],
                            self._owner_session_id[:8],
                        )
                        continue
                    self._entries[entry.id] = entry
                    self._sequence = max(self._sequence, entry.sequence)
                    count += 1
            logger.info("Episodic: Loaded %d entries from %s", count, path.name)
        except Exception as e:
            logger.warning("Failed loading %s: %s", path, e)

    async def clear(self) -> None:
        count = len(self._entries)
        self._entries.clear()
        self._sequence = 0
        logger.debug("Episodic: Cleared %d entries", count)

    async def query_session(self, session_id: str,
                            limit: int | None = None) -> List[EpisodicEntry]:
        return await self.query(filters={"session_id": session_id}, limit=limit)

    async def recent(self, session_id: str, n: int = 10) -> List[EpisodicEntry]:
        return await self.query(
            filters={"session_id": session_id},
            limit=n, order_desc=True,
        )