## memory/semantic.py


from __future__ import annotations
import json
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .interfaces import MemoryStore
from .models import SemanticEntry

logger = logging.getLogger(__name__)


class SemanticMemoryStore(MemoryStore[SemanticEntry]):
    """Fact store with target scoping and confidence tracking."""

    @property
    def storage_path(self) -> Path:
        """Public accessor for the store's persistence file."""
        return self._dir / "semantic.json"

    def __init__(self, storage_dir: Path):
        self._dir = storage_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._entries: Dict[str, SemanticEntry] = {}
        self._index_by_target: Dict[str, List[str]] = {}
        self._index_by_key: Dict[str, List[str]] = {}
        self._owner_session_id: str | None = None
        self._scan_label: str | None = None
        logger.debug("SemanticMemoryStore initialized: %s", self._dir.absolute())

    def set_directory(self, new_dir: Path) -> None:
        self._dir = new_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        logger.debug("Semantic directory changed to: %s", self._dir.absolute())

    def set_owner(self, session_id: str, scan_label: str | None = None) -> None:
        self._owner_session_id = session_id
        self._scan_label = scan_label

    def get_owner(self) -> tuple[str | None, str | None]:
        return self._owner_session_id, self._scan_label

    def _reindex(self, entry: SemanticEntry) -> None:
        target = entry.target or "__global__"
        self._index_by_target.setdefault(target, []).append(entry.id)
        self._index_by_key.setdefault(entry.key, []).append(entry.id)

    async def add(self, entry: SemanticEntry) -> str:
        if self._owner_session_id and entry.source_session and entry.source_session != self._owner_session_id:
            raise ValueError(
                f"Semantic owner mismatch: expected session {self._owner_session_id[:8]}, "
                f"got {entry.source_session[:8]}"
            )
        if self._owner_session_id and not entry.source_session and entry.target is not None:
            entry.source_session = self._owner_session_id
        if self._scan_label and not entry.scan_label and entry.target is not None:
            entry.scan_label = self._scan_label

        self._entries[entry.id] = entry
        self._reindex(entry)
        logger.debug("Semantic entry added: key=%s, target=%s, total=%d",
                      entry.key, entry.target, len(self._entries))
        return entry.id

    async def upsert(self, entry: SemanticEntry) -> str:
        existing = await self.find_fact(entry.target, entry.key)
        if existing:
            if entry.confidence >= existing.confidence:
                existing.value = entry.value
                existing.confidence = entry.confidence
                existing.evidence = list(set(existing.evidence + entry.evidence))
                existing.updated_at = datetime.now(timezone.utc)
                existing.source_session = entry.source_session
                return existing.id
            else:
                existing.evidence = list(set(existing.evidence + entry.evidence))
                return existing.id
        return await self.add(entry)

    async def find_fact(self, target: str | None, key: str) -> Optional[SemanticEntry]:
        t = target or "__global__"
        target_ids = set(self._index_by_target.get(t, []))
        key_ids = set(self._index_by_key.get(key, []))
        common = target_ids & key_ids
        for eid in common:
            entry = self._entries.get(eid)
            if entry and entry.superseded_by is None:
                return entry
        return None

    async def get(self, entry_id: str) -> Optional[SemanticEntry]:
        return self._entries.get(entry_id)

    async def query(
        self,
        filters: Dict[str, Any] | None = None,
        limit: int | None = None,
        order_desc: bool = True,
    ) -> List[SemanticEntry]:
        results = [e for e in self._entries.values() if e.superseded_by is None]
        if filters:
            for key, val in filters.items():
                results = [e for e in results if getattr(e, key, None) == val]
        results.sort(key=lambda e: e.confidence, reverse=order_desc)
        if limit:
            results = results[:limit]
        return results

    async def get_target_facts(self, target: str) -> List[SemanticEntry]:
        target_entries = await self.query(filters={"target": target})
        global_entries = await self.query(filters={"target": None})
        return target_entries + global_entries

    async def update(self, entry_id: str, updates: Dict[str, Any]) -> Optional[SemanticEntry]:
        entry = self._entries.get(entry_id)
        if not entry:
            return None
        for k, v in updates.items():
            if hasattr(entry, k):
                setattr(entry, k, v)
        entry.updated_at = datetime.now(timezone.utc)
        return entry

    async def delete(self, entry_id: str) -> bool:
        return self._entries.pop(entry_id, None) is not None

    async def count(self) -> int:
        return len([e for e in self._entries.values() if e.superseded_by is None])

    async def persist(self) -> None:
        if not self._entries:
            logger.info("Semantic: No entries to persist")
            return

        self._dir.mkdir(parents=True, exist_ok=True)
        path = self._dir / "semantic.json"
        data = [e.model_dump(mode="json") for e in self._entries.values()]
        try:
            await asyncio.to_thread(self._write_json_atomic, path, data)
        except OSError as e:
            logger.warning("Semantic: Failed to persist %d entries to %s: %s", len(data), path, e)
            return
        logger.info("Semantic: Persisted %d entries to %s", len(data), path)

    @staticmethod
    def _write_json_atomic(path: Path, data: list) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with open(tmp_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
            f.flush()
        tmp_path.replace(path)

    async def load_from_disk(self) -> None:
        path = self._dir / "semantic.json"
        if not path.exists():
            logger.debug("Semantic: No existing file at %s", path)
            return
        try:
            text = await asyncio.to_thread(path.read_text)
            items = json.loads(text)
            for item in items:
                entry = SemanticEntry.model_validate(item)
                if self._owner_session_id and entry.source_session and entry.source_session != self._owner_session_id:
                    logger.warning(
                        "Semantic: skipping foreign entry %s from session %s (owner %s)",
                        entry.id[:8],
                        entry.source_session[:8],
                        self._owner_session_id[:8],
                    )
                    continue
                self._entries[entry.id] = entry
                self._reindex(entry)
            logger.info("Semantic: Loaded %d entries from %s", len(items), path)
        except Exception as e:
            logger.warning("Failed loading semantic store: %s", e)

    async def load_base_knowledge(self, yaml_data: List[Dict]) -> None:
        for item in yaml_data:
            entry = SemanticEntry.model_validate(item)
            await self.upsert(entry)
        logger.info("Semantic: Loaded %d base knowledge entries", len(yaml_data))

    async def clear(self) -> None:
        count = len(self._entries)
        self._entries.clear()
        self._index_by_target.clear()
        self._index_by_key.clear()
        logger.debug("Semantic: Cleared %d entries", count)