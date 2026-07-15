## memory/procedural.py

from __future__ import annotations
import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from memory.interfaces import MemoryStore
from memory.models import ProceduralEntry

logger = logging.getLogger(__name__)


class ProceduralMemoryStore(MemoryStore[ProceduralEntry]):
    """Skill/pattern store backed by YAML."""

    @property
    def storage_path(self) -> Path:
        """Public accessor for the store's persistence file."""
        return self._dir / "procedural_learned.yaml"

    def __init__(self, storage_dir: Path):
        self._dir = storage_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._entries: Dict[str, ProceduralEntry] = {}
        self._owner_session_id: str | None = None
        self._scan_label: str | None = None
        logger.debug("ProceduralMemoryStore initialized: %s", self._dir.absolute())

    def set_directory(self, new_dir: Path) -> None:
        self._dir = new_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        logger.debug("Procedural directory changed to: %s", self._dir.absolute())

    def set_owner(self, session_id: str, scan_label: str | None = None) -> None:
        self._owner_session_id = session_id
        self._scan_label = scan_label

    def get_owner(self) -> tuple[str | None, str | None]:
        return self._owner_session_id, self._scan_label

    async def add(self, entry: ProceduralEntry) -> str:
        if self._owner_session_id and entry.owner_session_id and entry.owner_session_id != self._owner_session_id:
            raise ValueError(
                f"Procedural owner mismatch: expected session {self._owner_session_id[:8]}, "
                f"got {entry.owner_session_id[:8]}"
            )
        if self._scan_label and not entry.scan_label and entry.owner_session_id:
            entry.scan_label = self._scan_label
        self._entries[entry.id] = entry
        return entry.id

    async def get(self, entry_id: str) -> Optional[ProceduralEntry]:
        return self._entries.get(entry_id)

    async def query(
        self,
        filters: Dict[str, Any] | None = None,
        limit: int | None = None,
        order_desc: bool = True,
    ) -> List[ProceduralEntry]:
        results = list(self._entries.values())
        if filters:
            for key, val in filters.items():
                results = [e for e in results if getattr(e, key, None) == val]
        results.sort(key=lambda e: e.avg_effectiveness, reverse=order_desc)
        if limit:
            results = results[:limit]
        return results

    async def get_applicable(
        self,
        surface_type: str,
        waf_vendor: str | None = None,
        tech_stack: List[str] | None = None,
        allowed_skill_ids: set[str] | None = None,
        facts: Dict[str, Any] | None = None,
    ) -> List[ProceduralEntry]:
        applicable = []
        for entry in self._entries.values():
            if not self._matches_scope(
                        entry,
                        surface_type,
                        waf_vendor,
                        tech_stack or [],
                        allowed_skill_ids,
                        facts or {},
                    ):
                continue
            applicable.append(entry)
        applicable.sort(key=lambda e: e.avg_effectiveness, reverse=True)
        return applicable

    @staticmethod
    def _matches_scope(
        entry: ProceduralEntry,
        surface_type: str,
        waf: str | None,
        tech: List[str],
        allowed_skill_ids: set[str] | None,
        facts: Dict[str, Any],
    ) -> bool:
        if allowed_skill_ids is not None and entry.id not in allowed_skill_ids:
            return False
        if "*" not in entry.surface_types and surface_type not in entry.surface_types:
            return False
        if waf and "*" not in entry.waf_vendors and waf not in entry.waf_vendors:
            return False
        if tech and "*" not in entry.tech_stacks:
            tech_lower = {str(item).lower() for item in tech}
            expected = {item.lower() for item in entry.tech_stacks}
            if tech_lower.isdisjoint(expected):
                return False
        if not ProceduralMemoryStore._conditions_match(entry.conditions, facts):
            return False
        return True

    @staticmethod
    def _conditions_match(conditions: List[str], facts: Dict[str, Any]) -> bool:
        for condition in conditions:
            if not ProceduralMemoryStore._evaluate_condition(condition, facts):
                return False
        return True

    @staticmethod
    def _evaluate_condition(condition: str, facts: Dict[str, Any]) -> bool:
        condition = condition.strip()
        if not condition:
            return True

        for operator in (" contains ", " == ", " != "):
            if operator in condition:
                key, raw_expected = condition.split(operator, 1)
                key = key.strip()
                expected = yaml.safe_load(raw_expected.strip())
                actual = facts.get(key)

                if operator == " == ":
                    return actual == expected
                if operator == " != ":
                    return actual != expected
                if operator == " contains ":
                    if isinstance(actual, list):
                        return expected in actual
                    if isinstance(actual, str):
                        return str(expected).lower() in actual.lower()
                    return False

        value = facts.get(condition)
        return bool(value)

    async def record_outcome(self, entry_id: str, success: bool) -> None:
        entry = self._entries.get(entry_id)
        if not entry:
            return
        if self._owner_session_id:
            entry.owner_session_id = self._owner_session_id
        if self._scan_label:
            entry.scan_label = self._scan_label
        entry.times_used += 1
        if success:
            entry.success_count += 1
        else:
            entry.failure_count += 1
        if entry.times_used > 0:
            entry.avg_effectiveness = entry.success_count / entry.times_used
        entry.last_used = datetime.now(timezone.utc)
        entry.updated_at = datetime.now(timezone.utc)

    async def update(self, entry_id: str, updates: Dict[str, Any]) -> Optional[ProceduralEntry]:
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
        return len(self._entries)

    async def persist(self) -> None:
        if not self._entries:
            logger.info("Procedural: No entries to persist")
            return

        self._dir.mkdir(parents=True, exist_ok=True)
        path = self._dir / "procedural_learned.yaml"
        data = {"skills": [e.model_dump(mode="json") for e in self._entries.values()]}
        try:
            await asyncio.to_thread(self._write_yaml_atomic, path, data)
        except OSError as e:
            logger.warning("Procedural: Failed to persist %d entries to %s: %s", len(self._entries), path, e)
            return
        logger.info("Procedural: Persisted %d entries to %s", len(self._entries), path)

    @staticmethod
    def _write_yaml_atomic(path: Path, data: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with open(tmp_path, "w") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)
            f.flush()
        tmp_path.replace(path)

    async def load_from_disk(self) -> None:
        for name in ["procedural_learned.yaml", "procedural_base.yaml"]:
            path = self._dir / name
            if path.exists():
                await self._load_yaml(path)

    async def load_base(self, path: Path) -> None:
        if path.exists():
            await self._load_yaml(path)

    async def _load_yaml(self, path: Path) -> None:
        try:
            text = await asyncio.to_thread(path.read_text)
            data = yaml.safe_load(text) or {}
            count = 0
            for item in data.get("skills", []):
                entry = ProceduralEntry.model_validate(item)
                if self._owner_session_id and entry.owner_session_id and entry.owner_session_id != self._owner_session_id:
                    logger.warning(
                        "Procedural: skipping foreign skill %s from session %s (owner %s)",
                        entry.id,
                        entry.owner_session_id[:8],
                        self._owner_session_id[:8],
                    )
                    continue
                if entry.id not in self._entries:
                    self._entries[entry.id] = entry
                    count += 1
            logger.info("Procedural: Loaded %d skills from %s", count, path.name)
        except Exception as e:
            logger.warning("Failed loading %s: %s", path, e)

    async def clear(self) -> None:
        count = len(self._entries)
        self._entries.clear()
        logger.debug("Procedural: Cleared %d entries", count)