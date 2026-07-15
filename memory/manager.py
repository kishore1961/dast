## memory/manager.py

from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from config.schema import MemoryConfig
from observability.events import EventEmitter, EventType
from memory.models import (
    EpisodicEntry, SemanticEntry, ProceduralEntry,
    Finding, EventCategory, SemanticCategory, Severity,
)

from memory.episodic import EpisodicMemoryStore
from memory.semantic import SemanticMemoryStore
from memory.procedural import ProceduralMemoryStore
from memory.working import WorkingMemory

logger = logging.getLogger(__name__)


class MemoryManager:
    """Unified interface coordinating all three memory systems."""

    def __init__(self, config: MemoryConfig, emitter: EventEmitter,
                 debug_dir: Path | None = None,
                 iterations_dir: Path | None = None):
        self.config = config
        self._emitter = emitter
        self._base_data_dir: Optional[Path] = None

        storage = config.storage_dir
        self.episodic = EpisodicMemoryStore(storage / "episodic")
        self.semantic = SemanticMemoryStore(storage / "semantic")
        self.procedural = ProceduralMemoryStore(storage / "procedural")
        self.working = WorkingMemory(max_tokens=config.working_memory_max_tokens)

        self._session_id: str = ""
        self._sequence: int = 0
        self._findings: List[Finding] = []

        self._debug_dir = debug_dir or Path("debug")
        self._debug_dir.mkdir(parents=True, exist_ok=True)
        self._iterations_dir = iterations_dir or (self._debug_dir.parent / "iterations")
        self._iterations_dir.mkdir(parents=True, exist_ok=True)
        self._debug_counter = 0

        self._auto_save_interval = 1
        self._operations_since_save = 0

    async def initialize(self, session_id: str,
                         target: str | None = None,
                         surface_type: str | None = None,
                         base_data_dir: Path | None = None,
                         attack_surface: Dict[str, Any] | None = None,
                         scan_label: str | None = None) -> None:
        self._session_id = session_id
        self._debug_counter = 0
        self._base_data_dir = base_data_dir

        self.episodic.set_owner(session_id, scan_label)
        self.semantic.set_owner(session_id, scan_label)
        self.procedural.set_owner(session_id, scan_label)

        # Ensure directories exist
        self.config.storage_dir.mkdir(parents=True, exist_ok=True)
        (self.config.storage_dir / "episodic").mkdir(parents=True, exist_ok=True)
        (self.config.storage_dir / "semantic").mkdir(parents=True, exist_ok=True)
        (self.config.storage_dir / "procedural").mkdir(parents=True, exist_ok=True)
        self._debug_dir.mkdir(parents=True, exist_ok=True)
        self._iterations_dir.mkdir(parents=True, exist_ok=True)

        logger.info("Memory storage: %s", self.config.storage_dir.absolute())
        logger.info("Debug storage: %s", self._debug_dir.absolute())

        # Load base knowledge
        if base_data_dir:
            sem_path = base_data_dir / "semantic_base.yaml"
            if sem_path.exists():
                with open(sem_path) as f:
                    data = yaml.safe_load(f) or {}
                await self.semantic.load_base_knowledge(data.get("facts", []))
            else:
                logger.warning("semantic_base.yaml not found at %s", sem_path)

            proc_path = base_data_dir / "procedural_base.yaml"
            if proc_path.exists():
                await self.procedural.load_base(proc_path)
            else:
                logger.warning("procedural_base.yaml not found at %s", proc_path)

        if attack_surface:
            await self._seed_semantic_from_surface(
                attack_surface=attack_surface,
                target=target,
                surface_type=surface_type,
            )

        # Populate working memory
        await self.refresh_working_memory(target, surface_type)

        # Save initial state
        await self.save_debug_snapshot("init", target, surface_type, iteration=0)

        logger.info("MemoryManager initialized: session=%s, target=%s, "
                     "episodic=%d, semantic=%d, procedural=%d",
                     session_id[:8], target,
                     await self.episodic.count(),
                     await self.semantic.count(),
                     await self.procedural.count())

    async def reset(self, new_session_id: str,
                    target: str | None = None,
                    surface_type: str | None = None) -> None:
        """Reset all memory for a fresh scan."""
        logger.info("Resetting memory for new scan: %s", new_session_id[:8])

        await self.episodic.clear()
        await self.semantic.clear()
        await self.procedural.clear()
        self.working.clear()

        self._session_id = new_session_id
        self.episodic.set_owner(new_session_id)
        self.semantic.set_owner(new_session_id)
        self.procedural.set_owner(new_session_id)
        self._sequence = 0
        self._findings.clear()
        self._debug_counter = 0
        self._operations_since_save = 0

        if self._base_data_dir:
            sem_path = self._base_data_dir / "semantic_base.yaml"
            if sem_path.exists():
                with open(sem_path) as f:
                    data = yaml.safe_load(f) or {}
                await self.semantic.load_base_knowledge(data.get("facts", []))

            proc_path = self._base_data_dir / "procedural_base.yaml"
            if proc_path.exists():
                await self.procedural.load_base(proc_path)

        await self.refresh_working_memory(target, surface_type)

        logger.info("Memory reset complete: session=%s", new_session_id[:8])

    def set_scan_directory(self, scan_dir: Path) -> None:
        """Change all storage directories for a new scan."""
        scan_dir.mkdir(parents=True, exist_ok=True)

        self.episodic.set_directory(scan_dir / "episodic")
        self.semantic.set_directory(scan_dir / "semantic")
        self.procedural.set_directory(scan_dir / "procedural")

        self._debug_dir = scan_dir / "debug"
        self._debug_dir.mkdir(parents=True, exist_ok=True)
        self._iterations_dir = scan_dir / "iterations"
        self._iterations_dir.mkdir(parents=True, exist_ok=True)

        logger.info("Memory directories changed to: %s", scan_dir)

    async def _maybe_auto_save(self) -> None:
        self._operations_since_save += 1
        if self._operations_since_save >= self._auto_save_interval:
            await self.persist_all()
            self._operations_since_save = 0
            logger.debug("Auto-saved memory stores")

    # ── PUBLIC: Refresh Working Memory ────────────────
    # Made public so executor can call it after updates

    async def refresh_working_memory(
        self,
        target: str | None = None,
        surface_type: str | None = None,
        allowed_skill_ids: set[str] | None = None,
        tech_stack: List[str] | None = None,
    ) -> None:
        """Refresh working memory from all three stores."""
        # Recent episodes
        episodes = await self.episodic.recent(self._session_id, n=15)
        self.working.update_episodes(list(reversed(episodes)))

        # Findings
        self.working.update_findings(self._findings.copy())

        # Target facts (semantic)
        if target:
            facts = await self.semantic.get_target_facts(target)
            prompt_facts = [fact for fact in facts if fact.target]
            prompt_facts.sort(key=lambda fact: fact.confidence, reverse=True)
            self.working.update_facts(prompt_facts)
        else:
            facts = []
            self.working.update_facts([])

        # Applicable skills (procedural)
        if surface_type:
            waf = None
            waf_fact = await self.semantic.find_fact(target, "detected_waf")
            if waf_fact:
                waf = str(waf_fact.value)
            fact_map = self._build_fact_map(facts)
            skills = await self.procedural.get_applicable(
                surface_type,
                waf_vendor=waf,
                tech_stack=tech_stack or [],
                allowed_skill_ids=allowed_skill_ids,
                facts=fact_map,
            )
            self.working.update_skills(skills)

        logger.debug("Working memory refreshed: episodes=%d, facts=%d, skills=%d",
                      len(self.working.recent_episodes),
                      len(self.working.target_facts),
                      len(self.working.applicable_skills))

    async def _seed_semantic_from_surface(
        self,
        attack_surface: Dict[str, Any],
        target: str | None,
        surface_type: str | None,
    ) -> None:
        if not target:
            return

        params = attack_surface.get("params", []) or []
        param_names = [
            item if isinstance(item, str) else item.get("name", "")
            for item in params
        ]
        param_names = [name for name in param_names if name]

        method = str(attack_surface.get("method", "GET")).upper()
        request_content_type = str(attack_surface.get("request_content_type", "") or "")
        response_content_type = str(attack_surface.get("response_content_type", "") or "")
        url = str(
            attack_surface.get("target_url")
            or attack_surface.get("url")
            or attack_surface.get("base_url")
            or attack_surface.get("action_full")
            or attack_surface.get("source_url")
            or ""
        )

        csrf_patterns = await self._get_global_fact_value("csrf_token_name_patterns", {})
        ssrf_patterns = await self._get_global_fact_value("ssrf_candidate_param_names", {})
        sensitive_cookie_patterns = await self._get_global_fact_value("sensitive_cookie_name_patterns", {})
        state_keywords = await self._get_global_fact_value("state_changing_keywords", [])

        csrf_names = self._match_names(
            param_names,
            exact=csrf_patterns.get("exact", []),
            contains=csrf_patterns.get("contains", []),
        )
        url_like_params = self._match_names(
            param_names,
            exact=ssrf_patterns.get("exact", []),
            contains=ssrf_patterns.get("contains", []),
        )

        cookie_entries = attack_surface.get("data", []) if surface_type == "cookies" else []
        cookie_names = [cookie.get("name", "") for cookie in cookie_entries if cookie.get("name")]
        sensitive_cookie_names = self._match_names(
            cookie_names,
            exact=sensitive_cookie_patterns.get("exact", []),
            contains=sensitive_cookie_patterns.get("contains", []),
        )

        body_format = self._detect_body_format(request_content_type)
        looks_state_changing = (
            method in {"POST", "PUT", "PATCH", "DELETE"}
            or self._contains_keyword(url, state_keywords)
        )

        # ZAP alerts tagged onto this surface by zap/tagger.py (present when the
        # scan ran through run_e2e.py). Distilled into first-class semantic facts
        # so refresh_working_memory ranks them into the LLM planner's prompt and
        # the agent prioritizes confirming ZAP-flagged issues.
        zap_alerts = attack_surface.get("alerts", []) or []
        zap_alert_names = sorted({
            str(a.get("alert") or a.get("name") or "").strip()
            for a in zap_alerts if isinstance(a, dict)
        } - {""})
        zap_alert_cweids = sorted({
            str(a.get("cweid")).strip()
            for a in zap_alerts
            if isinstance(a, dict) and str(a.get("cweid", "")).strip() not in ("", "-1")
        })
        _risk_order = {"informational": 0, "low": 1, "medium": 2, "high": 3}
        zap_alert_risk_max = ""
        if zap_alerts:
            zap_alert_risk_max = max(
                (str(a.get("risk", "")).strip() for a in zap_alerts if isinstance(a, dict)),
                key=lambda r: _risk_order.get(r.lower(), -1),
                default="",
            )

        facts_to_upsert = {
            "surface_type": surface_type or "",
            "http_method": method,
            "param_names": param_names,
            "param_count": len(param_names),
            "has_params": bool(param_names),
            "state_changing_method": method in {"POST", "PUT", "PATCH", "DELETE"},
            "looks_state_changing": looks_state_changing,
            "request_content_type": request_content_type or "unknown",
            "response_content_type": response_content_type or "unknown",
            "body_format": body_format,
            "has_file_upload": bool(attack_surface.get("has_file_upload", False)),
            "has_hidden_fields": bool(attack_surface.get("has_hidden_fields", False)),
            "csrf_param_names": csrf_names,
            "has_csrf_token_name": bool(csrf_names),
            "url_like_param_names": url_like_params,
            "has_url_like_param": bool(url_like_params),
            "cookie_names": cookie_names,
            "cookie_count": len(cookie_names),
            "has_cookie_data": bool(cookie_names),
            "sensitive_cookie_names": sensitive_cookie_names,
            "has_sensitive_cookie": bool(sensitive_cookie_names),
            "zap_alert_count": len(zap_alerts),
            "has_zap_alerts": bool(zap_alerts),
            "zap_alert_names": zap_alert_names,
            "zap_alert_cweids": zap_alert_cweids,
            "zap_alert_risk_max": zap_alert_risk_max or "none",
        }

        for key, value in facts_to_upsert.items():
            await self.semantic.upsert(SemanticEntry(
                category=SemanticCategory.TARGET_INFO,
                target=target,
                key=key,
                value=value,
                confidence=0.95,
                evidence=["Derived from attack surface"],
                source_session=self._session_id,
                scan_label=self.semantic.get_owner()[1],
            ))

    async def _get_global_fact_value(self, key: str, default: Any) -> Any:
        fact = await self.semantic.find_fact(None, key)
        if not fact:
            return default
        return fact.value

    @staticmethod
    def _build_fact_map(facts: List[SemanticEntry]) -> Dict[str, Any]:
        fact_map: Dict[str, Any] = {}
        for fact in facts:
            if fact.key not in fact_map or fact.confidence >= 0.8:
                fact_map[fact.key] = fact.value
        return fact_map

    @staticmethod
    def _match_names(names: List[str], exact: List[str], contains: List[str]) -> List[str]:
        exact_lower = {item.lower() for item in exact}
        contains_lower = [item.lower() for item in contains]
        matched = []
        for name in names:
            lowered = name.lower()
            if lowered in exact_lower or any(token in lowered for token in contains_lower):
                matched.append(name)
        return matched

    @staticmethod
    def _contains_keyword(text: str, keywords: List[str]) -> bool:
        lowered = text.lower()
        return any(keyword.lower() in lowered for keyword in keywords)

    @staticmethod
    def _detect_body_format(content_type: str) -> str:
        lowered = (content_type or "").lower()
        if "json" in lowered:
            return "json"
        if "xml" in lowered:
            return "xml"
        if "multipart" in lowered:
            return "multipart"
        if "x-www-form-urlencoded" in lowered:
            return "form"
        return "unknown"

    # ── Debug JSON Saving ─────────────────────────────

    async def save_debug_snapshot(
        self,
        label: str,
        target: str | None = None,
        surface_type: str | None = None,
        iteration: int | None = None,
    ) -> None:
        self._debug_counter += 1

        # Special handling for consolidated snapshots
        if label == "consolidated":
            prefix = label
        else:
            prefix = f"{self._debug_counter:03d}_{label}"

        memory_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": self._session_id,
            "owner": {
                "episodic": self.episodic.get_owner()[0],
                "semantic": self.semantic.get_owner()[0],
                "procedural": self.procedural.get_owner()[0],
            },
            "sequence": self._sequence,
            "label": label,
            "episodic": {
                "count": await self.episodic.count(),
                "entries": [e.model_dump(mode="json")
                           for e in await self.episodic.query(limit=50)]
            },
            "semantic": {
                "count": await self.semantic.count(),
                "entries": [e.model_dump(mode="json")
                           for e in await self.semantic.query(limit=50)]
            },
            "procedural": {
                "count": await self.procedural.count(),
                "entries": [e.model_dump(mode="json")
                           for e in await self.procedural.query(limit=20)]
            },
            "findings": [f.model_dump(mode="json") for f in self._findings],
        }

        memory_path = self._debug_dir / f"memory_{prefix}.json"
        self._write_json_atomic(memory_path, memory_data)

        working_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "label": label,
            "prompt_text": self.working.to_prompt(),
            "findings_count": len(self.working.findings),
            "episodes_count": len(self.working.recent_episodes),
            "facts_count": len(self.working.target_facts),
            "skills_count": len(self.working.applicable_skills),
        }

        working_path = self._debug_dir / f"working_{prefix}.json"
        self._write_json_atomic(working_path, working_data)

        if iteration is not None:
            self._write_iteration_snapshot(
                iteration=iteration,
                label=label,
                target=target,
                surface_type=surface_type,
                memory_data=memory_data,
                working_data=working_data,
            )

        logger.debug("Saved debug snapshot: %s", prefix)

    def _write_iteration_snapshot(
        self,
        iteration: int,
        label: str,
        target: str | None,
        surface_type: str | None,
        memory_data: Dict[str, Any],
        working_data: Dict[str, Any],
    ) -> None:
        iteration_dir = self._iterations_dir / f"{iteration:03d}"
        iteration_dir.mkdir(parents=True, exist_ok=True)

        summary = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": self._session_id,
            "iteration": iteration,
            "label": label,
            "target": target,
            "surface_type": surface_type,
            "counts": {
                "episodic": memory_data["episodic"]["count"],
                "semantic": memory_data["semantic"]["count"],
                "procedural": memory_data["procedural"]["count"],
                "findings": len(memory_data["findings"]),
            },
        }

        self._write_json_atomic(iteration_dir / "snapshot.json", summary)
        self._write_json_atomic(iteration_dir / "episodic.json", memory_data["episodic"])
        self._write_json_atomic(iteration_dir / "semantic.json", memory_data["semantic"])
        self._write_json_atomic(iteration_dir / "procedural.json", memory_data["procedural"])
        self._write_json_atomic(iteration_dir / "working.json", working_data)

        latest_payload = {
            "session_id": self._session_id,
            "iteration": iteration,
            "label": label,
            "path": str(iteration_dir),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        self._write_json_atomic(self._iterations_dir / "latest.json", latest_payload)

    # ── Recording ─────────────────────────────────────

    async def record_tool_execution(
        self,
        tool_name: str,
        server_name: str,
        reason: str,
        input_data: dict | None,
        output_data: dict | None,
        duration_ms: float,
        success: bool,
        error: str | None = None,
        target: str | None = None,
        surface_type: str | None = None,
    ) -> EpisodicEntry:
        self._sequence += 1

        importance = 0.5
        if not success:
            importance = 0.7
        if output_data and output_data.get("memory", {}).get("findings"):
            importance = 0.9

        entry = EpisodicEntry(
            session_id=self._session_id,
            scan_label=self.episodic.get_owner()[1],
            sequence=self._sequence,
            category=EventCategory.TOOL_EXECUTION,
            tool_name=tool_name,
            server_name=server_name,
            reason=reason,
            input_summary=self._summarize(input_data, 500),
            output_summary=self._summarize(output_data, 1000),
            duration_ms=duration_ms,
            success=success,
            error=error,
            importance=importance,
        )
        await self.episodic.add(entry)
        self.working.add_episode(entry)

        await self._emitter.emit(EventType.MEMORY_UPDATED, {
            "store": "episodic",
            "tool": tool_name,
            "success": success,
        })

        await self.save_debug_snapshot(f"tool_{tool_name}", target, surface_type)
        await self._maybe_auto_save()

        return entry

    async def record_decision(self, tool_name: str, reason: str) -> EpisodicEntry:
        self._sequence += 1
        entry = EpisodicEntry(
            session_id=self._session_id,
            scan_label=self.episodic.get_owner()[1],
            sequence=self._sequence,
            category=EventCategory.DECISION,
            tool_name=tool_name,
            reason=reason,
            importance=0.3,
        )
        await self.episodic.add(entry)
        return entry

    async def add_finding(
        self,
        finding: Finding,
        target: str | None = None,
        surface_type: str | None = None,
    ) -> None:
        finding.session_id = self._session_id
        self._findings.append(finding)
        self.working.add_finding(finding)

        self._sequence += 1
        entry = EpisodicEntry(
            session_id=self._session_id,
            scan_label=self.episodic.get_owner()[1],
            sequence=self._sequence,
            category=EventCategory.FINDING,
            tool_name=finding.tool_name,
            output_summary={
                "severity": finding.severity.value,
                "title": finding.title,
                "parameter": finding.parameter,
            },
            importance=1.0,
            tags=[finding.severity.value],
        )
        await self.episodic.add(entry)

        await self._emitter.emit(EventType.FINDING_DISCOVERED, {
            "severity": finding.severity.value,
            "title": finding.title,
            "tool": finding.tool_name,
        })

        await self.save_debug_snapshot(f"finding_{finding.severity.value}", target, surface_type)

    async def process_tool_memory_output(
        self,
        tool_name: str,
        raw_memory: Dict[str, Any],
        target: str | None = None,
        surface_type: str | None = None,
    ) -> None:
        if not raw_memory:
            return

        for item in raw_memory.get("findings", []):
            if isinstance(item, str):
                await self.add_finding(Finding(
                    tool_name=tool_name,
                    severity=Severity.MEDIUM,
                    title=item[:200],
                    description=item,
                ), target, surface_type)
            elif isinstance(item, dict):
                raw_sev = item.get("severity", "info").lower()
                try:
                    sev = Severity(raw_sev)
                except ValueError:
                    logger.warning(
                        "Unknown severity '%s' from %s, defaulting to MEDIUM",
                        item.get("severity"), tool_name,
                    )
                    sev = Severity.MEDIUM

                await self.add_finding(Finding(
                    tool_name=tool_name,
                    severity=sev,
                    title=item.get("title", "Finding"),
                    description=item.get("description", ""),
                    payload=item.get("payload"),
                    parameter=item.get("parameter"),
                ), target, surface_type)

        for fact_data in raw_memory.get("semantic_facts", []):
            if not isinstance(fact_data, dict) or not fact_data.get("key"):
                continue
            category_str = fact_data.get("category", "target_info")
            try:
                category = SemanticCategory(category_str)
            except ValueError:
                category = SemanticCategory.TARGET_INFO
            await self.semantic.upsert(SemanticEntry(
                category=category,
                target=target,
                key=fact_data["key"],
                value=fact_data.get("value"),
                confidence=float(fact_data.get("confidence", 0.7)),
                evidence=fact_data.get("evidence") or [f"Reported by {tool_name}"],
                source_session=self._session_id,
                scan_label=self.semantic.get_owner()[1],
            ))

        for pattern in raw_memory.get("waf_patterns", []):
            await self.semantic.upsert(SemanticEntry(
                category=SemanticCategory.WAF_SIGNATURE,
                target=target,
                key="waf_pattern",
                value=pattern,
                confidence=0.7,
                evidence=[f"Detected by {tool_name}"],
                source_session=self._session_id,
                scan_label=self.semantic.get_owner()[1],
            ))

        for payload in raw_memory.get("successful_payloads", []):
            self._sequence += 1
            await self.episodic.add(EpisodicEntry(
                session_id=self._session_id,
                scan_label=self.episodic.get_owner()[1],
                sequence=self._sequence,
                category=EventCategory.NOTE,
                tool_name=tool_name,
                output_summary={"successful_payload": payload},
                importance=0.9,
                tags=["success", "payload"],
            ))

        for note in raw_memory.get("notes", []):
            self._sequence += 1
            await self.episodic.add(EpisodicEntry(
                session_id=self._session_id,
                scan_label=self.episodic.get_owner()[1],
                sequence=self._sequence,
                category=EventCategory.NOTE,
                tool_name=tool_name,
                reason=note if isinstance(note, str) else str(note),
                importance=0.4,
            ))

    # ── Retrieval ─────────────────────────────────────

    def get_working_context(self) -> str:
        return self.working.to_prompt()

    def get_findings(self) -> List[Finding]:
        return list(self._findings)

    async def get_session_episodes(self) -> List[EpisodicEntry]:
        return await self.episodic.query_session(self._session_id)

    # ── Persistence ───────────────────────────────────

    async def persist_all(self) -> None:
        await self.episodic.persist()
        await self.semantic.persist()
        await self.procedural.persist()
        logger.info("All memory stores persisted")

    async def get_memory_health(self) -> Dict[str, Any]:
        """Return per-store integrity metadata for reporting."""
        epi_owner, epi_label = self.episodic.get_owner()
        sem_owner, sem_label = self.semantic.get_owner()
        proc_owner, proc_label = self.procedural.get_owner()

        episodic_entries = await self.episodic.query(order_desc=False)
        seq_values = [e.sequence for e in episodic_entries]
        sequence_monotonic = seq_values == sorted(seq_values)

        return {
            "session_id": self._session_id,
            "stores": {
                "episodic": {
                    "owner_session_id": epi_owner,
                    "scan_label": epi_label,
                    "count": await self.episodic.count(),
                    "path": str(self.episodic.storage_path),
                    "file_exists": self.episodic.storage_path.exists(),
                    "sequence_monotonic": sequence_monotonic,
                },
                "semantic": {
                    "owner_session_id": sem_owner,
                    "scan_label": sem_label,
                    "count": await self.semantic.count(),
                    "path": str(self.semantic.storage_path),
                    "file_exists": self.semantic.storage_path.exists(),
                },
                "procedural": {
                    "owner_session_id": proc_owner,
                    "scan_label": proc_label,
                    "count": await self.procedural.count(),
                    "path": str(self.procedural.storage_path),
                    "file_exists": self.procedural.storage_path.exists(),
                },
            },
        }

    # ── Utilities ─────────────────────────────────────

    @staticmethod
    def _write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with open(tmp_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
            f.flush()
        tmp_path.replace(path)

    @staticmethod
    def _summarize(data: Any, max_chars: int) -> dict | None:
        if data is None:
            return None
        if isinstance(data, dict):
            text = str(data)
            if len(text) > max_chars:
                return {k: str(v) for k, v in list(data.items())}
            return data
        return {"raw": str(data)[:max_chars]}