## memory/working.py

from __future__ import annotations
import json
import logging
from typing import Any, Dict, List, Optional

from .models import (
    EpisodicEntry, SemanticEntry, ProceduralEntry,
    Finding, EventCategory,
)

logger = logging.getLogger(__name__)


def _estimate_tokens(text: str) -> int:
    return len(text) // 4


class WorkingMemory:
    """Token-bounded memory context injected into prompts."""

    def __init__(self, max_tokens: int = 4000):
        self.max_tokens = max_tokens
        self.findings: List[Finding] = []
        self.recent_episodes: List[EpisodicEntry] = []
        self.target_facts: List[SemanticEntry] = []
        self.applicable_skills: List[ProceduralEntry] = []

    def update_findings(self, findings: List[Finding]) -> None:
        self.findings = list(findings)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def update_episodes(self, episodes: List[EpisodicEntry]) -> None:
        self.recent_episodes = list(episodes)

    def add_episode(self, episode: EpisodicEntry) -> None:
        self.recent_episodes.append(episode)
        if len(self.recent_episodes) > 20:
            self.recent_episodes = self.recent_episodes[-20:]

    def update_facts(self, facts: List[SemanticEntry]) -> None:
        self.target_facts = list(facts)

    def update_skills(self, skills: List[ProceduralEntry]) -> None:
        self.applicable_skills = list(skills)

    def to_prompt(self) -> str:
        sections: List[str] = []
        remaining = self.max_tokens

        if self.findings:
            text = self._format_findings()
            tokens = _estimate_tokens(text)
            if tokens <= remaining:
                sections.append(text)
                remaining -= tokens
            else:
                sections.append(self._truncate(text, remaining))
                return "\n\n".join(sections)

        if self.recent_episodes:
            text = self._format_episodes()
            tokens = _estimate_tokens(text)
            if tokens <= remaining:
                sections.append(text)
                remaining -= tokens
            else:
                sections.append(self._truncate(text, remaining))
                return "\n\n".join(sections)

        if self.target_facts:
            text = self._format_facts()
            tokens = _estimate_tokens(text)
            if tokens <= remaining:
                sections.append(text)
                remaining -= tokens

        if self.applicable_skills:
            text = self._format_skills()
            tokens = _estimate_tokens(text)
            if tokens <= remaining:
                sections.append(text)

        if not sections:
            return "No memory context available."
        return "\n\n".join(sections)

    def _format_findings(self) -> str:
        lines = ["=== FINDINGS ==="]
        for f in self.findings[-10:]:
            lines.append(
                f"  [{f.severity.value.upper()}] {f.title} "
                f"(tool={f.tool_name}, param={f.parameter})"
            )
            if f.payload:
                lines.append(f"    payload: {f.payload[:200]}")
        return "\n".join(lines)

    def _format_episodes(self) -> str:
        lines = ["=== RECENT ACTIONS ==="]
        for ep in self.recent_episodes[-10:]:
            status = "✓" if ep.success else "✗"
            dur = f"{ep.duration_ms:.0f}ms" if ep.duration_ms else "?"
            lines.append(
                f"  {status} {ep.tool_name or ep.category.value} "
                f"({dur}) - {ep.reason or ''}"
            )
            if ep.output_summary:
                summary = json.dumps(ep.output_summary, default=str)
                if len(summary) > 300:
                    summary = summary[:300] + "..."
                lines.append(f"    → {summary}")
        return "\n".join(lines)

    def _format_facts(self) -> str:
        lines = ["=== KNOWN FACTS ==="]
        ranked = sorted(
            self.target_facts,
            key=lambda fact: (fact.target is not None, fact.confidence),
            reverse=True,
        )
        for fact in ranked[:6]:
            scope = f"[{fact.target}]" if fact.target else "[global]"
            value = fact.value
            if isinstance(value, (list, dict)):
                value = json.dumps(value, default=str)
            value_text = str(value)
            if len(value_text) > 140:
                value_text = value_text[:140] + "..."
            lines.append(
                f"  {scope} {fact.key} = {value_text} "
                f"(confidence={fact.confidence:.1%})"
            )
        return "\n".join(lines)

    def _format_skills(self) -> str:
        lines = ["=== APPLICABLE STRATEGIES ==="]
        for skill in self.applicable_skills[:3]:
            eff = f"{skill.avg_effectiveness:.0%}" if skill.times_used > 0 else "untested"
            lines.append(f"  - {skill.name}: {skill.description[:120]} [{eff}]")
            if skill.steps:
                lines.append(f"    Next step: {skill.steps[0]}")
        return "\n".join(lines)

    @staticmethod
    def _truncate(text: str, max_tokens: int) -> str:
        max_chars = max_tokens * 4
        if len(text) <= max_chars:
            return text
        return text[:max_chars] + "\n... (truncated)"

    def clear(self) -> None:
        self.findings.clear()
        self.recent_episodes.clear()
        self.target_facts.clear()
        self.applicable_skills.clear()
        logger.debug("WorkingMemory cleared")