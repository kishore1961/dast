## org_chart.py — technique #7: org-chart / role classification
#
# Pure logic, no network. Runs after employee_enum (DEPENDS_ON). Classifies each known
# employee's role title into a category (ROLE_KEYWORDS: executive / it_security / finance
# / hr / support) and builds a role_map the report and phishing-target selection consume.
# The point of a VAPT engagement is to test the RIGHT people — an exposed finance or IT-
# admin identity is a higher-value pretext target than a generic staffer, so those
# categories being populated is itself a reportable observation.

from __future__ import annotations

from typing import Any, Dict, List

from .._patterns import ROLE_KEYWORDS
from ..context import PeopleReconContext
from ..models import Finding

NAME = "org_chart"
PASSIVE = True
DEPENDS_ON = ["employee_enum"]
TOOLS: list = []

# Categories whose exposure matters most for phishing/pretext target selection.
_HIGH_VALUE = ("executive", "it_security", "finance")


def _classify(role: str) -> str:
    low = role.lower()
    for category, keywords in ROLE_KEYWORDS.items():
        if any(kw in low for kw in keywords):
            return category
    return "other"


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    role_map: Dict[str, List[str]] = {}
    for emp in ctx.get_employees():
        if not emp.role:
            continue
        category = _classify(emp.role)
        role_map.setdefault(category, []).append(emp.name)

    ctx.profile.role_map = role_map

    high_value = {c: role_map[c] for c in _HIGH_VALUE if role_map.get(c)}
    if high_value:
        names = sorted({n for names in high_value.values() for n in names})
        ctx.add_finding(Finding(
            technique=NAME,
            title="High-value roles identified for pretext targeting",
            severity="info",
            evidence=f"{len(names)} people in executive/IT-security/finance roles",
            detail={"high_value_roles": high_value},
        ))

    return {
        "technique": NAME,
        "role_map": role_map,
        "classified": sum(len(v) for v in role_map.values()),
        "high_value_targets": high_value,
    }
