## employee_enum.py — technique #3: employee / role enumeration
#
# Honest core (zero installs): parse the target's own team/about/leadership pages
# (ctx.people_pages(), already fetched+cached by whichever technique touched it first)
# for people. Two extraction paths, best-to-worst:
#   1. schema.org JSON-LD "@type":"Person" blocks — structured, high-confidence.
#   2. a "Name — Title" visible-text heuristic for pages without JSON-LD.
# LinkedIn scraping is deliberately NOT attempted from Python: it requires auth and
# breaks every ToS-respecting keyless approach — linkedin2username is the documented
# optional path for engagements that have credentials for it.

from __future__ import annotations

from typing import Any, Dict, List

from ..._config import log
from .._patterns import JSONLD_NAME_RE, JSONLD_PERSON_RE, JSONLD_ROLE_RE, NAME_TITLE_RE
from ..context import PeopleReconContext
from ..models import Employee

NAME = "employee_enum"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["linkedin2username"]

# Guard against a regex-heavy page turning into hundreds of junk "employees" — a real
# team/leadership page lists people in the low tens.
_MAX_EMPLOYEES = 60


def _from_jsonld(text: str) -> List[Employee]:
    out = []
    for block in JSONLD_PERSON_RE.findall(text):
        name_m = JSONLD_NAME_RE.search(block)
        if not name_m:
            continue
        role_m = JSONLD_ROLE_RE.search(block)
        out.append(Employee(name=name_m.group(1).strip(),
                            role=(role_m.group(1).strip() if role_m else ""),
                            source="jsonld"))
    return out


def _from_name_title(text: str) -> List[Employee]:
    out = []
    for name, role in NAME_TITLE_RE.findall(text):
        out.append(Employee(name=name.strip(), role=role.strip(), source="team_page"))
    return out


def _via_linkedin2username(ctx: PeopleReconContext) -> List[Employee]:
    """Optional Primary: linkedin2username needs LinkedIn creds in its own env/config;
    we only invoke it and parse names, never handle the credentials here. Returns [] if
    it's not usable in this environment (the common case)."""
    tr = ctx.registry.run("linkedin2username", ["-c", ctx.domain], timeout=90, parse="lines")
    ctx.record_request()
    if not tr.ok or not tr.parsed:
        return []
    # linkedin2username emits generated usernames, not display names — record what we can.
    return [Employee(name=line.strip(), source="linkedin2username")
            for line in tr.parsed if line.strip() and " " not in line.strip()][:_MAX_EMPLOYEES]


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    employees: List[Employee] = []

    if ctx.registry.choose(NAME) == "linkedin2username":
        employees.extend(_via_linkedin2username(ctx))

    for url, text in ctx.people_pages().items():
        employees.extend(_from_jsonld(text))
        # Only fall back to the noisier visible-text heuristic when JSON-LD gave nothing
        # for this page — the heuristic false-positives on prose, JSON-LD doesn't.
        if not JSONLD_PERSON_RE.search(text):
            employees.extend(_from_name_title(text))

    added = 0
    for emp in employees:
        if added >= _MAX_EMPLOYEES:
            log.debug(f"  employee_enum capped at {_MAX_EMPLOYEES} people")
            break
        # A one-token or absurdly long "name" is almost certainly a heuristic misfire.
        if 1 < len(emp.name) <= 60 and " " in emp.name:
            ctx.add_employee(emp)
            added += 1

    final = ctx.get_employees()
    return {
        "technique": NAME,
        "employees_found": len(final),
        "with_role": sum(1 for e in final if e.role),
        "employees": [e.to_dict() for e in final],
    }
