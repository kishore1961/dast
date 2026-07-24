## email_pattern.py — technique #2: email-format discovery + address generation
#
# Pure logic, no network. Runs after email_harvest + employee_enum (DEPENDS_ON) and does
# two things:
#   1. INFER the org's address format. For every observed @domain address, if its
#      local-part can be reconstructed from a known employee's name via one of
#      EMAIL_FORMAT_TEMPLATES, that template gets a vote. The winning template (highest
#      vote share) is the inferred format; confidence is that share. With no name matches
#      it falls back to a structural guess (does the local-part contain '.', '_', ...).
#   2. GENERATE likely addresses for every known employee we don't yet have an email for,
#      using the inferred format — the raw material for account-enumeration / auth testing.
#
# This is the technique that turns "some emails + some names" into "an address for every
# named person," which is why smtp_verify (the active confirmer) depends on it.

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from .._patterns import EMAIL_FORMAT_TEMPLATES
from ..context import PeopleReconContext
from ..models import EmailFormat

NAME = "email_pattern"
PASSIVE = True
DEPENDS_ON = ["email_harvest", "employee_enum"]
TOOLS: list = []

_NON_ALPHA = re.compile(r"[^a-z]")


def _name_parts(full_name: str) -> Optional[Tuple[str, str]]:
    """('John Q. Doe') -> ('john', 'doe'). Drops middle tokens/initials. None if we can't
    get a clean first+last."""
    tokens = [_NON_ALPHA.sub("", t.lower()) for t in full_name.split()]
    tokens = [t for t in tokens if len(t) > 1]
    if len(tokens) < 2:
        return None
    return tokens[0], tokens[-1]


def _render(template: str, first: str, last: str) -> str:
    return template.format(first=first, last=last, f=first[:1], l=last[:1])


def _infer_from_names(emails: List[str], names: List[Tuple[str, str]]) -> Optional[EmailFormat]:
    """Vote each observed local-part against every (name, template) combo."""
    votes: Counter = Counter()
    matched = 0
    for addr in emails:
        local = addr.split("@", 1)[0].lower()
        hit = None
        for first, last in names:
            for tmpl in EMAIL_FORMAT_TEMPLATES:
                if _render(tmpl, first, last) == local:
                    hit = tmpl
                    break
            if hit:
                break
        if hit:
            votes[hit] += 1
            matched += 1
    if not votes:
        return None
    best, count = votes.most_common(1)[0]
    return EmailFormat(pattern=best, confidence=round(count / len(emails), 3), sample_basis=len(emails))


def _infer_structural(emails: List[str]) -> Optional[EmailFormat]:
    """No name matches available — guess the shape from the local-parts alone."""
    if not emails:
        return None
    locals_ = [a.split("@", 1)[0].lower() for a in emails]
    dotted = sum("." in l for l in locals_)
    underscored = sum("_" in l for l in locals_)
    n = len(locals_)
    if dotted / n >= 0.5:
        guess = "{first}.{last}"
    elif underscored / n >= 0.5:
        guess = "{first}_{last}"
    else:
        guess = "{first}{last}"
    # Low confidence by construction — this is a shape guess, not a verified mapping.
    return EmailFormat(pattern=guess, confidence=round(0.3 * (max(dotted, underscored, n - dotted - underscored) / n), 3),
                       sample_basis=n)


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    observed = [a for a in ctx.get_emails(domain_only=True) if not a.split("@")[0].endswith("noreply")]
    names = [p for p in (_name_parts(e.name) for e in ctx.get_employees()) if p]

    fmt = _infer_from_names(observed, names) if (observed and names) else None
    if fmt is None:
        fmt = _infer_structural(observed)
    if fmt is None:
        fmt = EmailFormat()  # nothing to go on

    ctx.profile.email_format = fmt

    # Generate an address for every employee we have a name-but-no-email for.
    generated: List[str] = []
    if fmt.pattern:
        have = {e.address for e in ctx.profile.emails}
        for emp in ctx.get_employees():
            parts = _name_parts(emp.name)
            if not parts:
                continue
            addr = _render(fmt.pattern, parts[0], parts[1]) + "@" + ctx.domain
            if addr not in have:
                ctx.add_email(addr, source="generated", name=emp.name, generated=True)
                emp.email = addr
                generated.append(addr)
                have.add(addr)

    return {
        "technique": NAME,
        "inferred_format": fmt.to_dict(),
        "observed_basis": len(observed),
        "name_matched": fmt.pattern != "" and bool(names),
        "generated_addresses": sorted(generated),
        "generated_count": len(generated),
    }
