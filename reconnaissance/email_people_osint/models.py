## models.py
#
# Data shapes for email_people_osint recon. Follows the same pattern the six built
# domains' models.py already established — its own small dataclasses (not forced into
# reconnaissance/models.py's web-shaped HostProfile), reusing the generic Finding as-is.
# Shapes are chosen to drop straight into the asset_inventory.json schema documented in
# aggregation_correlation/README.md: EmailAddress -> emails[], the people/OSINT section
# gets employees[], social_profiles[], and breaches[].
#
# NOTE: this is the "human attack surface" domain — every field here is personal data.
# See email_people_osint/README.md's "Legal & scope caution": collect only what the
# engagement authorizes, and treat these records under its data-handling rules.

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from ..models import Finding  # noqa: F401 — generic across domains, reused not redefined


def _clean(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


@dataclass
class EmailAddress:
    """A published email address tied to the target domain. `name` is only set when the
    address could be linked to a known person (e.g. via email_pattern inference)."""

    address: str
    source: str = ""  # page_scrape | theharvester | hunter | pgp | generated
    name: str = ""    # display name if known/inferred
    generated: bool = False  # True if synthesised by email_pattern, not observed in the wild

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class Employee:
    """A person associated with the target org, from a team/about page or a tool."""

    name: str
    role: str = ""
    source: str = ""  # about_page | team_page | linkedin2username | jsonld
    profile_url: str = ""
    email: str = ""  # filled in by email_pattern once a format is known

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class SocialProfile:
    """A social/professional account for the org or an employee."""

    platform: str  # github | twitter | linkedin | facebook | instagram | youtube | ...
    url: str = ""
    handle: str = ""
    entity: str = "org"  # org | person
    confirmed: bool = False  # True only when the profile URL actually resolved (200)

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class BreachRecord:
    """A breach-corpus hit for one of the org's email addresses. Used to ASSESS
    password-reuse / credential-stuffing risk — never to log in (see README caution)."""

    email: str
    breach: str = ""          # breach name, e.g. "LinkedIn"
    source: str = ""          # hibp | dehashed
    data_classes: List[str] = field(default_factory=list)  # what leaked: passwords, emails, ...
    breach_date: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class EmailFormat:
    """The inferred address-format rule for the domain (e.g. `{first}.{last}`), so any
    known employee name can be turned into a likely-valid address."""

    pattern: str = ""            # a template over {first},{last},{f},{l},{first}{last},...
    confidence: float = 0.0      # 0..1 — share of observed emails matching this pattern
    sample_basis: int = 0        # how many observed emails the inference was drawn from

    def to_dict(self) -> Dict[str, Any]:
        return _clean(asdict(self))


@dataclass
class PeopleProfile:
    """Everything email_people_osint recon learned about one target org/domain."""

    domain: str
    emails: List[EmailAddress] = field(default_factory=list)
    employees: List[Employee] = field(default_factory=list)
    social_profiles: List[SocialProfile] = field(default_factory=list)
    breaches: List[BreachRecord] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    addresses: List[str] = field(default_factory=list)
    email_format: EmailFormat = field(default_factory=EmailFormat)
    role_map: Dict[str, List[str]] = field(default_factory=dict)  # category -> [names]
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "emails": [e.to_dict() for e in self.emails],
            "employees": [e.to_dict() for e in self.employees],
            "social_profiles": [s.to_dict() for s in self.social_profiles],
            "breaches": [b.to_dict() for b in self.breaches],
            "phones": self.phones,
            "addresses": self.addresses,
            "email_format": self.email_format.to_dict(),
            "role_map": self.role_map,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class PeopleReconResult:
    """The consolidated output of an email_people_osint run — parallels the other
    domains' *ReconResult. Uses request_count (this domain does HTTP + a little SMTP),
    like web_application/content_discovery."""

    target: str
    domain: str
    run_id: str
    generated_at: str
    profile: PeopleProfile
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    request_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "domain": self.domain,
            "run_id": self.run_id,
            "generated_at": self.generated_at,
            "profile": self.profile.to_dict(),
            "techniques_run": self.techniques_run,
            "techniques_failed": self.techniques_failed,
            "errors": self.errors,
            "request_count": self.request_count,
        }

    @property
    def all_findings(self) -> List[Dict[str, Any]]:
        return [f.to_dict() for f in self.profile.findings]

    @property
    def all_emails(self) -> List[str]:
        return [e.address for e in self.profile.emails]

    @property
    def all_employees(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self.profile.employees]
