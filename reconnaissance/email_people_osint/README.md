# Email & People (OSINT) Reconnaissance

← Back to [reconnaissance/](../README.md)

## Purpose

Not every attack surface is technical. The **people** behind an organization — their email
addresses, names, roles, and reused/leaked passwords — are a first-class part of the attack
surface, especially for VAPT engagements that include phishing/social-engineering or that
assess credential-stuffing and account-takeover risk. Email & people OSINT builds the
**human attack surface map**: who works there, what their email addresses look like, and
which of their credentials have already been exposed in breaches.

Its security-testing purpose is concrete: harvested emails + a discovered email-format
pattern let you enumerate likely valid accounts; breach data reveals password-reuse risk;
employee/role data scopes realistic phishing pretexts. Even for a purely technical DAST
engagement, harvested emails feed **login/auth-flow testing** (valid usernames for
authentication testing).

> ⚠️ **This is the most legally sensitive recon domain.** Read the caution section before
> doing anything here. Targeting people carries privacy-law and rules-of-engagement
> constraints that purely technical recon does not.

## Passive vs Active

Effectively all of this is **passive** — you read from search engines, professional
networks, breach corpora, and key servers. It becomes **active** only when you *verify*
addresses against the target's own mail server (SMTP `VRFY`/`RCPT` probing), which touches
the target and can constitute account enumeration.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Email harvesting** | Collect published email addresses for the domain | Emails are usernames — the raw material for auth/phishing testing | P | `theHarvester`, `hunter.io`, PGP key servers | Email list | Auth testing; phishing scope |
| **Email-format discovery** | Infer the pattern (`first.last@`, `f.last@`) | Lets you *generate* likely-valid addresses for any known employee | P | Pattern analysis of known emails | Format rule | Account enumeration |
| **Employee enumeration** | Identify staff via LinkedIn, "about us", bios | Names + roles → generated emails + phishing pretexts | P | LinkedIn, `linkedin2username`, site scraping | Employee/role list | Email generation; pretexting |
| **Breach / credential exposure** | Check if the org's emails appear in breach dumps | Reveals password-reuse and credential-stuffing risk | P | HaveIBeenPwned, `dehashed`, breach corpora | Breach hits per email | ATO risk; auth testing |
| **Social-media footprint** | Map org + employee social accounts | Leaks tech choices, internal culture, and pretext material | P | Manual + `sherlock` | Social profile list | Pretexting; tech hints |
| **Phone / address discovery** | Find public phone numbers / physical locations | Vishing/pretext scope; ties identities together | P | WHOIS, business registries, OSINT | Contact data | Social-engineering scope |
| **Org-chart / role discovery** | Reconstruct who reports to whom / key roles | Targets the *right* people (finance, IT admins) for realistic tests | P | LinkedIn, org data | Role map | Phishing target selection |
| **SMTP verification** | Probe the mail server to confirm addresses exist | Confirms which generated addresses are real | A | SMTP `VRFY`/`RCPT`, `smtp-user-enum` | Valid-address list | Auth testing (use with care) |

## What this feeds downstream

- **Valid emails/usernames** feed **authentication and login-flow testing** — the auth
  endpoints discovered in [web_application/](../web_application/README.md) need real
  usernames to test enumeration, lockout, and (in authorized engagements) credential
  stuffing.
- **Breach hits** quantify account-takeover risk and inform which accounts to test.
- **Employee/role/social data** scopes social-engineering (only if in scope) and can leak
  the org's internal tech stack.
- All of it lands in the asset inventory's `emails[]` and a people/OSINT section.

## Planned module layout (future code)

```
email_people_osint/
├── __init__.py
├── email_harvest.py    # theHarvester-style collection from search/PGP/etc.
├── email_pattern.py    # format inference + address generation
├── employee_enum.py    # LinkedIn/about-page employee & role discovery
├── breach_lookup.py    # HIBP/dehashed breach exposure checks
├── social_footprint.py # org/employee social account mapping
└── smtp_verify.py      # (active) SMTP address verification — gated behind explicit opt-in
```

Writes to `Output/<hostname>/recon/email_people_osint/*.json`.

## Legal & scope caution

⚠️ **Targeting people is different from targeting servers.**

- **Privacy law applies.** Collecting and processing personal data (names, emails, breach
  records) is regulated (GDPR and equivalents). Only collect what the engagement authorizes
  and needs, store it under the engagement's data-handling rules, and dispose of it after.
- **Breach data is sensitive.** Use breach-exposure results to *assess risk*, not to log
  into anyone's accounts. Actually using leaked credentials is exploitation and requires
  explicit authorization scoped to the target's own accounts.
- **SMTP verification is active** and constitutes account enumeration against the target's
  mail server — keep it behind an explicit opt-in flag and only within scope.
- **Social engineering** (phishing/vishing built on this data) is a *separate authorized
  activity* — never conduct it unless the rules of engagement specifically allow it.

## Related

- [content_discovery/](../content_discovery/README.md) — document metadata supplies
  usernames and email-format hints.
- [web_application/](../web_application/README.md) — auth endpoints that consume harvested
  usernames.
- [domain_dns/](../domain_dns/README.md) — SPF/DMARC records reveal the mail infrastructure
  these emails traverse.
