# Domain & DNS Reconnaissance

← Back to [reconnaissance/](../README.md) · design rationale & the plan this was built from: [plan.md](plan.md)

## Purpose

Every asset a target owns is ultimately reachable through a **name**. Domain & DNS recon is
about discovering *all* of those names — the root domains, every subdomain, and the DNS
facts that tie names to IP addresses, mail servers, and services. This is the single
highest-leverage recon domain: **subdomains *are* the attack surface.** Each new subdomain
you find is another host with its own forms, parameters, cookies, and endpoints for the
downstream pipeline to test. Miss a subdomain in recon and you will never test it.

A professional pentester spends disproportionate effort here because the assets an
organization *forgot it had* — old marketing sites, staging environments, abandoned
proofs-of-concept — are the ones most likely to be unpatched and exploitable.

## Passive vs Active

- **Passive first:** Certificate Transparency logs, passive-DNS databases, and DNS
  aggregators (SecurityTrails, Shodan, VirusTotal) already know most of a target's
  subdomains without you sending a single packet to the target.
- **Active to fill gaps:** wordlist brute-forcing, name permutation, and zone-transfer
  attempts probe the target's own DNS servers to find names the passive sources missed.

## Techniques

Every technique follows the same **hybrid tool-optional model** established in
`web_application/`: try its Primary tool, then Alternatives, then an always-available
Python fallback — see [Tools & installation](#tools--installation) and
[reconnaissance/tools.md](../tools.md#5-domain--dns--full-tool-tables)
for full install commands.

| # | Technique | What it is | Why it matters (purpose) | P/A | Primary → Alt → Python fallback | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|---|
| 1 | **Subdomain enum (passive)** | Collect known subdomains from CT logs & DNS aggregators (+ optional historical/passive-DNS sources if an API key is configured) | Fastest, stealthiest way to expand the target from 1 host to hundreds | P | crt.sh JSON API (no tool) → `subfinder`(passive) ✓here → same as primary, no tool needed | Candidate subdomain list | New hosts → `attack_surface/` per host |
| 2 | **Subdomain enum (brute-force)** | Guess subdomains from a wordlist, resolve each | Finds unlisted names that never appeared in public sources | A | `puredns`/`massdns` → `amass`(active)/`gobuster dns` → threaded `dnspython` resolution + bundled wordlist, calibrated against the wildcard baseline (#9) | Resolved subdomains | New hosts → pipeline |
| 3 | **Permutation / altdns** | Mutate known names (`dev-`, `-old`, `staging.`) and resolve | Finds sibling environments next to a known host | A | `altdns`/`dnsgen`/`gotator` → — → Python mutation generator + `dnspython` resolve | Additional resolved names | New hosts → pipeline |
| 4 | **DNS record enum + SPF/DMARC/DKIM + DNSSEC** | Query A/AAAA/MX/TXT/NS/SOA/CNAME records, parse email-auth TXT records, check DS/RRSIG presence | Maps names→IPs, reveals mail/infra providers, hidden hosts in TXT, spoofability risk, and signing maturity | P | `dig` ✓here → `dnsx`/`dnsrecon` → `dnspython` query | Per-host record set + mail-policy facts + DNSSEC status | IPs → network recon; providers → cloud recon |
| 5 | **Reverse DNS / PTR** | Resolve IPs back to names | Discovers other hostnames sharing the target's IP ranges | P | `dig -x` ✓here → `dnsx -ptr` → `dnspython` PTR query per discovered IP | Hostnames per IP | More hosts → pipeline |
| 6 | **WHOIS** | Registrar/registrant/dates/name servers for a domain | Establishes ownership, finds related domains, org contacts | P | RDAP via `requests` (no tool) → `whois` binary → hand-rolled RFC 3912 socket client | Ownership + related domains | Scope validation; more root domains |
| 7 | **Zone transfer (AXFR)** | Ask a name server for its entire zone | A misconfigured NS hands you *every* record at once — jackpot (properly configured servers simply refuse — no harm either way) | A | `dig axfr @ns` ✓here → `dnsrecon -a` → `dnspython` AXFR query | Full zone dump (rare) | Massive host expansion |
| 8 | **Subdomain takeover detection** | Find dangling CNAMEs pointing to unclaimed cloud resources | A *directly exploitable* finding — you can claim the resource and serve content on their domain | A | `subjack` → `nuclei`(takeover templates) → CNAME-chain resolution matched against a bundled fingerprint DB (~20 major providers) | Takeover candidates | **High-priority finding** → aggregation |
| 9 | **Wildcard DNS detection** | Detect `*.target` resolving everything to one IP | Prevents brute-force false positives; must be handled before enum | A | — → — → `dnspython` resolve of a random UUID-prefixed subdomain, compared like `content_bruteforce`'s soft-404 calibration | Wildcard flag | Calibrates #2 |

## What this feeds downstream

- **Resolved subdomains → the DAST pipeline.** Each in-scope host becomes a `TARGET_URL`
  for `attack_surface.extract_all_attack_surfaces()` and `zap.zap_scanner.ZAPScanner`.
- **IPs → [network_infrastructure/](../network_infrastructure/README.md)** for port
  scanning and service fingerprinting.
- **Takeover candidates** are a finished, high-severity finding in their own right — they
  go straight into the asset inventory's `takeover_candidates[]` and the report.
- **Related domains (WHOIS) →** [aggregation_correlation/](../aggregation_correlation/README.md)
  for scope decisions (is this new domain in scope?).

## Tools & installation

Full per-tool install commands and what's already installed in a given environment
live in the shared registry:
**[reconnaissance/tools.md](../tools.md#5-domain--dns--full-tool-tables)**.
Nothing needs to be installed to run this system — every technique has a pure-Python
fallback (`dnspython` + `requests`, both regular dependencies) that runs with zero
external tools; installing `subfinder`/`dig`/etc. strengthens results automatically.

## Architecture & how to run

```
reconnaissance/domain_dns/
├── context.py          # DnsReconContext: dnspython resolver, scope guard, discovered state, query_count
├── models.py            # SubdomainRecord, DomainProfile, DnsReconResult
├── orchestrator.py      # run_domain_recon(): dependency-ordered, concurrent, isolated (shares _orchestrator_base.py with web_application/)
├── cli.py, __main__.py
├── _patterns.py          # takeover fingerprint DB, SPF/DMARC/DKIM parse patterns
├── wordlists/subdomains-lite.txt
└── techniques/           # one module per technique (#1-9), same uniform run(ctx)->dict contract as web_application/
```

**Run it:**

```bash
python -m reconnaissance.domain_dns --target testfire.net
python -m reconnaissance.domain_dns --target testfire.net --only-passive
python -m reconnaissance.domain_dns --target testfire.net --techniques subdomain_enum_passive,dns_records,whois_lookup
```

**How it works:** same model as [web_application/](../web_application/README.md#architecture--how-to-run)
— dependency-ordered layers (`_orchestrator_base.topological_layers()`, shared between
both domains), concurrent execution within a layer, one technique's failure never
aborts the run, `--only-passive` skips every `PASSIVE = False` technique. `query_count`
(the DNS-domain equivalent of `web_application`'s `request_count`) tracks how many DNS
queries/HTTP lookups were actually sent — the same "how gentle was this run" telemetry.
It counts more than just resolver queries: WHOIS (RDAP + raw-socket) and subdomain-takeover
HTTP verification do their own network I/O outside the resolver, and each calls
`ctx.record_query()` so those touches show up in the count too (rather than silently
under-reporting a WHOIS-heavy run).

**Output:** `Output/<hostname>/recon/domain_dns/<technique>.json` per technique, plus a
consolidated `Output/<hostname>/recon/domain_dns.json` — same convention as
`web_application/`, different `domain=` argument to the same `_storage.py` functions.

**Env knobs** (see repo-root `.env.example`): `RECON_DNS_RESOLVERS` (comma-separated,
default: system resolver), `RECON_DNS_TIMEOUT` (default 5s — DNS queries are much
faster than HTTP, so this is separate from `RECON_HTTP_TIMEOUT`).

## Legal & scope caution

Passive subdomain/DNS/WHOIS lookups are safe and generally always in-scope. **Active
techniques touch the target:** brute-forcing hammers the target's resolvers, and
**zone-transfer and takeover *verification* interact with the target's own DNS/cloud
resources** — only run them against confirmed in-scope domains. Never actually *claim* a
takeover target outside an authorized engagement; detecting the dangling record is recon,
seizing it is exploitation.

## Related

- [certificates_identity/](../certificates_identity/README.md) — CT logs are the #1
  passive subdomain source; that data originates there.
- [network_infrastructure/](../network_infrastructure/README.md) — consumes the IPs this
  domain resolves.
- [aggregation_correlation/](../aggregation_correlation/README.md) — where all discovered
  hosts are deduped, scoped, and scored.
