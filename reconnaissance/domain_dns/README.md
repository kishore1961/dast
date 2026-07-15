# Domain & DNS Reconnaissance

← Back to [reconnaissance/](../README.md)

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

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Subdomain enum (passive)** | Collect known subdomains from CT logs & DNS aggregators | Fastest, stealthiest way to expand the target from 1 host to hundreds | P | crt.sh, SecurityTrails, Shodan, VirusTotal, `subfinder`, `amass` (passive) | Candidate subdomain list | New hosts → `attack_surface/` per host |
| **Subdomain enum (brute-force)** | Guess subdomains from a wordlist, resolve each | Finds unlisted names that never appeared in public sources | A | `puredns`, `massdns`, `gobuster dns`, `amass` (active) | Resolved subdomains | New hosts → pipeline |
| **Permutation / altdns** | Mutate known names (`dev-`, `-old`, `staging.`) and resolve | Finds sibling environments next to a known host | A | `altdns`, `dnsgen`, `gotator` | Additional resolved names | New hosts → pipeline |
| **DNS record enum** | Query A/AAAA/MX/TXT/NS/SOA/CNAME records | Maps names→IPs, reveals mail/infra providers and hidden hosts in TXT | P | `dig`, `dnsx`, `dnsrecon` | Per-host record set | IPs → network recon; providers → cloud recon |
| **SPF / DMARC / DKIM** | Read email-auth TXT records | Reveals mail infra, third-party senders, and spoofability (phishing risk) | P | `dig txt`, `dmarcian` | Mail-policy facts | Email OSINT; spoofing assessment |
| **Reverse DNS / PTR** | Resolve IPs back to names | Discovers other hostnames sharing the target's IP ranges | P | `dig -x`, `dnsx -ptr` | Hostnames per IP | More hosts → pipeline |
| **WHOIS** | Registrar/registrant/dates/name servers for a domain | Establishes ownership, finds related domains, org contacts | P | `whois`, RDAP, WhoisXML | Ownership + related domains | Scope validation; more root domains |
| **Zone transfer (AXFR)** | Ask a name server for its entire zone | A misconfigured NS hands you *every* record at once — jackpot | A | `dig axfr @ns`, `dnsrecon -a` | Full zone dump (rare) | Massive host expansion |
| **Subdomain takeover detection** | Find dangling CNAMEs pointing to unclaimed cloud resources | A *directly exploitable* finding — you can claim the resource and serve content on their domain | A | `subjack`, `nuclei` takeover templates, manual fingerprinting | Takeover candidates | **High-priority finding** → aggregation |
| **Wildcard DNS detection** | Detect `*.target` resolving everything to one IP | Prevents brute-force false positives; must be handled before enum | A | resolve a random name; compare | Wildcard flag | Cleans subdomain results |
| **DNSSEC check** | Whether the zone is signed (DS/RRSIG present) | Signals infra maturity; unsigned zones enable some spoofing | P | `dig +dnssec`, `delv` | DNSSEC status | Infra assessment |
| **Historical / passive DNS** | Records that *used* to exist for the domain | Finds decommissioned-but-still-live hosts and old IPs | P | SecurityTrails history, PassiveTotal, DNSDB | Historical name/IP pairs | More hosts; stale-asset hunting |

## What this feeds downstream

- **Resolved subdomains → the DAST pipeline.** Each in-scope host becomes a `TARGET_URL`
  for `attack_surface.extract_all_attack_surfaces()` and `zap.zap_scanner.ZAPScanner`.
- **IPs → [network_infrastructure/](../network_infrastructure/README.md)** for port
  scanning and service fingerprinting.
- **Takeover candidates** are a finished, high-severity finding in their own right — they
  go straight into the asset inventory's `takeover_candidates[]` and the report.
- **Related domains (WHOIS) →** [aggregation_correlation/](../aggregation_correlation/README.md)
  for scope decisions (is this new domain in scope?).

## Planned module layout (future code)

```
domain_dns/
├── __init__.py
├── subdomain_enum.py     # passive (CT/aggregators) + active (brute/permutation)
├── dns_records.py        # A/AAAA/MX/TXT/NS/SOA/CNAME/SPF/DMARC/DKIM enumeration
├── reverse_dns.py        # PTR sweeps over discovered IP ranges
├── whois_lookup.py       # WHOIS/RDAP + related-domain extraction
├── zone_transfer.py      # AXFR attempts against each NS
├── takeover.py           # dangling-CNAME fingerprinting (uses _patterns.py signatures)
└── wildcard.py           # wildcard detection + result cleaning
```

Each function returns normalized records and writes to
`Output/<hostname>/recon/domain_dns/*.json` via the module's `_storage.py`.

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
