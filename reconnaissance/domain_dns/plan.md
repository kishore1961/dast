# Plan — `domain_dns/` (design record)

> `plan.md` = the plan we built from (goals, decisions, **why**, deferred work).
> `README.md` = what exists and how to run it. ← [README.md](README.md) ·
> master plan: [../plan.md](../plan.md)

## Goal

Discover **every name** the target owns — root domains, all subdomains, and the DNS facts
tying names to IPs/mail/services. This is the highest-leverage domain: **subdomains *are*
the attack surface**; a subdomain missed in recon is a host never tested downstream.

## Key design decisions (and why)

- **Passive-first, active-to-fill-gaps.** CT logs + DNS aggregators (crt.sh, SecurityTrails,
  Shodan, VT) already know most subdomains with zero packets to the target; wordlist
  brute-force / permutation / AXFR then probe the target's own DNS for what passive missed.
  *Why:* stealth and low risk first, active only to close gaps.
- **9 techniques**, same module contract + shared orchestrator base as `web_application/`.
- **`dnspython` as the portable floor.** Every technique falls back to `dnspython` +
  `requests` (both regular deps) rather than shelling out. *Why:* don't depend on `dig`/
  `host`/`subfinder` being installed; tools strengthen results when present.
- **Wildcard detection (#9) calibrates brute-force (#2).** `*.target` resolving everything
  to one IP would make brute-force all false positives, so a random-UUID subdomain is
  resolved first as a baseline — mirrors `web_application/content_bruteforce`'s soft-404
  calibration. *Why:* correctness of the brute-force results depends on it.
- **No `ScopeGuard` enforcement** (unlike web). DNS resolution is third-party-mediated, and
  **zone transfer targets `ctx.target`'s own zone by construction** — never anyone else's —
  so the target is inherently in-scope, the same reasoning `certificates_identity` uses for
  its live handshake. `ctx.scope` is instantiated for consistency but not enforced. *Why:*
  guarding operations that are in-scope by construction adds complexity, not safety.
  (An earlier docstring falsely claimed `zone_transfer.py` *was* scope-guarded — corrected
  in coherence Fix C; grep proved it never was.)
- **`query_count` counts *all* network I/O**, not just resolver queries. WHOIS (RDAP +
  raw-socket RFC-3912) and subdomain-takeover HTTP verification do their own I/O outside
  `resolve()`, so each calls `ctx.record_query()` (coherence Fix D). *Why:* a WHOIS-heavy
  run was silently under-reporting how much it actually touched the network.
- **Own timeout knob.** `RECON_DNS_TIMEOUT` (default 5s) is separate from `RECON_HTTP_TIMEOUT`
  because DNS is much faster than HTTP; `RECON_DNS_RESOLVERS` lets you point at specific
  resolvers. *Why:* DNS and HTTP have genuinely different latency profiles.

## Architecture

`orchestrator.py` (`run_domain_recon()`) · `context.py` (`DnsReconContext`: resolver +
discovered-state + `query_count` + `record_query()`) · `models.py` (`SubdomainRecord`,
`DomainProfile`, `DnsReconResult`) · `_patterns.py` (takeover fingerprint DB, SPF/DMARC/DKIM
parsers) · `wordlists/subdomains-lite.txt` · `techniques/` (#1–9).

## Scope boundaries (deliberately not done here)

- Port/service scanning of resolved IPs — that's `network_infrastructure/`.
- Actually *claiming* a takeover target — that's exploitation, not recon; we only detect
  the dangling record.
- Scope decisions about WHOIS-related domains — that's `aggregation_correlation/`.
