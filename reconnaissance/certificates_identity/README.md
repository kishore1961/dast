# Certificates & Identity Reconnaissance

← Back to [reconnaissance/](../README.md) · design rationale & the plan this was built from: [plan.md](plan.md)

## Purpose

TLS certificates are one of the richest, most *underused* passive intelligence sources in
recon. Every certificate a target issues is logged publicly in **Certificate Transparency
(CT)** logs, and every certificate lists the hostnames it's valid for (the Subject
Alternative Names). That makes certificates simultaneously:

1. **A subdomain goldmine** — CT logs reveal subdomains (including internal-looking ones
   like `vpn.`, `jenkins.`, `admin.`) *before* they ever appear in DNS aggregators, with
   zero packets sent to the target.
2. **A crypto-hygiene finding source** — expired certs, weak signature algorithms,
   self-signed certs, and wildcard over-sharing are all reportable issues.
3. **An identity/trust signal** — client-cert (mTLS) requirements tell you which endpoints
   demand strong auth.

This domain is deliberately **cross-cutting**: its CT data powers
[domain_dns/](../domain_dns/README.md) subdomain enumeration, and its TLS inspection
overlaps [network_infrastructure/](../network_infrastructure/README.md). It's documented
separately because "the certificate" is a distinct object worth mining in its own right.

## Passive vs Active

- **Passive:** CT-log mining (crt.sh, Censys, `certspotter`) reads certificates from public
  logs — the target never knows.
- **Active:** connecting to a host to inspect its *live* certificate chain, ciphers, and
  mTLS requirements is a direct probe (a TLS handshake with the target).

## Techniques

Every technique follows the same **hybrid tool-optional model** established in
`web_application/`/`domain_dns/`: try its Primary tool, then Alternatives, then an
always-available Python fallback — see [Tools & installation](#tools--installation) and
[reconnaissance/tools.md](../tools.md#6-certificates--identity--full-tool-tables) for
full install commands.

Merged from the original 6-row table: **SAN/CN enumeration** and **cert chain/issuer
inspection** are one technique (#2) — extracting hostnames and reading issuer/validity
are the same "parse this certificate" operation, just different fields of the same
result. **Wildcard cert analysis** is folded into **CT log mining** (#1) — it's pure
analysis of already-fetched CT records, no separate fetch needed.

| # | Technique | What it is | Why it matters (purpose) | P/A | Primary → Alt → Python fallback | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|---|
| 1 | **CT log mining (+ wildcard analysis)** | Pull all logged certs for the domain; flag wildcard (`*.target`) entries | The #1 passive subdomain source; finds internal-named hosts early; wildcards hint at large subdomain spaces | P | crt.sh JSON API (no tool) → certspotter JSON API (no tool) → same as primary, no tool needed | Cert list + hostnames + wildcard flags | Subdomains → [domain_dns/](../domain_dns/README.md) |
| 2 | **SAN/CN + chain/issuer inspection** | Live handshake: extract every hostname a cert is valid for, read issuer/chain/validity dates | One cert reveals dozens of related subdomains; expired/mis-issued certs and CN/SAN-vs-requested-hostname mismatches are direct findings | P *(a single default handshake — the same minimal, unavoidable baseline as `web_application/http_probe`'s one GET)* | `openssl s_client` ✓here → `sslscan`/`testssl.sh` → Python `ssl` socket + `cryptography.x509` parse | Hostname set + chain + validity report | New hosts → pipeline; weak-config findings |
| 3 | **Weak-crypto detection** | Flag weak sig algorithms, short keys, deprecated protocols | Reportable TLS weakness; may enable downgrade attacks | A | `openssl s_client` (per-protocol) ✓here → `sslscan`/`testssl.sh` → Python `ssl` protocol-restricted contexts + cert signature/key-size check | Cipher/protocol report | Findings → aggregation |
| 4 | **Client-cert / mTLS detection** | Detect endpoints requiring a client certificate | Identifies strongly-authenticated surfaces (and which aren't) | A | — → — → Python `ssl` handshake-behavior probe (best-effort) | mTLS flag | Auth-surface mapping |

## What this feeds downstream

- **Hostnames from SANs and CT logs** are merged into the subdomain set in
  [domain_dns/](../domain_dns/README.md) and become new `TARGET_URL`s for the pipeline.
- **Weak-crypto / expired-cert findings** go into the asset inventory as reportable issues.
- **mTLS-required endpoints** are flagged so the downstream scanner doesn't waste effort
  where it can't authenticate, and so those endpoints are noted as higher-assurance.

## Tools & installation

Full per-tool install commands and what's already installed in a given environment
live in the shared registry:
**[reconnaissance/tools.md](../tools.md#6-certificates--identity--full-tool-tables)**.
Nothing needs to be installed to run this system — every technique has a pure-Python
fallback (`cryptography` + stdlib `ssl` + `requests`, all regular dependencies) that
runs with zero external tools; installing `openssl`/`sslscan`/`testssl.sh` strengthens
results automatically.

## Architecture & how to run

```
reconnaissance/certificates_identity/
├── context.py           # CertReconContext: query_count, ct_records, live_cert, live_cipher_info, profile
├── models.py             # CertRecord, LiveCertInfo, CertificateProfile, CertIdentityResult
├── orchestrator.py       # run_cert_recon(): dependency-ordered, concurrent, isolated (shares _orchestrator_base.py with the other domains)
├── cli.py, __main__.py
├── _patterns.py            # weak signature algorithms, min RSA key size, deprecated protocol list
└── techniques/             # one module per technique (#1-4), same uniform run(ctx)->dict contract
```

**Run it:**

```bash
python -m reconnaissance.certificates_identity --target testfire.net
python -m reconnaissance.certificates_identity --target testfire.net --only-passive
```

**How it works:** same model as
[domain_dns/](../domain_dns/README.md#architecture--how-to-run) — dependency-ordered
layers (`_orchestrator_base.topological_layers()`, shared across all three built
domains), one technique's failure never aborts the run, `--only-passive` skips every
`PASSIVE = False` technique. Under `--only-passive`, exactly `ct_logs` and
`cert_inspect` run — CT-log data plus **one** live TLS handshake total, tracked via
`query_count` (the same "how gentle was this run" telemetry as `domain_dns`'s
`query_count`/`web_application`'s `request_count`).

**A real, environment-dependent limitation, not hidden:** OpenSSL 3.x disables legacy
TLS protocols/ciphers by default at its "security level." Whether `tls_weakness.py` can
even *attempt* a TLS 1.0/1.1 downgrade depends on the local OpenSSL build — its output
reports `protocol_downgrade_testable` per protocol so "couldn't test" is never silently
reported as "confirmed secure."

**Output:** `Output/<hostname>/recon/certificates_identity/<technique>.json` per
technique, plus a consolidated `Output/<hostname>/recon/certificates_identity.json` —
same convention as the other two domains. Discovered hostnames are available for a
future `domain_dns` cross-feed (documented, not wired — same as the rest of this
module's inter-domain integration).

**Env knobs** (see repo-root `.env.example`): `RECON_TLS_TIMEOUT` (default 10s) — this
domain's TLS-handshake timeout. It is deliberately **its own** constant, not derived from
`RECON_DNS_TIMEOUT`: DNS and TLS are unrelated operations and their configs shouldn't be
implicitly coupled.

## Legal & scope caution

CT-log mining is fully passive and safe — it reads public transparency logs. Live TLS
inspection, weak-crypto scanning, and mTLS probing are **active** (they open connections to
the target) and require the host to be in scope. Cert-derived hostnames must be
**scope-validated** before scanning — a shared/wildcard cert can list hostnames belonging
to unrelated tenants.

## Related

- [domain_dns/](../domain_dns/README.md) — primary consumer of CT-derived hostnames.
- [network_infrastructure/](../network_infrastructure/README.md) — TLS inspection is shared
  between the two domains.
- [aggregation_correlation/](../aggregation_correlation/README.md) — dedupes cert-derived
  hosts against DNS-derived hosts.
