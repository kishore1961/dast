# Certificates & Identity Reconnaissance

← Back to [reconnaissance/](../README.md)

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

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **CT log mining** | Pull all logged certs for the domain | The #1 passive subdomain source; finds internal-named hosts early | P | crt.sh, `certspotter`, Censys, `subfinder` (CT sources) | Cert list + hostnames | Subdomains → [domain_dns/](../domain_dns/README.md) |
| **SAN / CN enumeration** | Extract every hostname a cert is valid for | One cert can reveal dozens of related subdomains at once | P | Parse CT results; `openssl x509 -text` | Hostname set per cert | New hosts → pipeline |
| **Cert chain / issuer inspection** | Read issuer, chain, validity dates | Expired/mis-issued/self-signed certs are direct findings | P/A | `openssl s_client`, `sslscan`, `testssl.sh` | Chain + validity report | Weak-config findings |
| **Weak-crypto detection** | Flag weak sig algorithms, short keys, deprecated protocols | Reportable TLS weakness; may enable downgrade attacks | A | `testssl.sh`, `sslscan` | Cipher/protocol report | Findings → aggregation |
| **Client-cert / mTLS detection** | Detect endpoints requiring a client certificate | Identifies strongly-authenticated surfaces (and which aren't) | A | TLS handshake analysis | mTLS flag per endpoint | Auth-surface mapping |
| **Wildcard cert analysis** | Detect `*.target` certs and their scope | Wildcards hint at large subdomain spaces to enumerate | P | CT parsing | Wildcard scope | Guides brute-force in domain_dns |

## What this feeds downstream

- **Hostnames from SANs and CT logs** are merged into the subdomain set in
  [domain_dns/](../domain_dns/README.md) and become new `TARGET_URL`s for the pipeline.
- **Weak-crypto / expired-cert findings** go into the asset inventory as reportable issues.
- **mTLS-required endpoints** are flagged so the downstream scanner doesn't waste effort
  where it can't authenticate, and so those endpoints are noted as higher-assurance.

## Planned module layout (future code)

```
certificates_identity/
├── __init__.py
├── ct_logs.py         # crt.sh / Censys / certspotter CT mining → hostnames
├── cert_inspect.py    # live chain/issuer/validity inspection
├── tls_weakness.py    # weak cipher/protocol/signature detection (shares network_infrastructure/tls_inspect.py)
└── mtls_detect.py     # client-certificate requirement detection
```

Writes to `Output/<hostname>/recon/certificates_identity/*.json`; discovered hostnames are
also contributed to the shared subdomain set.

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
