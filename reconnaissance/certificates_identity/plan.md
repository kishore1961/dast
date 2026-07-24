# Plan — `certificates_identity/` (design record)

> `plan.md` = the plan we built from (goals, decisions, **why**, deferred work).
> `README.md` = what exists and how to run it. ← [README.md](README.md) ·
> master plan: [../plan.md](../plan.md)

This is the smallest, cleanest instance of the shared template (4 techniques, ~2-hop
dependency chain).

## Goal

Mine TLS certificates as a rich, underused **passive** intelligence source: subdomains
(from CT logs + SANs), crypto-hygiene findings (expired/weak/self-signed/wildcard
over-share), and identity signals (mTLS-required endpoints).

## Key design decisions (and why)

- **Cross-cutting by design.** CT data feeds `domain_dns/` subdomain enumeration; live TLS
  inspection overlaps `network_infrastructure/`. Documented as its own domain anyway
  *because* "the certificate" is a distinct object worth mining in its own right.
- **4 techniques, merged from an original 6.** SAN/CN enumeration and chain/issuer
  inspection are one "parse this certificate" operation (#2, different fields of one
  result); wildcard analysis is folded into CT-log mining (#1, pure analysis of
  already-fetched records — no separate fetch). *Why:* fewer techniques that each map to a
  real distinct network operation, rather than artificial splits.
- **CT-log mining is the #1 passive subdomain source.** crt.sh / certspotter JSON APIs
  reveal internal-looking hosts (`vpn.`, `jenkins.`, `admin.`) *before* they hit DNS
  aggregators, zero packets to the target.
- **Live handshake counts as `PASSIVE`.** `cert_inspect` (#2) opens **one** default TLS
  handshake — the same minimal, unavoidable baseline as `web_application/http_probe`'s one
  GET. *Why:* consistent passive semantics across the module; under `--only-passive`,
  exactly `ct_logs` + `cert_inspect` run.
- **`cryptography` library is required, not optional, for the fallback.** `ssl.getpeercert()`
  returns `{}` under `CERT_NONE`, so the pure-Python path uses
  `x509.load_der/pem_x509_certificate` to actually read the cert. *Why:* without it the
  fallback couldn't parse anything on hosts with untrusted/expired certs — exactly the
  interesting ones.
- **Own timeout constant `RECON_TLS_TIMEOUT` (default 10s)** rather than deriving from
  `RECON_DNS_TIMEOUT * 2` (coherence Fix F). *Why:* DNS and TLS are unrelated operations;
  coupling their configs was an accident, not a design.
- **No `ScopeGuard` enforcement.** A handshake targets `ctx.target` by construction — same
  reasoning as `domain_dns`. But **cert-derived hostnames must be scope-validated before
  scanning** (a shared/wildcard cert can list unrelated tenants) — that validation belongs
  downstream in `aggregation_correlation`, not here.

## Known, acknowledged limitation (not hidden)

OpenSSL 3.x disables legacy TLS protocols/ciphers by default at its "security level," so
whether `tls_weakness.py` can even *attempt* a TLS 1.0/1.1 downgrade depends on the local
OpenSSL build. Output reports `protocol_downgrade_testable` per protocol so "couldn't test"
is never silently reported as "confirmed secure."

## Architecture

`orchestrator.py` (`run_cert_recon()`) · `context.py` (`CertReconContext`: `query_count`,
`ct_records`, `live_cert`, `live_cipher_info`, `profile`) · `models.py` (`CertRecord`,
`LiveCertInfo`, `CertificateProfile`, `CertIdentityResult`) · `_patterns.py` (weak sig algs,
min RSA key size, deprecated protocols) · `techniques/` (#1–4).

## Scope boundaries (deliberately not done here)

- Scope-validating cert-derived hostnames before they become scan targets —
  `aggregation_correlation/`.
- Port/service TLS inspection breadth — `network_infrastructure/` (reuses this domain
  rather than reimplementing socket/x509 code).
