# Network & Infrastructure Reconnaissance

← Back to [reconnaissance/](../README.md)

> **Status: implemented.** All 11 techniques below have real code — see
> [Architecture & how to run](#architecture--how-to-run). `plan.md` in this directory is
> the build plan this implementation followed, kept for reference.

## Purpose

Once Domain & DNS recon has resolved names to IP addresses, network recon answers the next
question: **what is actually listening, and what is it?** Before you attack a web
application you need to know which ports are open, which services and versions run behind
them, whether a WAF/CDN sits in front, and what kind of infrastructure (bare metal, cloud,
which provider) you're dealing with. This is the layer that separates "there's a hostname"
from "there's an exploitable service on port 8443 running an outdated app server."

For VAPT specifically, network recon frequently *is* the finding: an exposed database port,
a forgotten management interface, a service running a version with a known CVE.

## Passive vs Active

- **Passive:** ASN/IP lookups (Team Cymru DNS), Shodan/Censys have already scanned the whole
  internet, CDN/cloud-provider matching against already-fetched ASN data, and TLS inspection
  (delegated to `certificates_identity/`) — none of these send anything new to the target
  beyond one baseline handshake.
- **Active:** direct port scanning, banner grabbing, OS/firewall fingerprinting, and
  traceroute give you *current, precise* results the passive databases may have missed or
  that changed since their last scan. Active scanning is loud and is the classic "you are
  now touching the target" line.

**What `--only-passive` actually allows in this domain:** `asn_lookup`, `cloud_fingerprint`,
and `exposure_search` run unconditionally (zero active probing either way).
`cdn_waf_detect` and `tls_inspect` are tagged passive because their core analysis reuses
data another passive technique already fetched — but each internally skips its one
optional *active* extra (a HTTP `HEAD` probe for CDN headers; certificate weakness/mTLS
probing inside the delegated `certificates_identity` call) when `ctx.only_passive` is set,
the same pattern `web_application/tech_fingerprint.py` uses. Every port-scanning,
fingerprinting, and traceroute technique is skipped entirely.

## Techniques

Every technique follows the same **hybrid tool-optional model** established in
`web_application/`/`domain_dns/`/`certificates_identity/`: try its Primary tool, then
Alternatives, then an always-available Python fallback — see
[Tools & installation](#tools--installation) and
[reconnaissance/tools.md](../tools.md#7-network--infrastructure--full-tool-tables) for
full install commands.

| # | Technique | What it is | Why it matters (purpose) | P/A | Primary → Alt → Python fallback | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|---|
| 1 | **IP resolution + ASN lookup** | Map hostname→IPs→owning ASN/org | Reveals real IP ranges, self-hosted vs. cloud; everything else in this domain keys off it | P | `asnmap` → `whois`(on IP) → Team Cymru IP-to-ASN DNS service (`dnspython`, no key) | ASN + org per IP | Scope; CDN/cloud matching (#7/#8) |
| 2 | **Port scanning (TCP)** | Probe ports for open TCP services | The core "what's exposed" step — every open port is a potential entry | A | `nmap`(`-sT`) → `naabu`/`masscan` → threaded `socket.connect_ex` sweep, top-N bundled ports | Open/closed/filtered per port | Service fingerprinting (#4); new web ports → pipeline |
| 3 | **Port scanning (UDP)** | Probe UDP services (DNS, SNMP, etc.) | UDP services (SNMP, NTP) are often overlooked and misconfigured | A | `nmap -sU` → — → connected-UDP-socket probe over common ports | open / closed / `open\|filtered` per port | Service-specific testing |
| 4 | **Service/version fingerprint** | Banner-grab to identify software + version | Version → known-CVE lookup; identifies the exact app server/framework | A | `nmap -sV` → — → banner read / raw HTTP `HEAD` + regex match | Service+version per open port | CVE correlation; tech stack |
| 5 | **OS fingerprinting** | Infer the operating system from stack behavior | Narrows exploit selection and infra type | A | `nmap -O` → — → system `ping` binary, TTL bucketed against known OS defaults | OS guess (heuristic unless `nmap -O` ran) | Exploit/finding context |
| 6 | **Traceroute / topology** | Map the network path to the host | Reveals load balancers, filtering hops, hosting location | A | `traceroute` → `mtr` → unprivileged ICMP `SOCK_DGRAM` traceroute (honest `testable:false` if unprivileged) | Hop list | Infra understanding |
| 7 | **CDN / WAF / LB detection** | Detect Cloudflare/Akamai/etc. in front of the host | Tells you the IP you see isn't the origin; changes how you test | P/A | `cdncheck` → `wafw00f` → ASN/org-string match (passive) + one optional HTTP `HEAD` header check (active, skipped under `--only-passive`) | CDN/WAF flags | Origin-IP hunting; evasion planning |
| 8 | **Cloud-provider fingerprint** | Identify AWS/Azure/GCP by ASN org string | Points to cloud-specific attack surface (metadata, buckets) | P | `cdncheck`(`-cloud`) → — → ASN org-string regex match | Provider label + metadata-endpoint reference | [cloud_thirdparty/](../cloud_thirdparty/README.md) |
| 9 | **Firewall / IDS detection** | Detect filtering / packet-dropping behavior | Informs stealth and whether results are being blocked | A | `nmap -sA` → — → summary of `port_scan_tcp`'s already-collected open/closed/filtered counts (zero new probes) | Filtering profile | Scan tuning |
| 10 | **SSL/TLS inspection** | Enumerate certs, ciphers, protocol versions, expiry | Weak TLS is a finding; certs leak hostnames (SANs) | P/A | *(delegates to* [certificates_identity/](../certificates_identity/README.md)*, not reimplemented)* | TLS summary + SANs, folded into this domain's findings | Weak-crypto findings |
| 11 | **Shodan/Censys/ZoomEye** | Query internet-wide scan databases for the target's IPs | Free, passive, historical view of exposed services & banners | P | Shodan REST API → Censys REST API v2 → *(no fallback — skipped gracefully without a key)* | Exposed-service records | Confirms/expands active scan results |

**Ownership note:** the real TLS/cert inspection code lives in
[certificates_identity/](../certificates_identity/README.md) (`cert_inspect.py`,
`tls_weakness.py`, `mtls_detect.py`). Technique 10 (`tls_inspect.py`) does **not**
reimplement chain parsing or weak-crypto checks — it calls
`certificates_identity.orchestrator.run_cert_recon()` directly and folds the result
(cert summary, findings, query count) into this domain's own profile.

## What this feeds downstream

- **Newly discovered web ports** (e.g. 8080, 8443, 3000) become additional `TARGET_URL`s
  for `attack_surface/` + `ZAPScanner` — a host may serve apps on non-standard ports the
  DNS layer alone wouldn't reveal.
- **Service + version data** enables **CVE correlation** and enriches the asset inventory's
  per-host `tech[]` field.
- **CDN/WAF detection** changes downstream strategy (the scanned IP may be an edge node,
  not the origin) and is recorded so the agentic stage knows a WAF is present.
- **Cloud-provider labels + metadata-endpoint references →**
  [cloud_thirdparty/](../cloud_thirdparty/README.md), which uses them for SSRF correlation
  in the agentic exploitation stage.
- **Firewall/filtering profile** informs scan tuning for later active stages.

## Tools & installation

Full per-tool install commands and what's already installed in a given environment
live in the shared registry:
**[reconnaissance/tools.md](../tools.md#7-network--infrastructure--full-tool-tables)**.
Nothing needs to be installed to run this system — every technique has a pure-Python
fallback (stdlib `socket`/`ssl`/`subprocess` + `dnspython`/`requests`, all regular
dependencies) that runs with zero external tools and zero elevated privileges;
installing `nmap`/`naabu`/`masscan`/`asnmap`/`traceroute`/`mtr`/`cdncheck` strengthens
results automatically.

## Architecture & how to run

```
reconnaissance/network_infrastructure/
├── context.py            # NetworkReconContext: IP resolution, scope enforcement, port-table accumulator, probe_count
├── models.py              # PortResult, HostNetworkProfile, NetworkReconResult
├── orchestrator.py        # run_network_recon(): dependency-ordered, concurrent, isolated (shares _orchestrator_base.py with the other domains)
├── cli.py, __main__.py
├── _patterns.py             # bundled top-ports lists, banner regexes, TTL/CDN/cloud signature tables
├── plan.md                  # the build plan this implementation followed
└── techniques/
    ├── asn_lookup.py           # #1
    ├── port_scan_tcp.py        # #2
    ├── port_scan_udp.py        # #3
    ├── service_fingerprint.py  # #4
    ├── os_fingerprint.py       # #5
    ├── traceroute.py           # #6
    ├── cdn_waf_detect.py       # #7
    ├── cloud_fingerprint.py    # #8
    ├── firewall_detect.py      # #9
    ├── tls_inspect.py          # #10 — delegates to certificates_identity
    └── exposure_search.py      # #11
```

**Run it:**

```bash
python -m reconnaissance.network_infrastructure --target testfire.net
python -m reconnaissance.network_infrastructure --target testfire.net --only-passive
python -m reconnaissance.network_infrastructure --target testfire.net --top-ports 25
python -m reconnaissance.network_infrastructure --target testfire.net --techniques asn_lookup,port_scan_tcp,service_fingerprint
```

**How it works:** same model as
[certificates_identity/](../certificates_identity/README.md#architecture--how-to-run) —
dependency-ordered layers (`_orchestrator_base.topological_layers()`, shared across all
four built domains), one technique's failure never aborts the run, `--only-passive`
skips every `PASSIVE = False` technique. The `DEPENDS_ON` graph resolves into exactly
two layers:
- **Layer 1** (no deps, run concurrently): `asn_lookup`, `port_scan_tcp`, `port_scan_udp`,
  `os_fingerprint`, `traceroute`, `exposure_search`
- **Layer 2** (depend on layer 1): `service_fingerprint`, `firewall_detect`, `tls_inspect`
  (need `port_scan_tcp`'s open-port data); `cdn_waf_detect`, `cloud_fingerprint` (need
  `asn_lookup`'s ASN/org data)

**Scope enforcement is stricter here than in `domain_dns`/`certificates_identity`.** Those
two domains instantiate `ScopeGuard` but don't actively enforce it on their one
inherently-in-scope connection (the recon target itself). This domain **does** enforce
it: `NetworkReconContext` resolves the target's IPs at construction, seeds `ScopeGuard`
with them, and every technique iterates `ctx.scoped_ips()` (never `ctx.ips` directly)
before opening a socket — because port scanning/traceroute touch resolved IPs directly,
and a shared/CDN IP can belong to another tenant entirely (see
[Legal & scope caution](#legal--scope-caution)).

**A real, environment-dependent limitation, not hidden** (same "report honestly, never
silently claim success" convention `certificates_identity/tls_weakness.py` established
with `protocol_downgrade_testable`):
- `os_fingerprint`'s Python fallback is a TTL heuristic (`os_confidence: "heuristic"`),
  never claimed as authoritative — only `nmap -O` (when it has raw-socket privileges) is.
- `traceroute`'s Python fallback needs `net.ipv4.ping_group_range` to cover the running
  user/group for its unprivileged ICMP socket; when it doesn't (common in containers —
  confirmed during this build's own sandboxed test run), it reports `testable: false`
  with the reason rather than an empty hop list.
- `port_scan_udp` results legitimately include `open|filtered` — that's UDP scanning's
  inherent ambiguity (a silent service and a silently-dropping firewall look identical
  from outside), not a parsing gap.
- `firewall_detect`'s and `os_fingerprint`'s `nmap` primaries need raw-socket privileges
  (`-sA`, `-O`) this process may not have; when `nmap` can't produce a usable result the
  technique transparently falls through to its Python fallback rather than reporting a
  tool error.

**Verified against a live target during this build:** a full run against `testfire.net`
resolved its IP and AS33070 (Rackspace) via the Team Cymru fallback, ran a 25-port TCP/UDP
scan via `nmap`, fingerprinted OS via the `ping`-TTL fallback (`nmap -O` had no raw-socket
privileges in the sandbox), fell back from `traceroute` to `mtr` for topology, correctly
flagged a "likely stateful firewall present" profile, and — via `tls_inspect`'s delegation
— surfaced `certificates_identity`'s finding that testfire.net's live certificate had
expired and didn't match the hostname. All 11 techniques completed with zero failures.

**Output:** `Output/<hostname>/recon/network_infrastructure/<technique>.json` per
technique, plus a consolidated `Output/<hostname>/recon/network_infrastructure.json` —
same convention as the other three domains.

**Env knobs** (see repo-root `.env.example`): `RECON_PORT_SCAN_TIMEOUT` (default 1.5s —
much shorter than `RECON_HTTP_TIMEOUT`, a per-port connect probe should fail fast),
`RECON_PORT_SCAN_CONCURRENCY` (default 50 — much higher than `RECON_CONCURRENCY`'s
HTTP-politeness-oriented default of 8), `RECON_PORT_TOP_N` (default 100, also settable
per-run via `--top-ports`), `RECON_TRACEROUTE_MAX_HOPS` (default 30),
`RECON_TRACEROUTE_TIMEOUT` (default 2s per hop), `RECON_SHODAN_API_KEY`,
`RECON_CENSYS_API_ID`/`RECON_CENSYS_API_SECRET` (all three optional — `exposure_search`
skips gracefully, not an error, when unset).

## Legal & scope caution

Port scanning, banner grabbing, and OS/firewall fingerprinting are **active** and can be
treated as hostile activity (and in some jurisdictions are illegal without authorization).
**Never scan IP ranges you have not confirmed are in scope** — cloud IPs rotate, and a
netblock may belong to a shared provider, not your target. This is enforced in code, not
just documented: `NetworkReconContext` resolves the target's own IPs and only those are
considered in-scope for active probing (`ctx.scoped_ips()`); it does not extend trust to
other IPs discovered along the way (e.g. traceroute intermediate hops are recorded, never
scanned). Passive Shodan/Censys/ASN lookups are safe. When a CDN is detected, remember the
origin IP may be third-party infrastructure that is explicitly out of scope. This process
never attempts privilege escalation (no `sudo`/setuid calls) — where a technique's primary
tool needs raw-socket privileges it doesn't have, it degrades honestly to its unprivileged
Python fallback (or reports `testable: false`) rather than trying to acquire them.

## Related

- [domain_dns/](../domain_dns/README.md) — supplies the IPs this domain scans.
- [certificates_identity/](../certificates_identity/README.md) — TLS inspection is
  delegated here, not reimplemented; cert SANs found there feed subdomain discovery.
- [cloud_thirdparty/](../cloud_thirdparty/README.md) — consumes cloud-provider labels
  and cloud metadata-endpoint references from technique 8.
- `plan.md` (this directory) — the implementation plan this build followed.
