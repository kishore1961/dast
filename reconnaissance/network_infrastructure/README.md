# Network & Infrastructure Reconnaissance

← Back to [reconnaissance/](../README.md)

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

- **Passive:** Shodan/Censys/ZoomEye have already scanned the whole internet — you can read
  a host's open ports and banners without touching it. ASN/BGP lookups map ownership.
- **Active:** direct port scanning and banner grabbing give you *current, precise* results
  the passive databases may have missed or that changed since their last scan. Active
  scanning is loud and is the classic "you are now touching the target" line.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **IP resolution + ASN lookup** | Map hostnames→IPs→owning ASN/netblock | Reveals the target's real IP ranges and which are self-hosted vs cloud | P | `dnsx`, `asnmap`, `whois` on IP, BGP tools | IP ranges + ASN | Scope; which IPs to scan |
| **Port scanning (TCP)** | Probe ports for open TCP services | The core "what's exposed" step — every open port is a potential entry | A | `nmap`, `masscan`, `naabu` | Open-port list per host | Service fingerprinting; new web ports → pipeline |
| **Port scanning (UDP)** | Probe UDP services (DNS, SNMP, etc.) | UDP services (SNMP, NTP) are often overlooked and misconfigured | A | `nmap -sU` | Open UDP services | Service-specific testing |
| **Service/version fingerprint** | Banner-grab to identify software + version | Version → known-CVE lookup; identifies the exact app server/framework | A | `nmap -sV`, banner grabbing | Service+version per port | CVE correlation; tech stack |
| **OS fingerprinting** | Infer the operating system from stack behavior | Narrows exploit selection and infra type | A | `nmap -O`, TTL/TCP analysis | OS guess | Exploit/finding context |
| **Traceroute / topology** | Map the network path to the host | Reveals load balancers, filtering hops, hosting location | A | `traceroute`, `mtr` | Path/hop data | Infra understanding |
| **CDN / WAF / LB detection** | Detect Cloudflare/Akamai/etc. in front of the host | Tells you the IP you see isn't the origin; changes how you test | P/A | `cdncheck`, `wafw00f`, header/ASN analysis | CDN/WAF flags | Origin-IP hunting; evasion planning |
| **Cloud-provider fingerprint** | Identify AWS/Azure/GCP by IP range/behavior | Points to cloud-specific attack surface (metadata, buckets) | P | IP-range matching, `cdncheck` | Provider label per host | [cloud_thirdparty/](../cloud_thirdparty/README.md) |
| **Firewall / IDS detection** | Detect filtering / packet-dropping behavior | Informs stealth and whether results are being blocked | A | `nmap` ACK scans, timing analysis | Filtering profile | Scan tuning |
| **SSL/TLS inspection** | Enumerate certs, ciphers, protocol versions, expiry | Weak TLS is a finding; certs leak hostnames (SANs) | P/A | `sslscan`, `testssl.sh`, `openssl s_client` | TLS report + SANs | [certificates_identity/](../certificates_identity/README.md); weak-crypto findings |
| **Shodan/Censys/ZoomEye** | Query internet-wide scan databases for the target's IPs | Free, passive, historical view of exposed services & banners | P | Shodan/Censys APIs | Exposed-service records | Confirms/expands active scan results |

## What this feeds downstream

- **Newly discovered web ports** (e.g. 8080, 8443, 3000) become additional `TARGET_URL`s
  for `attack_surface/` + `ZAPScanner` — a host may serve apps on non-standard ports the
  DNS layer alone wouldn't reveal.
- **Service + version data** enables **CVE correlation** and enriches the asset inventory's
  per-host `tech[]` field.
- **CDN/WAF detection** changes downstream strategy (the scanned IP may be an edge node,
  not the origin) and is recorded so the agentic stage knows a WAF is present.
- **Cloud-provider labels →** [cloud_thirdparty/](../cloud_thirdparty/README.md).

## Planned module layout (future code)

```
network_infrastructure/
├── __init__.py
├── asn_lookup.py          # IP→ASN/netblock, ownership
├── port_scan.py           # TCP/UDP scanning wrapper (nmap/naabu/masscan)
├── service_fingerprint.py # banner grab + version → CVE hints
├── waf_cdn.py             # CDN/WAF/LB detection
├── cloud_fingerprint.py   # provider identification by IP range
├── tls_inspect.py         # cipher/protocol/expiry scan (shared with certificates_identity)
└── exposure_search.py     # Shodan/Censys/ZoomEye passive lookups
```

Writes to `Output/<hostname>/recon/network_infrastructure/*.json`.

## Legal & scope caution

Port scanning, banner grabbing, and OS/firewall fingerprinting are **active** and can be
treated as hostile activity (and in some jurisdictions are illegal without authorization).
**Never scan IP ranges you have not confirmed are in scope** — cloud IPs rotate, and a
netblock may belong to a shared provider, not your target. Passive Shodan/Censys/ASN
lookups are safe. When a CDN is detected, remember the origin IP may be third-party
infrastructure that is explicitly out of scope.

## Related

- [domain_dns/](../domain_dns/README.md) — supplies the IPs this domain scans.
- [certificates_identity/](../certificates_identity/README.md) — TLS inspection is shared;
  cert SANs found here feed subdomain discovery.
- [cloud_thirdparty/](../cloud_thirdparty/README.md) — consumes cloud-provider labels.
