# Build `reconnaissance/network_infrastructure/` (full implementation) + `reconnaissance/tools.md`

## Context

`reconnaissance/` has three fully-implemented domains (`domain_dns/`, `certificates_identity/`,
`web_application/`) that all share one architecture: `_orchestrator_base.py` (topological
layering + concurrent execution), `_config.py` (env knobs), `_storage.py` (JSON output),
`_helpers.py` (`ScopeGuard`, dedup/normalize), `models.py` (shared `Finding`), and
`reconnaissance/tools/{catalog.py,registry.py}` (the "hybrid tool-optional" engine: every
technique tries a Primary external tool, then Alternatives, then a pure-Python fallback that
needs zero installs). `network_infrastructure/` currently has **only a README** (planned,
undocumented in code). This plan builds it to the same standard as the other three domains,
and adds a **`reconnaissance/tools.md`** section for it (the doc already has a TODO stub at
§9 for this exact domain — a full section replaces that stub, following the exact table
format §4/§5/§6 already use for the other three domains).

Two things were confirmed by exploration and shape this plan:
1. `certificates_identity/` is the smallest, cleanest template (4 techniques, ~2-hop
   `DEPENDS_ON` chain) — I'll mirror its file layout exactly.
2. `network_infrastructure/README.md` already has an explicit **ownership note**: TLS/cert
   inspection belongs to `certificates_identity/` and must be **reused**, not reimplemented.
   The plan honors this by having `tls_inspect.py` call `certificates_identity.orchestrator.run_cert_recon()`
   directly rather than duplicating socket/x509 code.

No new required Python dependencies — everything is built on stdlib (`socket`, `ssl`,
`subprocess`) plus already-declared deps (`dnspython`, `requests`, `cryptography`). This
preserves the "zero external installs needed, tools only strengthen results" guarantee the
other three domains make.

## Final technique list (11, matches the README's existing table) + dependency layers

| # | Technique key | P/A | `DEPENDS_ON` | Primary tool | Alternative(s) | Python fallback (always works, no root) |
|---|---|---|---|---|---|---|
| 1 | `asn_lookup` | P | — | `asnmap` | `whois` (on IP, reuse existing `whois` tool key) | Team Cymru DNS TXT lookup (`origin.asn.cymru.com`/`asn.cymru.com` via **dnspython**, already a dep) — no API key |
| 2 | `port_scan_tcp` | A | — | `nmap` | `naabu`, `masscan` | Threaded `socket.connect_ex` scan over bundled top-100 TCP ports; classifies **open / closed / filtered** (timeout=filtered, refused=closed) |
| 3 | `port_scan_udp` | A | — | `nmap -sU` | — | Connected UDP socket per common port (53,123,161,500,...): `ConnectionRefusedError`→closed, data back→open, timeout→`open\|filtered` (standard UDP-scan ambiguity, documented) |
| 4 | `service_fingerprint` | A | `port_scan_tcp` | `nmap -sV` | — | Banner grab on each open port (raw `HEAD` for web ports, raw read for others) + regex match (`SERVICE_BANNER_PATTERNS`) |
| 5 | `os_fingerprint` | A | — | `nmap -O` | — | Shell out to system `ping` binary, parse `ttl=`, bucket against `TTL_OS_SIGNATURES` (heuristic only, always labeled as such) |
| 6 | `traceroute` | A | — | `traceroute` | `mtr` | Best-effort unprivileged ICMP `SOCK_DGRAM` traceroute; if `PermissionError`, reports `{"testable": false, "reason": ...}` — never silently empty |
| 7 | `cdn_waf_detect` | P/A | `asn_lookup` | `cdncheck` | `wafw00f` | ASN/org-string match against `CDN_ASN_SIGNATURES` (passive, reuses asn_lookup data); one optional HTTP HEAD for header markers (`cf-ray`, `x-akamai-*`, etc.) only when not `--only-passive` |
| 8 | `cloud_fingerprint` | P | `asn_lookup` | `cdncheck` | — | Regex match of ASN org string against `CLOUD_ORG_PATTERNS` (AWS/Azure/GCP/etc.) — reuses `asn_lookup` output, zero new requests |
| 9 | `firewall_detect` | A | `port_scan_tcp` | `nmap -sA` | — | Pure summary of `port_scan_tcp`'s open/closed/filtered counts (a connect-scan already distinguishes filtered-vs-closed — no raw socket needed) |
| 10 | `tls_inspect` | P/A | `port_scan_tcp` | *(delegates)* | — | Calls `certificates_identity.orchestrator.run_cert_recon([target], only_passive=ctx.only_passive)` **only if** 443/8443 found open (or unconditionally under passive mode); folds cert findings into this domain's profile |
| 11 | `exposure_search` | P | — | Shodan REST API (`RECON_SHODAN_API_KEY`) | Censys REST API v2 (`RECON_CENSYS_API_ID`/`_SECRET`) | Skipped gracefully (not an error) when no key is configured — same convention as `domain_dns`'s `RECON_SECURITYTRAILS_API_KEY` |

`topological_layers()` resolves this into exactly 2 layers:
- **Layer 1** (no deps, run concurrently): `asn_lookup`, `port_scan_tcp`, `port_scan_udp`, `os_fingerprint`, `traceroute`, `exposure_search`
- **Layer 2** (depend on layer 1): `service_fingerprint`, `firewall_detect`, `tls_inspect` (all need `port_scan_tcp`); `cdn_waf_detect`, `cloud_fingerprint` (need `asn_lookup`)

Design principle followed throughout: **no Python-fallback path ever needs elevated
privileges.** UDP-closed detection uses connected-UDP `ConnectionRefusedError` (works
unprivileged on Linux); OS fingerprinting shells out to the system `ping` binary (already
privileged/capable, we just parse its output) instead of building raw ICMP; traceroute
attempts unprivileged `SOCK_DGRAM` ICMP and honestly reports `testable: false` if the
platform refuses it, exactly mirroring `tls_weakness.py`'s `protocol_downgrade_testable`
"never silently claim success" pattern.

## Shared-infrastructure change required: `type: "api"` tools

This is the first domain with API-key-gated tools (Shodan/Censys — no CLI, no binary). Small,
backward-compatible addition to `reconnaissance/tools/`:

- **`catalog.py`**: extend `ToolSpec` with an optional `env_keys: List[str]` field. Add entries:
  ```python
  "shodan_api": {"type": "api", "env_keys": ["RECON_SHODAN_API_KEY"], "passive": True,
                 "install": "no install — obtain a key at shodan.io", "notes": "REST API called directly via requests, no SDK dependency"},
  "censys_api": {"type": "api", "env_keys": ["RECON_CENSYS_API_ID", "RECON_CENSYS_API_SECRET"], "passive": True,
                 "install": "no install — obtain credentials at censys.io", "notes": "REST API v2 via requests + basic auth"},
  ```
- **`registry.py`**: in `resolve_path`/`is_available`, branch on `TOOLS[key]["type"] == "api"` →
  available iff every `env_keys` entry is set in the environment (no `shutil.which`). `choose()`
  needs no change (it already just calls `is_available` in order). `run()` is **not** used for
  api-type tools — the `exposure_search` technique makes its own `requests.get(...)` calls
  directly; it only calls `ctx.registry.is_available("shodan_api")` to decide whether to try.

## New files (mirrors `certificates_identity/` exactly)

```
reconnaissance/network_infrastructure/
├── __init__.py            # from .context import NetworkReconContext; from .orchestrator import run_network_recon
├── __main__.py             # sys.exit(main())
├── cli.py                  # --target/--domains, --techniques, --only-passive, --concurrency,
│                             --top-ports N, --print-json  (argparse, same shape as certificates_identity/cli.py)
├── context.py               # NetworkReconContext
├── models.py                 # PortResult, HostNetworkProfile, NetworkReconResult
├── orchestrator.py            # run_network_recon() — byte-for-byte same loop shape as run_cert_recon()
├── _patterns.py                # TOP_100_TCP_PORTS, COMMON_UDP_PORTS, SERVICE_BANNER_PATTERNS,
│                                 TTL_OS_SIGNATURES, CDN_ASN_SIGNATURES, CDN_HEADER_MARKERS, CLOUD_ORG_PATTERNS
├── README.md                   # rewritten (see below)
└── techniques/
    ├── __init__.py              # contract docstring (NAME/PASSIVE/DEPENDS_ON/TOOLS/run(ctx)->dict)
    ├── asn_lookup.py             # #1
    ├── port_scan_tcp.py          # #2
    ├── port_scan_udp.py          # #3
    ├── service_fingerprint.py    # #4
    ├── os_fingerprint.py         # #5
    ├── traceroute.py             # #6
    ├── cdn_waf_detect.py         # #7
    ├── cloud_fingerprint.py      # #8
    ├── firewall_detect.py        # #9
    ├── tls_inspect.py            # #10 — delegates to certificates_identity
    └── exposure_search.py        # #11
```

### `context.py` — `NetworkReconContext`
Same shape as `CertReconContext`/`DnsReconContext`: `self.target`, `self.registry`
(`get_registry()`), `self.scope = ScopeGuard([self.target])`, `threading.Lock`-guarded
`self.probe_count`, `self.profile = HostNetworkProfile(host=self.target)`, `self.results: Dict`.
Domain-specific additions:
- `self.ips: List[str]` — resolved on init via `socket.getaddrinfo` (falls back cleanly if
  target is already an IP literal).
- **Unlike DNS/cert domains, `ScopeGuard` IS actively enforced here** before any socket-level
  probe (`ctx.scope.guard(ip)`), because port scanning/traceroute touch resolved IPs directly
  and a shared/CDN IP can belong to another tenant — this is exactly the caution the README's
  existing "Legal & scope caution" section already calls out.
- `add_port(PortResult)`, `add_finding(Finding)`, `set_result(name, data)` — thread-safe,
  same convention as the other two contexts.

### `models.py`
```python
@dataclass
class PortResult:
    port: int; protocol: str = "tcp"; state: str = "unknown"   # open|closed|filtered|open|filtered
    service: str = ""; version: str = ""; banner: str = ""

@dataclass
class HostNetworkProfile:
    host: str; ips: List[str] = field(default_factory=list)
    asn: str = ""; asn_org: str = ""
    ports: List[PortResult] = field(default_factory=list)
    os_guess: str = ""; os_confidence: str = "heuristic"
    cdn: str = ""; waf: str = ""; cloud_provider: str = ""
    firewall_profile: str = ""
    tls_summary: Dict[str, Any] = field(default_factory=dict)   # folded in from certificates_identity
    findings: List[Finding] = field(default_factory=list)

@dataclass
class NetworkReconResult:
    target: str; domain: str; run_id: str; generated_at: str
    profile: HostNetworkProfile
    techniques_run: List[str] = field(default_factory=list)
    techniques_failed: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    probe_count: int = 0
    # to_dict(), all_findings property — same pattern as CertIdentityResult
```
Reuses `Finding` from `reconnaissance/models.py`; does **not** reuse `HostProfile` (that's
web_application-shaped) — same precedent `domain_dns`/`certificates_identity` already set.

### `orchestrator.py`
`_TECHNIQUE_MODULE_NAMES` = the 11 keys above. `run_network_recon(targets, techniques=None,
only_passive=False, concurrency=None) -> List[NetworkReconResult]` — identical loop structure
to `run_cert_recon`/`run_domain_recon` (layered `ThreadPoolExecutor`, per-technique try/except
into `techniques_failed`, `save_technique_result`/`save_consolidated` with
`domain="network_infrastructure"`, `run_id` prefix `"recon-net"`).

### `techniques/tls_inspect.py` (the reuse technique)
```python
NAME = "tls_inspect"; PASSIVE = True; DEPENDS_ON = ["port_scan_tcp"]; TOOLS = []

def run(ctx: NetworkReconContext) -> Dict[str, Any]:
    tls_ports = [p.port for p in ctx.profile.ports if p.port in (443, 8443) and p.state == "open"]
    if not tls_ports and not ctx.only_passive:
        return {"technique": NAME, "skipped": "no open TLS port found"}
    from reconnaissance.certificates_identity.orchestrator import run_cert_recon
    cert_results = run_cert_recon([ctx.target], only_passive=ctx.only_passive)
    ...  # fold cert_results[0].profile summary + findings into ctx.profile.tls_summary / ctx.add_finding(...)
```
This directly satisfies the README's existing ownership note instead of re-parsing x509
certs a second time.

## `_patterns.py` contents (bundled, zero-install data)
- `TOP_100_TCP_PORTS` — curated well-known top-100 list (21,22,23,25,53,80,110,111,135,139,
  143,443,445,993,995,1723,3306,3389,5900,8080,8443,... full 100).
- `COMMON_UDP_PORTS` — 53,67,68,69,123,137,138,161,162,500,514,520,1900,4500,5353.
- `SERVICE_BANNER_PATTERNS` — regexes for SSH/FTP/SMTP/HTTP Server headers → (service, version).
- `TTL_OS_SIGNATURES` — TTL bucket → OS family (e.g. 60–64→Linux/Unix, 121–128→Windows,
  250–255→network gear/Solaris), each entry noting this is heuristic-only.
- `CDN_ASN_SIGNATURES` — ASN number/org substring → provider name (Cloudflare AS13335,
  Akamai AS20940/AS16625, Fastly AS54113, Amazon CloudFront AS16509, Google, Microsoft).
- `CDN_HEADER_MARKERS` — `cf-ray`, `x-akamai-*`, `x-served-by`, `x-amz-cf-id`, etc.
- `CLOUD_ORG_PATTERNS` — regex over ASN org string for AWS/AZURE/GOOGLE/etc.

## Config, env, catalog additions

`_config.py` (new constants, following the `RECON_TLS_TIMEOUT` precedent of per-domain
knobs rather than reusing another domain's timeout):
```python
RECON_PORT_SCAN_TIMEOUT = float(os.getenv("RECON_PORT_SCAN_TIMEOUT", "1.5"))
RECON_PORT_SCAN_CONCURRENCY = int(os.getenv("RECON_PORT_SCAN_CONCURRENCY", "50"))
RECON_PORT_TOP_N = int(os.getenv("RECON_PORT_TOP_N", "100"))
RECON_TRACEROUTE_MAX_HOPS = int(os.getenv("RECON_TRACEROUTE_MAX_HOPS", "30"))
RECON_TRACEROUTE_TIMEOUT = float(os.getenv("RECON_TRACEROUTE_TIMEOUT", "2"))
RECON_SHODAN_API_KEY = os.getenv("RECON_SHODAN_API_KEY", "")
RECON_CENSYS_API_ID = os.getenv("RECON_CENSYS_API_ID", "")
RECON_CENSYS_API_SECRET = os.getenv("RECON_CENSYS_API_SECRET", "")
```
Mirror these into `.env.example` with comments (optional, gracefully skipped when unset —
same wording style already used for `RECON_SECURITYTRAILS_API_KEY`).

`tools/catalog.py` — new `TOOLS` entries: `naabu`, `masscan`, `asnmap`, `traceroute`, `mtr`,
`cdncheck`, `shodan_api`, `censys_api` (nmap/whois/wafw00f already exist, reused as-is). New
`TECHNIQUE_TOOLS` rows for all 11 technique keys above.

## `reconnaissance/tools.md` update

Add a new full section (`## 5. Network & Infrastructure — full tool tables`, renumbering
the later sections by one — Web App/DNS/Certs currently §4/§5/§6 become §4/§5/§6 unchanged
if inserted after Certs, or simplest: insert as new §7 right after Certs and shift
"Bundled/no-install baseline" and "Install matrix" down by one) with one
`| Tool | Type | Install | P/A | Role | Here | Notes |` table per technique (11 tables),
exactly matching the existing format. Update:
- §2 legend: add a short note on the new `api` tool type (env-var-gated, no binary, `Here`
  column shows "n/a" for these).
- §8 install matrix: add `go install .../naabu`, `go install .../asnmap`,
  `go install .../cdncheck`, `apt install masscan traceroute mtr-tiny` lines, each commented
  with which technique it upgrades.
- §9 scaffold section: replace the "Network & Infrastructure" TODO stub with a pointer to
  the new full section (matches how Web App/DNS/Certs are no longer listed there).

## `network_infrastructure/README.md` update

- Rewrite the technique table's "Typical tools/methods" column into the same
  `Primary → Alt → Python fallback` 3-arrow format the other domains use, referencing
  `reconnaissance/tools.md` for full install commands.
- Replace "Planned module layout" (flat files) with the actual `techniques/` subpackage
  tree above, matching `certificates_identity/README.md`'s "Architecture & how to run"
  section shape — include real `python -m reconnaissance.network_infrastructure --target ...`
  run examples.
- Add an explicit note that `tls_inspect` **calls** `certificates_identity.orchestrator.run_cert_recon()`
  (not a duplicate implementation) — closing the loop on the ownership note that already
  exists in both READMEs.
- Expand "Legal & scope caution" with the concrete, honest limitations this plan bakes in:
  OS fingerprinting is TTL-heuristic only (not authoritative), traceroute/ACK-scan-style
  firewall detection degrade honestly (`testable: false`) rather than guessing when
  unprivileged, UDP scan results include the inherent `open|filtered` ambiguity.
- Fix the stale top-level `reconnaissance/README.md` status line ("Status: documentation-first
  ... No Python is implemented yet") to reflect that 3 (soon 4) domains are implemented —
  small accuracy fix while touching this area.

## Tests

Add `tests/test_recon_network.py` mirroring the existing network-free pattern in
`tests/test_recon_certs.py`/`test_recon_dns.py` (mock `socket`/`ctx.registry`, no real
network calls): technique contract checks (`NAME`/`PASSIVE`/`DEPENDS_ON`/`TOOLS` exist,
`run(ctx)` returns a dict), `topological_layers()` produces the expected 2-layer DAG for
this domain's `DEPENDS_ON` set, port-scan python-fallback classification logic (mock
`socket.connect_ex` return codes → open/closed/filtered), TTL→OS bucket mapping, CDN/cloud
ASN-string matching, `models.to_dict()` round-trips, and CLI arg parsing. Not part of
`bench/` — that harness is scoped to `web_application/` per its README and extending it is
out of scope here.

## Verification

1. `python -m reconnaissance.network_infrastructure --target testfire.net --only-passive --print-json`
   — confirm only passive techniques run (`asn_lookup`, `exposure_search` if keyed,
   `cloud_fingerprint`/`cdn_waf_detect` in passive mode) and `probe_count` reflects that.
2. `python -m reconnaissance.network_infrastructure --target testfire.net` (full active run)
   — confirm `Output/testfire.net/recon/network_infrastructure/*.json` per technique plus
   the consolidated `network_infrastructure.json`, and that `tls_inspect.json` shows real
   data pulled from `certificates_identity` rather than an empty/skipped stub.
3. `pytest tests/test_recon_network.py -v` — new tests pass, network-free, fast.
4. Confirm no regression: `pytest tests/test_recon_certs.py tests/test_recon_dns.py tests/test_recon_web.py -v`
   still pass after the `tools/catalog.py`/`registry.py` "api" type addition.
