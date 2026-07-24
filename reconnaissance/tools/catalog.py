## catalog.py
#
# Machine-readable twin of reconnaissance/tools.md. Every tool referenced by a
# technique module must have an entry here (kept in sync by hand — see tools.md
# section 1). ToolRegistry (registry.py) reads this to decide what's available and how
# to invoke it; technique modules never hardcode a binary name directly.

from __future__ import annotations

from typing import Any, Dict, List, TypedDict


class ToolSpec(TypedDict, total=False):
    type: str          # "cli" | "python" | "api"
    bin_names: List[str]     # candidate executable names to look for on PATH
    passive: bool
    install: str
    notes: str
    pd_httpx: bool      # True only for the ProjectDiscovery httpx entry — triggers the
                         # collision-safe detection path in registry.py (see tools.md §2)
    version_flag: str   # flag used to print a version/banner string, for disambiguation
    env_keys: List[str]  # type="api" only: env var names that must ALL be set for this
                          # tool to be considered available — see registry.py's is_available()


# ── Individual tool definitions ────────────────────────────────────────────────────
TOOLS: Dict[str, ToolSpec] = {
    "pd_httpx": {
        "type": "cli", "bin_names": ["httpx"], "passive": False, "pd_httpx": True,
        "version_flag": "-version",
        "install": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "notes": "ProjectDiscovery prober. Collides by name with the python-httpx CLI — see tools.md section 2.",
    },
    "httprobe": {
        "type": "cli", "bin_names": ["httprobe"], "passive": False,
        "install": "go install github.com/tomnomnom/httprobe@latest",
    },
    "webanalyze": {
        "type": "cli", "bin_names": ["webanalyze"], "passive": True,
        "install": "go install github.com/rverton/webanalyze/cmd/webanalyze@latest",
    },
    "whatweb": {
        "type": "cli", "bin_names": ["whatweb"], "passive": False,
        "install": "apt install whatweb",
    },
    "nuclei": {
        "type": "cli", "bin_names": ["nuclei"], "passive": False,
        "install": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "notes": "Requires `nuclei -update-templates` before templated tags will match anything.",
    },
    "katana": {
        "type": "cli", "bin_names": ["katana"], "passive": False,
        "install": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    },
    "hakrawler": {
        "type": "cli", "bin_names": ["hakrawler"], "passive": False,
        "install": "go install github.com/hakluke/hakrawler@latest",
    },
    "gau": {
        "type": "cli", "bin_names": ["gau"], "passive": True,
        "install": "go install github.com/lc/gau/v2/cmd/gau@latest",
    },
    "ffuf": {
        "type": "cli", "bin_names": ["ffuf"], "passive": False,
        "install": "go install github.com/ffuf/ffuf/v2@latest",
    },
    "feroxbuster": {
        "type": "cli", "bin_names": ["feroxbuster"], "passive": False,
        "install": "cargo install feroxbuster",
    },
    "gobuster": {
        "type": "cli", "bin_names": ["gobuster"], "passive": False,
        "install": "go install github.com/OJ/gobuster/v3@latest",
    },
    "dirsearch": {
        "type": "cli", "bin_names": ["dirsearch"], "passive": False,
        "install": "pip install dirsearch",
    },
    "arjun": {
        "type": "cli", "bin_names": ["arjun"], "passive": False,
        "install": "pipx install arjun",
    },
    "x8": {
        "type": "cli", "bin_names": ["x8"], "passive": False,
        "install": "cargo install x8",
    },
    "paramspider": {
        "type": "cli", "bin_names": ["paramspider"], "passive": True,
        "install": "pipx install paramspider",
    },
    "kiterunner": {
        "type": "cli", "bin_names": ["kr", "kiterunner"], "passive": False,
        "install": "see https://github.com/assetnote/kiterunner releases",
    },
    "graphw00f": {
        "type": "cli", "bin_names": ["graphw00f"], "passive": False,
        "install": "pip install graphw00f",
    },
    "wpscan": {
        "type": "cli", "bin_names": ["wpscan"], "passive": False,
        "install": "gem install wpscan",
    },
    "droopescan": {
        "type": "cli", "bin_names": ["droopescan"], "passive": False,
        "install": "pip install droopescan",
    },
    "retire": {
        "type": "cli", "bin_names": ["retire"], "passive": True,
        "install": "npm install -g retire",
    },
    "wafw00f": {
        "type": "cli", "bin_names": ["wafw00f"], "passive": False,
        "install": "pip install wafw00f",
    },
    "nmap": {
        "type": "cli", "bin_names": ["nmap"], "passive": False,
        "install": "apt install nmap",
    },
    "gowitness": {
        "type": "cli", "bin_names": ["gowitness"], "passive": False,
        "install": "go install github.com/sensepost/gowitness@latest",
    },
    "aquatone": {
        "type": "cli", "bin_names": ["aquatone"], "passive": False,
        "install": "see https://github.com/michenriksen/aquatone releases",
    },
    # ── domain_dns tools ────────────────────────────────────────────────────────
    "subfinder": {
        "type": "cli", "bin_names": ["subfinder"], "passive": True,
        "install": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    },
    "dig": {
        "type": "cli", "bin_names": ["dig"], "passive": True,
        "install": "apt install dnsutils (or bind-utils)",
    },
    "whois": {
        "type": "cli", "bin_names": ["whois"], "passive": True,
        "install": "apt install whois",
    },
    "puredns": {
        "type": "cli", "bin_names": ["puredns"], "passive": False,
        "install": "go install github.com/d3mondev/puredns/v2@latest",
    },
    "massdns": {
        "type": "cli", "bin_names": ["massdns"], "passive": False,
        "install": "build from source: https://github.com/blechschmidt/massdns",
    },
    "amass": {
        "type": "cli", "bin_names": ["amass"], "passive": False,
        "install": "go install -v github.com/owasp-amass/amass/v4/...@master",
        "notes": "Passive mode (`amass enum -passive`) and active mode share the same binary.",
    },
    "altdns": {
        "type": "cli", "bin_names": ["altdns"], "passive": False,
        "install": "pip install py-altdns",
    },
    "dnsgen": {
        "type": "cli", "bin_names": ["dnsgen"], "passive": False,
        "install": "pip install dnsgen",
    },
    "gotator": {
        "type": "cli", "bin_names": ["gotator"], "passive": False,
        "install": "go install github.com/Josue87/gotator@latest",
    },
    "dnsx": {
        "type": "cli", "bin_names": ["dnsx"], "passive": True,
        "install": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    },
    "dnsrecon": {
        "type": "cli", "bin_names": ["dnsrecon"], "passive": True,
        "install": "pip install dnsrecon",
    },
    "subjack": {
        "type": "cli", "bin_names": ["subjack"], "passive": False,
        "install": "go install github.com/haccer/subjack@latest",
    },
    # ── certificates_identity tools ────────────────────────────────────────────
    "openssl": {
        "type": "cli", "bin_names": ["openssl"], "passive": False,
        "install": "apt install openssl",
        "notes": "s_client subcommand opens a live TLS connection — active, despite the binary being nearly universal.",
    },
    "sslscan": {
        "type": "cli", "bin_names": ["sslscan"], "passive": False,
        "install": "apt install sslscan",
    },
    "testssl": {
        "type": "cli", "bin_names": ["testssl.sh", "testssl"], "passive": False,
        "install": "git clone https://github.com/drwetter/testssl.sh",
    },
    # ── network_infrastructure tools ────────────────────────────────────────────
    "naabu": {
        "type": "cli", "bin_names": ["naabu"], "passive": False,
        "install": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "notes": "Fast SYN/CONNECT port scanner. SYN mode needs raw-socket privileges; falls back to CONNECT mode unprivileged.",
    },
    "masscan": {
        "type": "cli", "bin_names": ["masscan"], "passive": False,
        "install": "apt install masscan",
        "notes": "Async SYN scanner, needs raw-socket privileges (root/cap_net_raw) to run at full speed.",
    },
    "asnmap": {
        "type": "cli", "bin_names": ["asnmap"], "passive": True,
        "install": "go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest",
    },
    "traceroute": {
        "type": "cli", "bin_names": ["traceroute"], "passive": False,
        "install": "apt install traceroute (or inetutils-traceroute)",
        "notes": "Typically ships setuid/cap_net_raw-enabled already — no special handling needed by the caller.",
    },
    "mtr": {
        "type": "cli", "bin_names": ["mtr", "mtr-packet"], "passive": False,
        "install": "apt install mtr-tiny",
    },
    "cdncheck": {
        "type": "cli", "bin_names": ["cdncheck"], "passive": True,
        "install": "go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest",
        "notes": "IP-range-based CDN/WAF/cloud classification — covers both cdn_waf_detect and cloud_fingerprint.",
    },
    "shodan_api": {
        "type": "api", "env_keys": ["RECON_SHODAN_API_KEY"], "passive": True,
        "install": "no install — obtain a key at shodan.io",
        "notes": "REST API called directly via requests (no shodan SDK dependency). Skipped gracefully when the key is unset.",
    },
    "censys_api": {
        "type": "api", "env_keys": ["RECON_CENSYS_API_ID", "RECON_CENSYS_API_SECRET"], "passive": True,
        "install": "no install — obtain credentials at censys.io",
        "notes": "REST API v2 via requests + HTTP basic auth (no censys SDK dependency). Skipped gracefully when unset.",
    },
    # ── content_discovery tools ─────────────────────────────────────────────────
    "googler": {
        "type": "cli", "bin_names": ["googler"], "passive": True,
        "install": "apt install googler (or pip install googler)",
        "notes": "Search-engine CLI. No free Google API exists — search_dorking's core output is the dork-query set regardless.",
    },
    "waybackurls": {
        "type": "cli", "bin_names": ["waybackurls"], "passive": True,
        "install": "go install github.com/tomnomnom/waybackurls@latest",
    },
    "github_api": {
        "type": "api", "env_keys": ["RECON_GITHUB_TOKEN"], "passive": True,
        "install": "no install — create a token at github.com/settings/tokens (public_repo scope is enough)",
        "notes": "GitHub code-search REST API via requests (no PyGithub dependency). Skipped gracefully when the token is unset.",
    },
    "gitleaks": {
        "type": "cli", "bin_names": ["gitleaks"], "passive": True,
        "install": "go install github.com/gitleaks/gitleaks/v8@latest (or brew install gitleaks)",
        "notes": "Scans a LOCAL clone/filesystem for secrets — an Alt for deep repo review, not remote code search.",
    },
    "trufflehog": {
        "type": "cli", "bin_names": ["trufflehog"], "passive": True,
        "install": "pip install trufflehog (or the trufflesecurity release binary)",
        "notes": "Same local-scan character as gitleaks — Alt, not a keyless remote-search path.",
    },
    "exiftool": {
        "type": "cli", "bin_names": ["exiftool"], "passive": False,
        "install": "apt install libimage-exiftool-perl",
        "notes": "Broadest document/image metadata coverage. Active only because doc_metadata downloads the file first.",
    },
    "metagoofil": {
        "type": "cli", "bin_names": ["metagoofil"], "passive": False,
        "install": "pip install metagoofil (or clone from GitHub)",
    },
    "s3scanner": {
        "type": "cli", "bin_names": ["s3scanner"], "passive": False,
        "install": "pip install s3scanner (or the release binary)",
        "notes": "Bucket enumeration + permission testing. content_discovery only discovers; cloud_thirdparty/ does deep permission testing.",
    },
    "cloud_enum": {
        "type": "cli", "bin_names": ["cloud_enum", "cloud_enum.py"], "passive": False,
        "install": "pipx install cloud-enum (or clone from GitHub)",
    },
    "git_dumper": {
        "type": "cli", "bin_names": ["git-dumper", "gitdumper"], "passive": False,
        "install": "pip install git-dumper",
        "notes": "Reconstructs source from an exposed .git — exposed_vcs only DETECTS the exposure; dumping is exploitation, not recon.",
    },
    # ── email_people_osint tools ─────────────────────────────────────────────────
    "theharvester": {
        "type": "cli", "bin_names": ["theHarvester", "theharvester"], "passive": True,
        "install": "pipx install theHarvester",
        "notes": "Aggregates emails/subdomains/names from many passive sources. email_harvest's optional Primary — the page-scrape fallback always runs regardless.",
    },
    "hunter_api": {
        "type": "api", "env_keys": ["RECON_HUNTER_API_KEY"], "passive": True,
        "install": "no install — obtain a key at hunter.io",
        "notes": "hunter.io domain-search REST API via requests (no SDK). Returns known addresses + a format hint. Skipped gracefully when the key is unset.",
    },
    "hibp_api": {
        "type": "api", "env_keys": ["RECON_HIBP_API_KEY"], "passive": True,
        "install": "no install — obtain a paid key at haveibeenpwned.com/API/Key",
        "notes": "HaveIBeenPwned account API via requests. The breach corpus for breach_lookup; without it breach_lookup reports 'not checked', never a fake all-clear.",
    },
    "dehashed_api": {
        "type": "api", "env_keys": ["RECON_DEHASHED_API_KEY"], "passive": True,
        "install": "no install — obtain paid credentials at dehashed.com",
        "notes": "Documented Alt breach source for breach_lookup. Registered here; only hibp_api's query shape is wired in the technique (dehashed needs its own paid-cred query flow).",
    },
    "linkedin2username": {
        "type": "cli", "bin_names": ["linkedin2username", "li2u"], "passive": True,
        "install": "pipx install linkedin2username",
        "notes": "Generates employee username lists from LinkedIn — needs LinkedIn creds in ITS OWN config; employee_enum only invokes it and parses names, never handles the creds.",
    },
    "sherlock": {
        "type": "cli", "bin_names": ["sherlock"], "passive": True,
        "install": "pipx install sherlock-project",
        "notes": "Hunts a username across hundreds of social sites. social_footprint's optional Primary; the Python fallback probes a curated high-value subset.",
    },
    "smtp_user_enum": {
        "type": "cli", "bin_names": ["smtp-user-enum"], "passive": False,
        "install": "apt install smtp-user-enum (or the pentestmonkey script)",
        "notes": "Active SMTP RCPT/VRFY enumeration — an Alt for smtp_verify, itself double-gated (PASSIVE=False + RECON_ALLOW_SMTP_VERIFY opt-in).",
    },
}

# ── Technique -> tool preference chain ─────────────────────────────────────────────
# "fallback" is always a Python function name (in the technique module itself), never a
# catalog key — it's the guaranteed no-install path described in tools.md section 5.
TECHNIQUE_TOOLS: Dict[str, Dict[str, Any]] = {
    "http_probe": {"primary": "pd_httpx", "alternatives": ["httprobe"], "fallback": "python"},
    "tech_fingerprint": {"primary": "webanalyze", "alternatives": ["whatweb", "nuclei"], "fallback": "python"},
    "crawler": {"primary": "katana", "alternatives": ["hakrawler", "gau"], "fallback": "python"},
    "wellknown": {"primary": None, "alternatives": [], "fallback": "python"},
    "content_bruteforce": {"primary": "ffuf", "alternatives": ["feroxbuster", "gobuster", "dirsearch"], "fallback": "python"},
    "param_discovery": {"primary": "arjun", "alternatives": ["x8", "paramspider"], "fallback": "python"},
    "api_discovery": {"primary": "kiterunner", "alternatives": ["graphw00f", "nuclei"], "fallback": "python"},
    "js_recon": {"primary": None, "alternatives": ["nuclei"], "fallback": "python"},
    "cookies": {"primary": None, "alternatives": [], "fallback": "python"},
    "methods": {"primary": "nmap", "alternatives": ["pd_httpx"], "fallback": "python"},
    "vhosts": {"primary": "ffuf", "alternatives": ["gobuster"], "fallback": "python"},
    "auth_flow": {"primary": None, "alternatives": ["nuclei"], "fallback": "python"},
    "error_fingerprint": {"primary": None, "alternatives": ["nuclei"], "fallback": "python"},
    "cms_enum": {"primary": "wpscan", "alternatives": ["droopescan", "nuclei"], "fallback": "python"},
    "third_party": {"primary": "webanalyze", "alternatives": ["retire"], "fallback": "python"},
    "waf_detect": {"primary": "wafw00f", "alternatives": ["nuclei"], "fallback": "python"},
    "screenshot": {"primary": "gowitness", "alternatives": ["aquatone"], "fallback": "python"},
    # ── domain_dns ──────────────────────────────────────────────────────────────
    "subdomain_enum_passive": {"primary": None, "alternatives": ["subfinder"], "fallback": "python"},
    "subdomain_enum_active": {"primary": "puredns", "alternatives": ["amass", "gobuster"], "fallback": "python"},
    "permutation": {"primary": "altdns", "alternatives": ["dnsgen", "gotator"], "fallback": "python"},
    "dns_records": {"primary": "dig", "alternatives": ["dnsx", "dnsrecon"], "fallback": "python"},
    "reverse_dns": {"primary": "dig", "alternatives": ["dnsx"], "fallback": "python"},
    "whois_lookup": {"primary": None, "alternatives": ["whois"], "fallback": "python"},
    "zone_transfer": {"primary": "dig", "alternatives": ["dnsrecon"], "fallback": "python"},
    "takeover": {"primary": "subjack", "alternatives": ["nuclei"], "fallback": "python"},
    "wildcard_detect": {"primary": None, "alternatives": [], "fallback": "python"},
    # ── certificates_identity ──────────────────────────────────────────────────
    "ct_logs": {"primary": None, "alternatives": [], "fallback": "python"},
    "cert_inspect": {"primary": "openssl", "alternatives": ["sslscan", "testssl"], "fallback": "python"},
    # openssl isn't wired as a chooseable tool here (unlike cert_inspect) — testing
    # legacy protocols hits the same OpenSSL-3.x security-level restriction whether
    # driven via subprocess or Python's ssl module, so the Python path (which already
    # reports per-protocol testability honestly) doesn't gain much from a CLI wrapper.
    # sslscan/testssl remain documented Alt options for a future pass.
    "tls_weakness": {"primary": None, "alternatives": ["sslscan", "testssl"], "fallback": "python"},
    "mtls_detect": {"primary": None, "alternatives": [], "fallback": "python"},
    # ── network_infrastructure ─────────────────────────────────────────────────
    "asn_lookup": {"primary": "asnmap", "alternatives": ["whois"], "fallback": "python"},
    "port_scan_tcp": {"primary": "nmap", "alternatives": ["naabu", "masscan"], "fallback": "python"},
    "port_scan_udp": {"primary": "nmap", "alternatives": [], "fallback": "python"},
    "service_fingerprint": {"primary": "nmap", "alternatives": [], "fallback": "python"},
    "os_fingerprint": {"primary": "nmap", "alternatives": [], "fallback": "python"},
    "traceroute": {"primary": "traceroute", "alternatives": ["mtr"], "fallback": "python"},
    "cdn_waf_detect": {"primary": "cdncheck", "alternatives": ["wafw00f"], "fallback": "python"},
    "cloud_fingerprint": {"primary": "cdncheck", "alternatives": [], "fallback": "python"},
    "firewall_detect": {"primary": "nmap", "alternatives": [], "fallback": "python"},
    "tls_inspect": {"primary": None, "alternatives": [], "fallback": "python"},
    "exposure_search": {"primary": "shodan_api", "alternatives": ["censys_api"], "fallback": "python"},
    # ── content_discovery ──────────────────────────────────────────────────────
    "search_dorking": {"primary": "googler", "alternatives": [], "fallback": "python"},
    "code_dorking": {"primary": "github_api", "alternatives": ["gitleaks", "trufflehog"], "fallback": "python"},
    "paste_monitor": {"primary": None, "alternatives": [], "fallback": "python"},
    "wayback": {"primary": "gau", "alternatives": ["waybackurls"], "fallback": "python"},
    "doc_metadata": {"primary": "exiftool", "alternatives": ["metagoofil"], "fallback": "python"},
    "bucket_discovery": {"primary": "s3scanner", "alternatives": ["cloud_enum"], "fallback": "python"},
    "exposed_vcs": {"primary": "git_dumper", "alternatives": [], "fallback": "python"},
    # ── cloud_thirdparty ────────────────────────────────────────────────────────
    "bucket_enum": {"primary": "s3scanner", "alternatives": ["cloud_enum"], "fallback": "python"},
    "bucket_perms": {"primary": None, "alternatives": ["s3scanner"], "fallback": "python"},
    "metadata_map": {"primary": None, "alternatives": [], "fallback": "python"},
    "saas_exposure": {"primary": "nuclei", "alternatives": [], "fallback": "python"},
    "cicd_devstage": {"primary": "nuclei", "alternatives": [], "fallback": "python"},
    "key_leaks": {"primary": None, "alternatives": ["gitleaks", "trufflehog"], "fallback": "python"},
    # ── email_people_osint ──────────────────────────────────────────────────────
    "email_harvest": {"primary": "theharvester", "alternatives": ["hunter_api"], "fallback": "python"},
    "email_pattern": {"primary": None, "alternatives": [], "fallback": "python"},
    "employee_enum": {"primary": None, "alternatives": ["linkedin2username"], "fallback": "python"},
    "breach_lookup": {"primary": "hibp_api", "alternatives": ["dehashed_api"], "fallback": "python"},
    "social_footprint": {"primary": "sherlock", "alternatives": [], "fallback": "python"},
    "contact_discovery": {"primary": None, "alternatives": ["whois"], "fallback": "python"},
    "org_chart": {"primary": None, "alternatives": [], "fallback": "python"},
    "smtp_verify": {"primary": None, "alternatives": ["smtp_user_enum"], "fallback": "python"},
}
