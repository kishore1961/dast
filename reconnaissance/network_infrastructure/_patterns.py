## _patterns.py
#
# network_infrastructure-specific bundled data: the zero-install top-ports lists, banner
# regexes, TTL/OS heuristic buckets, and ASN/org signature lists that let every technique
# have a real Python fallback with no external tool and no API key. Mirrors the role
# certificates_identity/_patterns.py and domain_dns/_patterns.py play for their domains.

from __future__ import annotations

import re

# ── Port lists (technique #2/#3) ───────────────────────────────────────────────────
# A curated top-100 TCP ports list (the same well-known services nmap's own top-ports
# baseline covers) — enough to find the overwhelming majority of real-world exposures
# without the multi-minute runtime a full 65535-port sweep would need.
TOP_100_TCP_PORTS = [
    7, 9, 13, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 88, 100, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 254, 255, 264, 280, 311, 389, 406, 407,
    416, 417, 425, 427, 443, 444, 445, 458, 464, 465, 481, 497, 500, 512, 513, 514,
    515, 543, 544, 548, 554, 587, 593, 616, 617, 625, 631, 636, 646, 648, 666, 787,
    808, 873, 880, 888, 900, 902, 990, 993, 995, 1000, 1022, 1024, 1025, 1026, 1027,
    1028, 1029, 1080, 1099, 1194, 1433, 1434, 1521, 1723, 1900, 2000, 2049, 2121,
    2181, 2375, 2379, 3000, 3128, 3268, 3306, 3389, 3690, 4443, 4567, 5000, 5432,
    5601, 5672, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 6666, 6667, 7001, 7077,
    7199, 7474, 8000, 8008, 8080, 8081, 8088, 8161, 8443, 8500, 8888, 9000, 9042,
    9092, 9100, 9200, 9300, 9418, 9999, 10000, 11211, 15672, 25565, 27017, 27018,
    28017, 50000,
][:100]

# Small, distinct common UDP services — a full UDP top-100 sweep is far slower and
# noisier than TCP for little extra value; these are the ones actually worth checking.
COMMON_UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520, 623, 1900, 4500, 5353]

# ── Service banner -> (service, version) regexes (technique #4) ────────────────────
# Applied against the first ~256 bytes read from a freshly-opened socket (or the
# Server/first-line of a raw HTTP HEAD for common web ports).
SERVICE_BANNER_PATTERNS = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.IGNORECASE), "ssh"),
    (re.compile(r"SSH-[\d.]+-(\S+)", re.IGNORECASE), "ssh"),
    (re.compile(r"^220[- ].*?FTP", re.IGNORECASE | re.MULTILINE), "ftp"),
    (re.compile(r"^220[- ].*?ESMTP\s+(\S+)", re.IGNORECASE | re.MULTILINE), "smtp"),
    (re.compile(r"^220[- ]", re.MULTILINE), "smtp-or-ftp"),
    (re.compile(r"Server:\s*([^\r\n]+)", re.IGNORECASE), "http"),
    (re.compile(r"^HTTP/\d\.\d\s+\d{3}", re.MULTILINE), "http"),
    (re.compile(r"^\* .*?MySQL", re.IGNORECASE), "mysql"),
    (re.compile(r"^-ERR|^\+OK", re.MULTILINE), "pop3"),
    (re.compile(r"^\* OK", re.MULTILINE), "imap"),
    (re.compile(r"REDIS", re.IGNORECASE), "redis"),
]

# Web-serving ports get a lightweight raw HTTP HEAD probe instead of a passive banner
# read (most HTTP servers don't send anything until spoken to).
WEB_PORTS = {80, 81, 82, 443, 444, 3000, 4443, 5000, 8000, 8008, 8080, 8081, 8088, 8161, 8443, 8500, 8888, 9000}
TLS_LIKELY_PORTS = {443, 444, 636, 993, 995, 4443, 5986, 6443, 8443, 9443}

# ── TTL -> OS family heuristic (technique #5) ───────────────────────────────────────
# Classic fingerprint: OSes pick one of a handful of default initial TTLs, and each hop
# decrements by 1 — so the *observed* TTL (initial minus hop count) falls in a
# recognizable band below the nearest common default. Heuristic only, never authoritative.
TTL_OS_SIGNATURES = [
    ((1, 64), "Linux/Unix (or another 64-default OS)"),
    ((65, 128), "Windows (or another 128-default OS)"),
    ((129, 255), "Network gear / Solaris / older Unix (255-default)"),
]

# ── CDN provider signatures (technique #7) ──────────────────────────────────────────
# ASN number (as string, no "AS" prefix) or an org-name substring -> provider label.
CDN_ASN_SIGNATURES = {
    "13335": "Cloudflare",
    "209242": "Cloudflare",
    "20940": "Akamai",
    "16625": "Akamai",
    "34164": "Akamai",
    "54113": "Fastly",
    "16509": "Amazon CloudFront",
    "14618": "Amazon",
    "15169": "Google",
    "396982": "Google Cloud",
    "8075": "Microsoft Azure",
    "20446": "Highwinds/StackPath",
    "22822": "Limelight",
    "24940": "Hetzner",
    "13238": "Yandex",
}
CDN_ORG_NAME_MARKERS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "amazon": "Amazon CloudFront",
    "incapsula": "Imperva Incapsula",
    "imperva": "Imperva Incapsula",
    "sucuri": "Sucuri",
    "stackpath": "StackPath",
    "limelight": "Limelight",
}

# Response headers that reveal a CDN even when ASN data is unavailable/inconclusive —
# used only for the one optional, non-passive HEAD probe (see cdn_waf_detect.py).
CDN_HEADER_MARKERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-akamai-transformed": "Akamai",
    "akamai-x-cache": "Akamai",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-amz-cf-pop": "Amazon CloudFront",
    "x-served-by": "Fastly",
    "x-fastly-request-id": "Fastly",
    "x-sucuri-id": "Sucuri",
    "x-cdn": "generic-CDN-header",
}

# ── Cloud provider ASN-org regexes (technique #8) ───────────────────────────────────
CLOUD_ORG_PATTERNS = [
    (re.compile(r"amazon|aws", re.IGNORECASE), "AWS"),
    (re.compile(r"google", re.IGNORECASE), "GCP"),
    (re.compile(r"microsoft|azure", re.IGNORECASE), "Azure"),
    (re.compile(r"digitalocean", re.IGNORECASE), "DigitalOcean"),
    (re.compile(r"linode|akamai connected cloud", re.IGNORECASE), "Linode/Akamai"),
    (re.compile(r"oracle", re.IGNORECASE), "OracleCloud"),
    (re.compile(r"hetzner", re.IGNORECASE), "Hetzner"),
    (re.compile(r"ovh", re.IGNORECASE), "OVH"),
    (re.compile(r"vultr", re.IGNORECASE), "Vultr"),
    (re.compile(r"alibaba|aliyun", re.IGNORECASE), "Alibaba Cloud"),
]

# Well-known cloud metadata endpoints — recorded (never queried) so a later SSRF
# finding can be correlated against a real, reachable target (see cloud_thirdparty/).
CLOUD_METADATA_ENDPOINTS = {
    "AWS": "169.254.169.254 (IMDS, http://169.254.169.254/latest/meta-data/)",
    "GCP": "169.254.169.254 (http://169.254.169.254/computeMetadata/v1/, requires Metadata-Flavor: Google header)",
    "Azure": "169.254.169.254 (http://169.254.169.254/metadata/instance, requires Metadata: true header)",
}
