## bucket_enum.py — technique #1: cloud-storage bucket enumeration
#
# Passive by this repo's established convention: DNS resolution is mediated by a
# third-party resolver, not a direct touch of the candidate bucket's infrastructure
# (same reasoning domain_dns's dns_records/reverse_dns techniques already rely on).
# Permutes the target's registrable-domain label against _patterns.BUCKET_PERMUTATION_AFFIXES
# (capped by RECON_CLOUD_BUCKET_LIMIT — bucket namespaces are global, so this is a
# curated high-signal sweep, not exhaustive brute force).
#
# DNS existence-checking only actually works for Azure Blob — confirmed empirically
# during this build that `*.s3.amazonaws.com`/`*.storage.googleapis.com` are
# wildcard-routed (any name resolves whether or not the bucket exists; S3/GCS validate
# bucket existence at the HTTP layer via the Host header, not DNS), while
# `*.blob.core.windows.net` genuinely reflects per-account DNS allocation. So Azure
# candidates are DNS-filtered here (real signal, still zero HTTP requests); S3/GCS
# candidates are emitted unconfirmed for bucket_perms.py (#2) to resolve existence AND
# access together in a single active round-trip instead of wasting a DNS query that can
# never say "no." See reconnaissance/tools.md technique 1.

from __future__ import annotations

import concurrent.futures
import os
import tempfile
from typing import Any, Dict, List

from ..._config import RECON_CLOUD_BUCKET_LIMIT, log
from .._patterns import BUCKET_HOST_TEMPLATES, BUCKET_PERMUTATION_AFFIXES
from ..context import CloudReconContext
from ..models import CloudBucket

NAME = "bucket_enum"
PASSIVE = True
DEPENDS_ON: list = []
TOOLS = ["s3scanner", "cloud_enum"]

# DNS resolution is lightweight enough to run at much higher concurrency than the
# 8-worker default RECON_CONCURRENCY is tuned for (that default is sized for polite HTTP
# probing). Up to 3x len(names) lookups happen here (one per provider template), so this
# needs real concurrency to stay fast — confirmed empirically: sequential resolution
# against ~200 candidates x 3 providers took over 2 minutes and had to be fixed.
_DNS_CONCURRENCY = 40


def registrable_label(domain: str) -> str:
    """The most distinctive label from the target's domain, e.g. 'example' from
    example.com, app.example.com, or example.co.uk."""
    parts = domain.split(".")
    if len(parts) <= 2:
        return parts[0]
    return parts[-2]


def permute_names(label: str, limit: int) -> List[str]:
    names: List[str] = []
    seen = set()
    for affix in BUCKET_PERMUTATION_AFFIXES:
        if affix == "":
            name = label
        elif affix.startswith("-"):
            name = f"{label}{affix}"
        elif affix.endswith("-"):
            name = f"{affix}{label}"
        else:
            name = f"{label}{affix}"
        if name not in seen:
            seen.add(name)
            names.append(name)
        if len(names) >= limit:
            break
    return names


def _via_s3scanner(ctx: CloudReconContext, names: List[str]) -> List[CloudBucket]:
    path = None
    try:
        fd, path = tempfile.mkstemp(suffix=".txt", prefix="bucket_candidates_")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(names))
        tr = ctx.registry.run("s3scanner", ["scan", "--bucket-file", path], timeout=90, parse="lines")
        ctx.record_request()
    finally:
        if path and os.path.isfile(path):
            os.remove(path)

    buckets: List[CloudBucket] = []
    if tr.ok and tr.parsed:
        for line in tr.parsed:
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 2 and "not_exist" not in parts[1].lower():
                name = parts[0]
                buckets.append(CloudBucket(
                    name=name, provider="s3", url=f"https://{BUCKET_HOST_TEMPLATES['s3'].format(name=name)}/",
                    source="permutation", resolved=True,
                ))
    return buckets


def _resolve_azure(ctx: CloudReconContext, name: str, template: str) -> "CloudBucket | None":
    host = template.format(name=name)
    if ctx.resolve_host(host):
        return CloudBucket(name=name, provider="azure_blob", url=f"https://{host}/", source="permutation", resolved=True)
    return None


def via_dns(ctx: CloudReconContext, names: List[str]) -> List[CloudBucket]:
    """Real existence check ONLY where DNS is actually a meaningful signal. Confirmed
    empirically during this build: `*.s3.amazonaws.com` and `*.storage.googleapis.com`
    are wildcard-routed at the DNS layer — virtually ANY name resolves regardless of
    whether the bucket exists (bucket existence is validated at the HTTP layer via the
    Host header, not DNS), so a DNS check there can never say "no" and would just flood
    bucket_perms.py with false positives. `*.blob.core.windows.net` does NOT wildcard —
    Azure allocates DNS per storage account, so resolution genuinely reflects existence
    (same domain_dns 'DNS query = passive' convention). S3/GCS candidates are therefore
    emitted unconfirmed (resolved=False, zero requests spent) for bucket_perms.py to
    resolve existence + access together in one active round-trip instead."""
    azure_template = BUCKET_HOST_TEMPLATES["azure_blob"]
    buckets: List[CloudBucket] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=_DNS_CONCURRENCY) as pool:
        futures = [pool.submit(_resolve_azure, ctx, name, azure_template) for name in names]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result is not None:
                buckets.append(result)

    for provider in ("s3", "gcs"):
        template = BUCKET_HOST_TEMPLATES[provider]
        for name in names:
            host = template.format(name=name)
            buckets.append(CloudBucket(name=name, provider=provider, url=f"https://{host}/", source="permutation", resolved=False))

    return buckets


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    label = registrable_label(ctx.domain)
    names = permute_names(label, RECON_CLOUD_BUCKET_LIMIT)

    tool = ctx.registry.choose(NAME)
    buckets: List[CloudBucket] = []
    if tool == "s3scanner":
        buckets = _via_s3scanner(ctx, names)
    # cloud_enum (the documented Alt) isn't wired to a specific parse shape here — its
    # output format varies with which -aws/-gcp/-azure flags are passed; the Python
    # fallback below already covers all three providers uniformly.

    if not buckets:
        tool = None
        buckets = via_dns(ctx, names)

    for b in buckets:
        ctx.add_bucket(b)

    return {
        "technique": NAME,
        "tool_used": tool or "python-dns-permutation",
        "label": label,
        "candidates_generated": len(names),
        "buckets_resolved": [b.to_dict() for b in buckets],
    }
