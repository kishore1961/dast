## bucket_discovery.py — technique #6: cloud-storage bucket discovery
#
# Two halves with different P/A character (handled the network_infrastructure/cdn_waf_detect
# way — PASSIVE=True overall, the active half gated on ctx.only_passive):
#   PASSIVE: extract S3/GCS/Azure bucket references (via _patterns.BUCKET_REF_PATTERNS)
#            from the upstream URL set (wayback/search_dorking's discovered URL strings —
#            no extra fetches, this stays a cheap byproduct scan, not a dedicated crawl),
#            and permute likely names from the target's registrable-domain label.
#   ACTIVE (skipped under --only-passive): a light public-listing HTTP GET per candidate
#            to classify access (listable/private/unknown) — scope-guarded via the same
#            ScopeGuard every other domain uses. Since bucket hosts (amazonaws.com etc.)
#            are never on the target's own domain, ScopeGuard rejects ALL of them by
#            default (fail-closed) unless a specific bucket host is added to
#            RECON_SCOPE_ALLOW — this technique finds candidates and defers the real,
#            scope-aware permission testing to cloud_thirdparty/bucket_perms.py, which
#            has the dedicated reference-vs-permutation trust model. See
#            reconnaissance/tools.md technique 6.

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..._config import log
from ..._helpers import host_of
from ...models import Finding
from .._patterns import BUCKET_HOST_TEMPLATES, BUCKET_PERMUTATION_AFFIXES, BUCKET_REF_PATTERNS
from ..context import ContentReconContext
from ..models import BucketRef

NAME = "bucket_discovery"
PASSIVE = True
DEPENDS_ON = ["wayback", "search_dorking"]
TOOLS = ["s3scanner", "cloud_enum"]


def _extract_refs(text: str) -> List[BucketRef]:
    """Passive: match BUCKET_REF_PATTERNS against text -> BucketRef(access='unknown')."""
    refs = []
    for pattern, provider in BUCKET_REF_PATTERNS:
        for m in pattern.finditer(text):
            name = m.group(1)
            host = BUCKET_HOST_TEMPLATES[provider].format(name=name)
            refs.append(BucketRef(name=name, provider=provider, url=f"https://{host}/"))
    return refs


def _permute_names(domain_label: str) -> List[str]:
    """Passive: candidate bucket names from the registrable-domain label + affixes."""
    names: List[str] = []
    seen = set()
    for affix in BUCKET_PERMUTATION_AFFIXES:
        if affix == "":
            name = domain_label
        elif affix.startswith("-"):
            name = f"{domain_label}{affix}"
        elif affix.endswith("-"):
            name = f"{affix}{domain_label}"
        else:
            name = f"{domain_label}{affix}"
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _check_public_access(ctx: ContentReconContext, bucket: BucketRef) -> Optional[str]:
    """ACTIVE (scope-gated): GET the bucket URL and classify access from the response.
    Only called when not ctx.only_passive. Returns None (not "unknown") when the scope
    guard blocked the check entirely, so callers can report scope-skips honestly instead
    of conflating them with a real inconclusive probe. Bucket hosts are never on the
    target's own domain, so ScopeGuard rejects them by default (fail-closed) unless
    explicitly allow-listed — see module docstring."""
    if not ctx.scope.guard(host_of(bucket.url)):
        return None

    url = bucket.url.rstrip("/") + ("/?comp=list" if bucket.provider == "azure_blob" else "/")
    resp = ctx.get(url)
    if resp is None:
        return "unknown"
    text = resp.text or ""
    if resp.status_code == 200 and ("<ListBucketResult" in text or "<EnumerationResults" in text):
        return "listable"
    if resp.status_code == 403:
        return "private"
    return "unknown"


def run(ctx: ContentReconContext) -> Dict[str, Any]:
    buckets: Dict[str, BucketRef] = {}

    # ── passive half: references from upstream URL strings + permutation candidates ──
    for url in ctx.get_urls():
        for ref in _extract_refs(url):
            buckets.setdefault(f"{ref.provider}:{ref.name}", ref)

    label = ctx.domain.split(".")[0]
    for name in _permute_names(label):
        for provider, template in BUCKET_HOST_TEMPLATES.items():
            key = f"{provider}:{name}"
            if key not in buckets:
                host = template.format(name=name)
                buckets[key] = BucketRef(name=name, provider=provider, url=f"https://{host}/")

    # ── active half: public-access check (skipped under --only-passive) ──
    checked = 0
    scope_skipped = 0
    if not ctx.only_passive:
        for ref in buckets.values():
            access = _check_public_access(ctx, ref)
            if access is None:
                scope_skipped += 1
                continue
            ref.access = access
            checked += 1
            if access in ("public", "listable"):
                ctx.add_finding(Finding(
                    technique=NAME, title=f"{ref.provider} bucket {access}: {ref.name}",
                    severity="high", url=ref.url,
                ))

    for ref in buckets.values():
        ctx.add_bucket(ref)

    return {
        "technique": NAME,
        "candidates": len(buckets),
        "buckets": [b.to_dict() for b in buckets.values()],
        "access_checked": checked,
        "skipped_out_of_scope": scope_skipped,
        "access_check_disabled": ctx.only_passive,
    }
