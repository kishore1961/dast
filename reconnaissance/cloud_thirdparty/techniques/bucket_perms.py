## bucket_perms.py — technique #2: bucket permission testing
#
# ACTIVE — the actual HTTP touch. Two-tier scope policy (see this package's README
# "Scope & write-testing policy"): a bucket bucket_enum found via 'reference' (linked
# literally in the target's own pages/JS) is tested by default; a 'permutation'-guessed
# one is skipped unless its exact hostname is in RECON_SCOPE_ALLOW — bucket namespaces
# are global and shared, so a guessed name may belong to an unrelated tenant.
#
# AWS uses `boto3` (already a hard dependency) with an UNSIGNED client — no credentials
# needed to probe anonymous access, and it handles region redirects/pagination better
# than a raw request. Azure/GCS use plain `requests` against their public REST/
# anonymous-listing endpoints — no SDK dependency needed for either.
#
# Write-testing (upload+delete a marker object) is OFF by default
# (RECON_CLOUD_ALLOW_WRITE_TEST) and even when enabled only ever runs against a bucket
# that already passed the scope check AND already showed listable/public read access.
# See reconnaissance/tools.md technique 2.

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from ..._config import RECON_CLOUD_ALLOW_WRITE_TEST, log
from ...models import Finding
from ..context import CloudReconContext
from ..models import CloudBucket

NAME = "bucket_perms"
PASSIVE = False
DEPENDS_ON = ["bucket_enum"]
TOOLS = ["s3scanner"]

_WRITE_TEST_BODY = b"reconnaissance-cloud_thirdparty write-access test marker - safe to delete"


def _host_of(url: str) -> str:
    return url.split("://")[-1].split("/")[0]


def is_scope_eligible(ctx: CloudReconContext, bucket: CloudBucket) -> bool:
    """'reference'-sourced buckets (literally linked by the target) are treated as
    target-owned by default. 'permutation'-sourced (guessed) ones require the exact
    host to be explicitly allow-listed via RECON_SCOPE_ALLOW — see module docstring."""
    if bucket.source == "reference":
        return True
    return ctx.scope.guard(_host_of(bucket.url))


def _check_s3(ctx: CloudReconContext, bucket: CloudBucket) -> str:
    try:
        import boto3
        from botocore import UNSIGNED
        from botocore.client import Config
        from botocore.exceptions import ClientError

        client = boto3.client("s3", config=Config(signature_version=UNSIGNED, region_name="us-east-1"))
        ctx.record_request()
        try:
            client.list_objects_v2(Bucket=bucket.name, MaxKeys=1)
            return "listable"
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("AccessDenied",):
                return "private"
            if code in ("NoSuchBucket",):
                return "unknown"
            return "private"
    except ImportError:
        log.debug("  boto3 not importable, falling back to raw S3 request")
        return _check_s3_raw(ctx, bucket)
    except Exception as e:
        log.debug(f"  boto3 S3 check failed for {bucket.name}: {e}, falling back to raw request")
        return _check_s3_raw(ctx, bucket)


def _check_s3_raw(ctx: CloudReconContext, bucket: CloudBucket) -> str:
    resp = ctx.get(bucket.url)
    if resp is None:
        return "unknown"
    if resp.status_code == 200 and "<ListBucketResult" in (resp.text or ""):
        return "listable"
    if resp.status_code == 403:
        return "private"
    return "unknown"


def _check_azure(ctx: CloudReconContext, bucket: CloudBucket) -> str:
    # Storage-account-level anonymous container listing — off by default on Azure, so a
    # positive here is a genuine misconfiguration (distinct from public-blob-access,
    # which is per-container and not discoverable without already knowing a container name).
    resp = ctx.get(bucket.url.rstrip("/") + "/?comp=list")
    if resp is None:
        return "unknown"
    if resp.status_code == 200 and "<EnumerationResults" in (resp.text or ""):
        return "listable"
    if resp.status_code in (403, 404):
        return "private"
    return "unknown"


def _check_gcs(ctx: CloudReconContext, bucket: CloudBucket) -> str:
    url = f"https://storage.googleapis.com/storage/v1/b/{bucket.name}/o?maxResults=1"
    resp = ctx.get(url)
    if resp is None:
        return "unknown"
    if resp.status_code == 200:
        return "listable"
    if resp.status_code == 403:
        return "private"
    return "unknown"


def _attempt_write_test(ctx: CloudReconContext, bucket: CloudBucket) -> Optional[bool]:
    """None = not attempted (opt-out, or provider unsupported, or read access didn't
    already show listable/public). True/False = attempted and its outcome. Always
    deletes what it wrote — never leaves a marker object behind."""
    if not RECON_CLOUD_ALLOW_WRITE_TEST or bucket.access not in ("listable", "public"):
        return None

    marker_key = f"recon-write-test-{uuid.uuid4().hex[:12]}.txt"
    if bucket.provider == "s3":
        try:
            import boto3
            from botocore import UNSIGNED
            from botocore.client import Config

            client = boto3.client("s3", config=Config(signature_version=UNSIGNED, region_name="us-east-1"))
            ctx.record_request()
            client.put_object(Bucket=bucket.name, Key=marker_key, Body=_WRITE_TEST_BODY)
            ctx.record_request()
            client.delete_object(Bucket=bucket.name, Key=marker_key)
            return True
        except Exception as e:
            log.debug(f"  S3 write test failed/denied for {bucket.name}: {e}")
            return False

    if bucket.provider == "azure_blob":
        try:
            url = f"{bucket.url.rstrip('/')}/{marker_key}"
            resp = ctx.session.put(url, data=_WRITE_TEST_BODY, headers={"x-ms-blob-type": "BlockBlob"}, timeout=ctx.timeout)
            ctx.record_request()
            if resp is not None and resp.status_code == 201:
                ctx.session.delete(url, timeout=ctx.timeout)
                ctx.record_request()
                return True
            return False
        except Exception as e:
            log.debug(f"  Azure write test failed for {bucket.name}: {e}")
            return False

    # GCS: anonymous, unauthenticated writes aren't achievable via a simple REST call
    # (requires OAuth or a pre-signed URL) — honestly not attempted rather than faking it.
    return None


def run(ctx: CloudReconContext) -> Dict[str, Any]:
    buckets = ctx.get_buckets()
    if not buckets:
        return {"technique": NAME, "skipped": "no buckets found by bucket_enum", "checked": 0}

    checked = 0
    skipped_scope = 0
    write_attempted = 0
    for bucket in buckets:
        if not is_scope_eligible(ctx, bucket):
            skipped_scope += 1
            continue

        if bucket.provider == "s3":
            access = _check_s3(ctx, bucket)
        elif bucket.provider == "azure_blob":
            access = _check_azure(ctx, bucket)
        elif bucket.provider == "gcs":
            access = _check_gcs(ctx, bucket)
        else:
            access = "unknown"
        bucket.access = access
        checked += 1

        write_confirmed = _attempt_write_test(ctx, bucket)
        if write_confirmed is not None:
            bucket.write_tested = True
            bucket.write_confirmed = write_confirmed
            write_attempted += 1

        if access in ("listable", "public"):
            ctx.add_finding(Finding(
                technique=NAME, title=f"{bucket.provider} bucket {access}: {bucket.name}",
                severity="high", url=bucket.url,
                detail={"write_tested": bucket.write_tested, "write_confirmed": bucket.write_confirmed},
            ))

    return {
        "technique": NAME,
        "checked": checked,
        "skipped_out_of_scope": skipped_scope,
        "write_test_enabled": RECON_CLOUD_ALLOW_WRITE_TEST,
        "write_attempted": write_attempted,
        "buckets": [b.to_dict() for b in buckets],
    }
