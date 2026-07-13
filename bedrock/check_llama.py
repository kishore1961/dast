# bedrock/check_llama.py
"""
Basic connectivity check for Llama on AWS Bedrock.

The AWS credential in .env (AWS_SESSION_TOKEN, prefix "ABSK...") is actually an
Amazon Bedrock API key, which boto3 authenticates with via the
AWS_BEARER_TOKEN_BEDROCK environment variable. This script promotes it and runs
a tiny prompt against each Llama model to confirm access.

Run:  python -m bedrock.check_llama
"""
import os

from dotenv import load_dotenv

load_dotenv()

# Promote the Bedrock API key stored under AWS_SESSION_TOKEN to the env var
# boto3 uses for bearer-token auth against bedrock-runtime.
_token = os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("AWS_SESSION_TOKEN", "")
if _token and _token.startswith("ABSK"):
    os.environ["AWS_BEARER_TOKEN_BEDROCK"] = _token
    # Avoid boto3 mistaking the bearer token for SigV4 session credentials.
    os.environ.pop("AWS_SESSION_TOKEN", None)

import boto3

REGION = os.getenv("BEDROCK_REGION", "us-east-1")
MODELS = {
    "llama3-3-70b": "us.meta.llama3-3-70b-instruct-v1:0",
    "llama3-1-70b": "us.meta.llama3-1-70b-instruct-v1:0",
}


def main() -> int:
    print("=" * 60)
    print("  Llama on AWS Bedrock — Access Check")
    print("=" * 60)
    print(f"  Region        : {REGION}")
    print(f"  Bearer token  : {'set (' + _token[:6] + '...)' if _token else 'MISSING'}")

    if not _token:
        print("\n  ❌ No AWS_BEARER_TOKEN_BEDROCK / AWS_SESSION_TOKEN found in .env")
        return 1

    client = boto3.client("bedrock-runtime", region_name=REGION)

    ok = 0
    for name, model_id in MODELS.items():
        print(f"\n  Model : {name}  ({model_id})")
        try:
            resp = client.converse(
                modelId=model_id,
                messages=[{"role": "user", "content": [{"text": "Reply with the single word: OK"}]}],
                inferenceConfig={"maxTokens": 16, "temperature": 0.0},
            )
            text = resp["output"]["message"]["content"][0]["text"].strip()
            usage = resp.get("usage", {})
            print(f"    ✅ Response: {text!r}  (in={usage.get('inputTokens')}, out={usage.get('outputTokens')})")
            ok += 1
        except Exception as e:
            print(f"    ❌ {type(e).__name__}: {e}")

    print("\n" + "=" * 60)
    if ok:
        print(f"  ✅ Llama is ACCESSIBLE ({ok}/{len(MODELS)} models responded).")
    else:
        print("  ❌ Could not reach any Llama model. See errors above.")
    print("=" * 60)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
