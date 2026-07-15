# bedrock/test_models.py
import os
import requests
import json
import time

from dotenv import load_dotenv

load_dotenv()

# Was previously a hardcoded live key committed to git — read from env instead,
# matching bedrock/check_llama.py's existing pattern.
API_KEY = os.getenv("AWS_BEARER_TOKEN_BEDROCK") or os.getenv("AWS_SESSION_TOKEN", "")
REGION = os.getenv("BEDROCK_REGION", "us-east-1")

if not API_KEY:
    raise ValueError(
        "Bedrock API key not found. Set AWS_BEARER_TOKEN_BEDROCK (or "
        "AWS_SESSION_TOKEN with an ABSK... key) in the environment/.env."
    )

headers = {
    "Content-Type": "application/json",
    "Authorization": f"Bearer {API_KEY}"
}

# ============================================================
# ALL CLAUDE MODELS — from your discovery output
# Both direct IDs and inference profile IDs
# ============================================================

CLAUDE_PAYLOAD = {
    "anthropic_version": "bedrock-2023-05-31",
    "max_tokens": 30,
    "temperature": 0.1,
    "messages": [{"role": "user", "content": "Reply with just: WORKING"}]
}

CLAUDE_MODELS = [
    # ── Inference Profiles (us. prefix) — ACTIVE in your account ──
    ("us.anthropic.claude-3-haiku-20240307-v1:0",      "Claude 3 Haiku       [Profile]"),
    ("us.anthropic.claude-3-sonnet-20240229-v1:0",     "Claude 3 Sonnet      [Profile]"),
    ("us.anthropic.claude-3-opus-20240229-v1:0",       "Claude 3 Opus        [Profile]"),
    ("us.anthropic.claude-3-5-haiku-20241022-v1:0",    "Claude 3.5 Haiku     [Profile]"),
    ("us.anthropic.claude-3-7-sonnet-20250219-v1:0",   "Claude 3.7 Sonnet    [Profile]"),
    ("us.anthropic.claude-opus-4-20250514-v1:0",       "Claude Opus 4        [Profile]"),
    ("us.anthropic.claude-sonnet-4-20250514-v1:0",     "Claude Sonnet 4      [Profile]"),
    ("us.anthropic.claude-sonnet-4-5-20250929-v1:0",   "Claude Sonnet 4.5    [Profile]"),
    ("us.anthropic.claude-sonnet-4-6",                 "Claude Sonnet 4.6    [Profile]"),
    ("us.anthropic.claude-haiku-4-5-20251001-v1:0",    "Claude Haiku 4.5     [Profile]"),
    ("us.anthropic.claude-opus-4-1-20250805-v1:0",     "Claude Opus 4.1      [Profile]"),
    ("us.anthropic.claude-opus-4-5-20251101-v1:0",     "Claude Opus 4.5      [Profile]"),
    ("us.anthropic.claude-opus-4-6-v1",                "Claude Opus 4.6      [Profile]"),
    ("us.anthropic.claude-opus-4-7",                   "Claude Opus 4.7      [Profile]"),

    # ── Direct Model IDs — LEGACY but may still work ──────────────
    ("anthropic.claude-3-haiku-20240307-v1:0",         "Claude 3 Haiku       [Direct] "),
    ("anthropic.claude-3-sonnet-20240229-v1:0",        "Claude 3 Sonnet      [Direct] "),
    ("anthropic.claude-3-5-haiku-20241022-v1:0",       "Claude 3.5 Haiku     [Direct] "),
    ("anthropic.claude-instant-v1",                    "Claude Instant       [Direct] "),
    ("anthropic.claude-v2:1",                          "Claude v2.1          [Direct] "),
    ("anthropic.claude-v2",                            "Claude v2            [Direct] "),
]


def classify_error(status_code: int, message: str) -> tuple[str, str]:
    """Return (status_key, display_icon)."""
    msg_lower = message.lower()

    if status_code == 200:
        return "ok", "✅ WORKS"
    elif "invalid_payment_instrument" in msg_lower or "payment" in msg_lower:
        return "payment", "💳 Payment Required"
    elif "end of its life" in msg_lower or "end-of-life" in msg_lower:
        return "eol", "💀 End-of-Life"
    elif "on-demand throughput" in msg_lower:
        return "needs_profile", "⚠️  Needs Profile ID"
    elif "access is denied" in msg_lower or status_code == 403:
        return "no_access", "🔒 Access Denied"
    elif status_code == 404:
        return "not_found", "❓ Not Found"
    elif "throttl" in msg_lower:
        return "throttled", "⏱️  Throttled"
    else:
        return "error", f"❌ HTTP {status_code}"


def test_claude_model(model_id: str, label: str) -> dict:
    """Test a single Claude model and return result dict."""
    url = f"https://bedrock-runtime.{REGION}.amazonaws.com/model/{model_id}/invoke"

    try:
        r = requests.post(
            url,
            headers=headers,
            json=CLAUDE_PAYLOAD,
            timeout=20
        )

        if r.status_code == 200:
            data = r.json()
            try:
                preview = data["content"][0]["text"].strip()[:50]
            except Exception:
                preview = str(data)[:50]
            return {
                "model_id":  model_id,
                "label":     label,
                "status":    "ok",
                "icon":      "✅ WORKS",
                "preview":   preview,
                "error_msg": ""
            }

        # Parse error message
        try:
            err_body = r.json()
            err_msg = err_body.get("message", r.text)
        except Exception:
            err_msg = r.text

        status_key, icon = classify_error(r.status_code, err_msg)

        return {
            "model_id":  model_id,
            "label":     label,
            "status":    status_key,
            "icon":      icon,
            "preview":   "",
            "error_msg": err_msg[:80]
        }

    except requests.exceptions.Timeout:
        return {
            "model_id":  model_id,
            "label":     label,
            "status":    "timeout",
            "icon":      "⏱️  Timeout",
            "preview":   "",
            "error_msg": ""
        }
    except Exception as e:
        return {
            "model_id":  model_id,
            "label":     label,
            "status":    "exception",
            "icon":      "💥 Exception",
            "preview":   "",
            "error_msg": str(e)[:80]
        }


if __name__ == "__main__":
    print("\n" + "=" * 85)
    print("  Claude Model Access Checker")
    print("=" * 85)
    print(f"  {'Label':<30} {'Model ID':<48} {'Result'}")
    print(f"  {'-'*30} {'-'*48} {'-'*25}")

    results = []

    for model_id, label in CLAUDE_MODELS:
        result = test_claude_model(model_id, label)
        results.append(result)

        icon     = result["icon"]
        preview  = f'  → "{result["preview"]}"' if result["preview"] else ""
        print(f"  {label:<30} {model_id:<48} {icon}{preview}")

        time.sleep(0.5)     # Avoid rate limiting

    # ── Group results ────────────────────────────────────────────────────────
    working       = [r for r in results if r["status"] == "ok"]
    payment_issue = [r for r in results if r["status"] == "payment"]
    no_access     = [r for r in results if r["status"] == "no_access"]
    eol           = [r for r in results if r["status"] == "eol"]

    # ── Working models ───────────────────────────────────────────────────────
    print("\n" + "=" * 85)
    print("  ✅ WORKING CLAUDE MODELS")
    print("=" * 85)
    if working:
        for r in working:
            print(f"  • {r['label']:<30} {r['model_id']}")
    else:
        print("  ❌ No Claude models working right now.")

    # ── Payment blocked ──────────────────────────────────────────────────────
    if payment_issue:
        print("\n" + "=" * 85)
        print("  💳 BLOCKED BY PAYMENT — Fix AWS billing to unlock:")
        print("=" * 85)
        for r in payment_issue:
            print(f"  • {r['label']:<30} {r['model_id']}")
        print("""
  Fix steps:
    1. Go to → https://console.aws.amazon.com/billing/home#/paymentmethods
    2. Add a valid credit/debit card
    3. Wait ~2 minutes
    4. Re-run this script
        """)

    # ── Recommended config ───────────────────────────────────────────────────
    if working:
        best = working[0]
        print("\n" + "=" * 85)
        print("  📋 UPDATE YOUR llm/config.yaml WITH:")
        print("=" * 85)
        print(f"""
  provider: bedrock
  model: {best['model_id']}
  region: us-east-1
  max_tokens: 4096
  temperature: 0.1
        """)
        print("  Then re-run: python parallel.py")

    print("=" * 85)