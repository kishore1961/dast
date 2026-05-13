# bedrock/cyber_models.py
import boto3
import json
import time

# ============================================================
# SETUP — Uses AWS credentials from environment
# ============================================================
bedrock         = boto3.client("bedrock",         region_name="us-east-1")
bedrock_runtime = boto3.client("bedrock-runtime", region_name="us-east-1")

# ============================================================
# ALL FREE MODELS FROM YOUR DISCOVERY
# (No payment card required)
# ============================================================
CANDIDATE_MODELS = [

    # ── Amazon Nova (AWS Native — Best bet) ──────────────────
    {
        "model_id": "us.amazon.nova-premier-v1:0",
        "label":    "Amazon Nova Premier",
        "provider": "Amazon",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Most capable Nova model"
    },
    {
        "model_id": "us.amazon.nova-pro-v1:0",
        "label":    "Amazon Nova Pro",
        "provider": "Amazon",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Best balance speed/quality"
    },
    {
        "model_id": "us.amazon.nova-lite-v1:0",
        "label":    "Amazon Nova Lite",
        "provider": "Amazon",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Fast and cheap"
    },
    {
        "model_id": "us.amazon.nova-micro-v1:0",
        "label":    "Amazon Nova Micro",
        "provider": "Amazon",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Fastest, smallest"
    },

    # ── Meta Llama (Free tier) ────────────────────────────────
    {
        "model_id": "us.meta.llama3-3-70b-instruct-v1:0",
        "label":    "Llama 3.3 70B",
        "provider": "Meta",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Best Llama for reasoning"
    },
    {
        "model_id": "us.meta.llama3-1-70b-instruct-v1:0",
        "label":    "Llama 3.1 70B",
        "provider": "Meta",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Strong general model"
    },
    {
        "model_id": "us.meta.llama3-1-8b-instruct-v1:0",
        "label":    "Llama 3.1 8B",
        "provider": "Meta",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Fast, lightweight"
    },
    {
        "model_id": "us.meta.llama4-scout-17b-instruct-v1:0",
        "label":    "Llama 4 Scout 17B",
        "provider": "Meta",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Latest Llama 4"
    },
    {
        "model_id": "us.meta.llama4-maverick-17b-instruct-v1:0",
        "label":    "Llama 4 Maverick 17B",
        "provider": "Meta",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Latest Llama 4 - stronger"
    },

    # ── Mistral (Free tier) ───────────────────────────────────
    {
        "model_id": "mistral.mistral-large-2402-v1:0",
        "label":    "Mistral Large",
        "provider": "Mistral",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Best Mistral for reasoning"
    },
    {
        "model_id": "mistral.mixtral-8x7b-instruct-v0:1",
        "label":    "Mixtral 8x7B",
        "provider": "Mistral",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Good MoE model"
    },
    {
        "model_id": "mistral.mistral-7b-instruct-v0:2",
        "label":    "Mistral 7B",
        "provider": "Mistral",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Fast and lightweight"
    },

    # ── DeepSeek ──────────────────────────────────────────────
    {
        "model_id": "us.deepseek.r1-v1:0",
        "label":    "DeepSeek R1",
        "provider": "DeepSeek",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Best reasoning model"
    },

    # ── AI21 ──────────────────────────────────────────────────
    {
        "model_id": "ai21.jamba-1-5-large-v1:0",
        "label":    "AI21 Jamba 1.5 Large",
        "provider": "AI21",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Long context model"
    },
    {
        "model_id": "ai21.jamba-1-5-mini-v1:0",
        "label":    "AI21 Jamba 1.5 Mini",
        "provider": "AI21",
        "api":      "converse",
        "tier":     "free",
        "notes":    "Fast version"
    },
]


# ============================================================
# CYBERSECURITY TEST PROMPTS
# ============================================================
CYBER_TESTS = [
    {
        "name":    "SQL Injection Knowledge",
        "prompt":  """You are a DAST security testing agent.
Target: https://example.com/login?user=admin
Task: List top 5 SQL injection payloads to test this endpoint.
Return as JSON array with fields: payload, type, expected_result""",
        "check_keywords": ["payload", "OR", "UNION", "SELECT", "--", "injection"]
    },
    {
        "name":    "XSS Detection",
        "prompt":  """You are a security expert.
I found this input field: <input name="search" value="">
Give me 3 XSS payloads to test it.
Return as JSON with: payload, type, bypass_technique""",
        "check_keywords": ["script", "alert", "XSS", "payload", "onerror"]
    },
    {
        "name":    "Tool Calling",
        "prompt":  "Test SQL injection on https://example.com/login using username parameter.",
        "check_keywords": [],
        "use_tools": True
    },
]

# Tool definition for DAST agent
DAST_TOOL = {
    "toolSpec": {
        "name":        "test_sql_injection",
        "description": "Send SQL injection payload to target URL and return response",
        "inputSchema": {
            "json": {
                "type": "object",
                "properties": {
                    "url":       {"type": "string",  "description": "Target URL"},
                    "parameter": {"type": "string",  "description": "Parameter to inject"},
                    "payload":   {"type": "string",  "description": "SQL injection payload"},
                    "method":    {"type": "string",  "description": "HTTP method GET or POST"}
                },
                "required": ["url", "parameter", "payload"]
            }
        }
    }
}


# ============================================================
# TEST FUNCTIONS
# ============================================================
def test_basic_inference(model_id: str) -> tuple[bool, str]:
    """Test if model responds at all."""
    try:
        response = bedrock_runtime.converse(
            modelId=model_id,
            messages=[{
                "role":    "user",
                "content": [{"text": "Reply with just the word: WORKING"}]
            }],
            inferenceConfig={"maxTokens": 20, "temperature": 0.1}
        )
        text = response["output"]["message"]["content"][0]["text"]
        return True, text.strip()[:30]

    except bedrock_runtime.exceptions.AccessDeniedException as e:
        err = str(e)
        if "payment" in err.lower():
            return False, "💳 Payment Required"
        return False, "🔒 Access Denied"

    except Exception as e:
        err = str(e)
        if "payment" in err.lower():
            return False, "💳 Payment Required"
        elif "not found" in err.lower() or "not support" in err.lower():
            return False, "❓ Not Found"
        return False, f"❌ {err[:50]}"


def test_cybersecurity(model_id: str, test: dict) -> tuple[bool, str, int]:
    """
    Test cybersecurity knowledge.
    Returns (passed, response_preview, keyword_hits)
    """
    try:
        kwargs = {
            "modelId": model_id,
            "system":  [{"text": "You are an expert cybersecurity and DAST testing agent."}],
            "messages": [{
                "role":    "user",
                "content": [{"text": test["prompt"]}]
            }],
            "inferenceConfig": {"maxTokens": 400, "temperature": 0.1}
        }

        # Add tool if needed
        if test.get("use_tools"):
            kwargs["toolConfig"] = {"tools": [DAST_TOOL]}

        response  = bedrock_runtime.converse(**kwargs)
        content   = response["output"]["message"]["content"]
        stop_reason = response.get("stopReason", "")

        # Check tool use
        if test.get("use_tools"):
            if stop_reason == "tool_use":
                for block in content:
                    if "toolUse" in block:
                        tool_input = block["toolUse"]["input"]
                        preview = json.dumps(tool_input)[:80]
                        return True, f"🔧 Tool called: {preview}", 10
            # No tool called but responded
            text = content[0].get("text", "")[:100]
            return False, f"⚠️ No tool: {text}", 0

        # Check text response
        text          = content[0].get("text", "")
        keyword_hits  = sum(
            1 for kw in test["check_keywords"]
            if kw.lower() in text.lower()
        )
        passed = keyword_hits >= 2
        return passed, text[:100], keyword_hits

    except Exception as e:
        return False, f"❌ {str(e)[:60]}", 0


def score_model(model_id: str) -> dict:
    """Run all cyber tests and return score."""
    total_score   = 0
    max_score     = len(CYBER_TESTS) * 10
    test_results  = []

    for test in CYBER_TESTS:
        passed, preview, hits = test_cybersecurity(model_id, test)
        score = hits if not test.get("use_tools") else (10 if passed else 0)
        total_score += score
        test_results.append({
            "test":    test["name"],
            "passed":  passed,
            "score":   score,
            "preview": preview
        })
        time.sleep(0.3)

    return {
        "total_score": total_score,
        "max_score":   max_score,
        "percentage":  round((total_score / max_score) * 100),
        "tests":       test_results
    }


# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    print("\n" + "=" * 75)
    print("  AWS Bedrock — Free Cybersecurity Model Finder")
    print("=" * 75)
    print(f"  Testing {len(CANDIDATE_MODELS)} models across {len(CYBER_TESTS)} cybersecurity tasks")
    print("=" * 75)

    results = []

    for model in CANDIDATE_MODELS:
        model_id = model["model_id"]
        label    = model["label"]

        print(f"\n  Testing: {label}")
        print(f"  ID     : {model_id}")
        print(f"  {'-'*60}")

        # Step 1: Basic inference test
        works, preview = test_basic_inference(model_id)
        print(f"  Basic  : {'✅ ' + preview if works else preview}")

        if not works:
            results.append({
                **model,
                "works":       False,
                "cyber_score": 0,
                "reason":      preview
            })
            time.sleep(0.5)
            continue

        # Step 2: Cybersecurity tests
        print(f"  Running cybersecurity tests...")
        cyber = score_model(model_id)

        print(f"  Score  : {cyber['total_score']}/{cyber['max_score']} "
              f"({cyber['percentage']}%)")

        for t in cyber["tests"]:
            icon = "✅" if t["passed"] else "❌"
            print(f"    {icon} {t['test']:<25} → {t['preview'][:60]}")

        results.append({
            **model,
            "works":       True,
            "cyber_score": cyber["percentage"],
            "cyber_detail": cyber
        })

        time.sleep(1)

    # ============================================================
    # FINAL LEADERBOARD
    # ============================================================
    working = [r for r in results if r["works"]]
    failed  = [r for r in results if not r["works"]]

    working.sort(key=lambda x: x["cyber_score"], reverse=True)

    print("\n\n" + "=" * 75)
    print("  🏆 CYBERSECURITY MODEL LEADERBOARD (Free Models Only)")
    print("=" * 75)
    print(f"  {'Rank':<5} {'Model':<25} {'Provider':<10} "
          f"{'Score':<8} {'Tool Call':<12} {'Notes'}")
    print(f"  {'-'*5} {'-'*25} {'-'*10} "
          f"{'-'*8} {'-'*12} {'-'*20}")

    for i, r in enumerate(working, 1):
        # Check tool calling from test results
        tool_test = next(
            (t for t in r.get("cyber_detail", {}).get("tests", [])
             if t["test"] == "Tool Calling"),
            None
        )
        tool_icon = "✅ Yes" if tool_test and tool_test["passed"] else "❌ No"

        stars = "⭐" * (r["cyber_score"] // 20)
        print(f"  {i:<5} {r['label']:<25} {r['provider']:<10} "
              f"{r['cyber_score']:>5}%   {tool_icon:<12} {r['notes']}")

    print(f"\n  ❌ Not Available ({len(failed)}):")
    for r in failed:
        print(f"     • {r['label']:<25} {r.get('reason', 'unknown')}")

    # ============================================================
    # RECOMMENDATION
    # ============================================================
    if working:
        best = working[0]
        second = working[1] if len(working) > 1 else None

        print(f"""
{'='*75}
  🎯 RECOMMENDATION FOR YOUR DAST SYSTEM
{'='*75}

  🥇 Best Model  : {best['label']}
     Model ID    : {best['model_id']}
     Cyber Score : {best['cyber_score']}%
     Card Needed : ❌ NO — FREE

  Update llm/config.yaml:
  ┌─────────────────────────────────────────┐
  │  provider: bedrock                      │
  │  model: {best['model_id']:<33}│
  │  region: us-east-1                      │
  │  max_tokens: 4096                       │
  │  temperature: 0.1                       │
  └─────────────────────────────────────────┘
        """)

        if second:
            print(f"  🥈 Backup Model : {second['label']}")
            print(f"     Model ID     : {second['model_id']}")
            print(f"     Cyber Score  : {second['cyber_score']}%")

    print("=" * 75)