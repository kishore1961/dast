# bedrock/basic.py
import boto3
import json

# ============================================================
# CONFIG
# ============================================================
REGION = "us-east-1"

MODELS = {
    "llama3-3-70b": "us.meta.llama3-3-70b-instruct-v1:0",
    "llama3-1-70b": "us.meta.llama3-1-70b-instruct-v1:0",
}

client = boto3.client(
    service_name="bedrock-runtime",
    region_name=REGION
)


# ============================================================
# CORE FUNCTION — Prompt → Response
# ============================================================
def ask(
    prompt:      str,
    model:       str  = "llama3-3-70b",   # or "llama3-1-70b"
    system:      str  = "",
    max_tokens:  int  = 1024,
    temperature: float = 0.1,
) -> str:
    """
    Send a prompt, get a response string back.

    Args:
        prompt      : Your question / instruction
        model       : "llama3-3-70b" or "llama3-1-70b"
        system      : Optional system prompt
        max_tokens  : Max tokens to generate
        temperature : 0.0 = deterministic, 1.0 = creative

    Returns:
        Response text as string
    """
    model_id = MODELS[model]

    # Build request
    kwargs = {
        "modelId":  model_id,
        "messages": [
            {
                "role":    "user",
                "content": [{"text": prompt}]
            }
        ],
        "inferenceConfig": {
            "maxTokens":   max_tokens,
            "temperature": temperature,
        }
    }

    # Add system prompt if provided
    if system:
        kwargs["system"] = [{"text": system}]

    # Call Bedrock
    response = client.converse(**kwargs)

    # Extract text
    text = response["output"]["message"]["content"][0]["text"]
    return text


# ============================================================
# MAIN — Test Both Models
# ============================================================
if __name__ == "__main__":

    # Your prompt
    PROMPT = "List top 5 SQL injection payloads in JSON format."
    SYSTEM = "You are an expert cybersecurity and DAST testing agent."

    print("=" * 60)
    print("  Llama on AWS Bedrock — Simple Prompt Test")
    print("=" * 60)

    for name, model_id in MODELS.items():
        print(f"\n  Model   : {name}")
        print(f"  ID      : {model_id}")
        print(f"  Prompt  : {PROMPT}")
        print(f"  {'-'*55}")

        try:
            response = ask(
                prompt=PROMPT,
                model=name,
                system=SYSTEM,
            )
            print(f"  Response:\n")
            print(response)

        except Exception as e:
            print(f"  ❌ Error: {e}")

        print()

    print("=" * 60)
    print("  Done!")
    print("=" * 60)