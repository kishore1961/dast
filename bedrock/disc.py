# bedrock/disc.py
import os
import requests
import json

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

def list_foundation_models():
    """List all available foundation models."""
    url = f"https://bedrock.{REGION}.amazonaws.com/foundation-models"
    
    print("=" * 60)
    print("  Fetching Foundation Models...")
    print("=" * 60)
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        print(f"  Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            models = data.get("modelSummaries", [])
            
            print(f"\n  Total models available: {len(models)}")
            print("\n  Text Generation Models:")
            print(f"  {'Model ID':<60} {'Provider':<20} {'Status'}")
            print(f"  {'-'*60} {'-'*20} {'-'*10}")
            
            for m in models:
                output_mods = m.get("outputModalities", [])
                lifecycle = m.get("modelLifecycle", {}).get("status", "ACTIVE")
                
                # Filter text output models only
                if "TEXT" in output_mods:
                    model_id   = m.get("modelId", "")
                    provider   = m.get("providerName", "")
                    print(f"  {model_id:<60} {provider:<20} {lifecycle}")
        else:
            print(f"  ❌ Error: {response.json()}")
            
    except Exception as e:
        print(f"  ❌ Failed: {e}")


def list_inference_profiles():
    """List all cross-region inference profiles."""
    url = f"https://bedrock.{REGION}.amazonaws.com/inference-profiles"
    
    print("\n" + "=" * 60)
    print("  Fetching Inference Profiles...")
    print("=" * 60)
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        print(f"  Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            profiles = data.get("inferenceProfileSummaries", [])
            
            print(f"\n  Total inference profiles: {len(profiles)}")
            print(f"\n  {'Profile ID':<65} {'Type':<20} {'Status'}")
            print(f"  {'-'*65} {'-'*20} {'-'*10}")
            
            for p in profiles:
                profile_id = p.get("inferenceProfileId", "")
                ptype      = p.get("type", "")
                status     = p.get("status", "")
                print(f"  {profile_id:<65} {ptype:<20} {status}")
                
        else:
            print(f"  ❌ Error: {response.json()}")
            
    except Exception as e:
        print(f"  ❌ Failed: {e}")


def list_provisioned_throughputs():
    """List provisioned throughput models."""
    url = f"https://bedrock.{REGION}.amazonaws.com/provisioned-model-throughputs"
    
    print("\n" + "=" * 60)
    print("  Fetching Provisioned Throughputs...")
    print("=" * 60)
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        print(f"  Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            throughputs = data.get("provisionedModelSummaries", [])
            
            if throughputs:
                print(f"\n  Total provisioned: {len(throughputs)}")
                for t in throughputs:
                    print(f"  • {t.get('provisionedModelArn', '')} — {t.get('status', '')}")
            else:
                print("  No provisioned throughputs found.")
        else:
            print(f"  ❌ Error: {response.json()}")
            
    except Exception as e:
        print(f"  ❌ Failed: {e}")


if __name__ == "__main__":
    list_foundation_models()
    list_inference_profiles()
    list_provisioned_throughputs()
    
    print("\n" + "=" * 60)
    print("  Discovery Complete!")
    print("=" * 60)