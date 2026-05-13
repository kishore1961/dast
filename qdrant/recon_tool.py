# ===== THESE MUST BE AT THE VERY TOP, BEFORE ALL IMPORTS =====
## recon_tool.py
import os
import warnings
import logging
import json

os.environ["TOKENIZERS_PARALLELISM"] = "false"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["HF_HUB_DISABLE_PROGRESS_BARS"] = "1"
os.environ["TRANSFORMERS_NO_ADVISORY_WARNINGS"] = "1"
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["HF_HUB_DISABLE_IMPLICIT_TOKEN"] = "1"
os.environ["SAFETENSORS_FAST_GPU"] = "0"

warnings.filterwarnings("ignore")

for logger_name in [
    "sentence_transformers",
    "transformers",
    "huggingface_hub",
    "huggingface_hub.utils",
    "huggingface_hub.file_download",
    "torch",
    "safetensors",
    "transformers.modeling_utils",
]:
    logging.getLogger(logger_name).setLevel(logging.CRITICAL)

import sys
import io

from qdrant_client import QdrantClient
from typing import List, Dict, Any, Optional
import qdrant.config as config


client = QdrantClient(
    url=config.QDRANT_URL,
    api_key=config.QDRANT_API_KEY,
    timeout=30
)

_stderr_backup = sys.stderr
sys.stderr = io.StringIO()
try:
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer("all-MiniLM-L6-v2")
finally:
    sys.stderr = _stderr_backup

SCORE_THRESHOLD = 0.35


def search_by_prompt(
    prompt: str,
    top_k: int = 5,
    score_threshold: Optional[float] = SCORE_THRESHOLD
) -> List[Dict[str, Any]]:
    query_vector = model.encode(prompt).tolist()

    results = client.query_points(
        collection_name=config.COLLECTION_NAME,
        query=query_vector,
        using="use_when",
        limit=top_k,
        with_payload=True,
        **({"score_threshold": score_threshold} if score_threshold else {})
    )

    return [
        {
            "name": hit.payload.get("name"),
            "description": hit.payload.get("description"),
            "use_when": hit.payload.get("use_when"),
            "attack_class": hit.payload.get("attack_class"),
            "attack_sub_class": hit.payload.get("attack_sub_class"),
            "input_types": hit.payload.get("input_types"),
            "default_params": hit.payload.get("default_params"),
        }
        for hit in results.points
    ]


def enrich_owasp_data(data: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich OWASP classification data with RAG tool matches based on evidence."""
    
    for category in data["result"]["owasp_classification"]:
        for finding in category["findings"]:
            evidence = finding.get("evidence", "")
            
            # Search RAG using evidence as prompt
            matches = search_by_prompt(evidence) if evidence else []
            
            # Rebuild dict to insert rag_output right after evidence
            new_finding = {}
            for key, value in finding.items():
                new_finding[key] = value
                if key == "evidence":
                    new_finding["rag_output"] = matches
            
            finding.clear()
            finding.update(new_finding)
    
    return data


if __name__ == "__main__":
    data = {
    "result": {
        "owasp_classification": [
        {
            "category": "A02: Cryptographic Failures",
            "findings": [
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Weak Cipher Suite Acceptance",
                "evidence": "Server accepts weak cipher TLS_AES_128_GCM_SHA256 in NULL group; Weak Cipher Rejection Test FAILED"
            },
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Self-Signed TLS Certificate",
                "evidence": "Certificate is self-signed with missing certificate details (CN, issuer, organization all empty)"
            },
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Forward Secrecy Failure",
                "evidence": "Forward Secrecy Test FAILED for cipher TLS_AES_128_GCM_SHA256"
            }
            ]
        },
        {
            "category": "A03: Injection",
            "findings": [
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Missing Content Security Policy (CSP)",
                "evidence": "CSP header completely missing; site vulnerable to XSS attacks and code injection"
            }
            ]
        },
        {
            "category": "A05: Security Misconfiguration",
            "findings": [
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Missing HTTPS Enforcement (HSTS)",
                "evidence": "Strict-Transport-Security header missing; site vulnerable to SSL stripping attacks"
            },
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "FTP Service Exposure",
                "evidence": "Port 21 (FTP) open with tcpwrapped service - unnecessary exposure of file transfer service on web application"
            },
            {
                "type": "MISCONFIGURATION",
                "name": "Clickjacking Vulnerability",
                "evidence": "X-Frame-Options header missing - site can be embedded in malicious iframes"
            },
            {
                "type": "MISCONFIGURATION",
                "name": "Session Cookie Security Weakness",
                "evidence": "JSESSIONID cookie missing Secure flag and SameSite attribute - can be transmitted over HTTP"
            },
            {
                "type": "MISCONFIGURATION",
                "name": "MIME Type Confusion Risk",
                "evidence": "X-Content-Type-Options header missing - browsers may incorrectly interpret file types"
            },
            {
                "type": "MISCONFIGURATION",
                "name": "Mixed HTTP/HTTPS Access",
                "evidence": "Both port 80 (HTTP) and 443 (HTTPS) open - allows unencrypted access"
            },
            {
                "type": "MISCONFIGURATION",
                "name": "Missing Security Headers",
                "evidence": "Multiple security headers missing: Referrer-Policy, Permissions-Policy, X-XSS-Protection, Cross-Origin policies"
            }
            ]
        },
        {
            "category": "A09: Security Logging and Monitoring Failures",
            "findings": [
            {
                "type": "CONFIRMED VULNERABILITY",
                "name": "Stack Trace Exposure",
                "evidence": "Tomcat stack traces enabled (95% confidence) - exposes sensitive system details, file paths, and internal application structure"
            }
            ]
        }
        ]
    }
    }

    print("Processing OWASP classification data...")
    
    enriched = enrich_owasp_data(data)
    
    output_path = "output.json"
    with open(output_path, "w") as fp:
        json.dump(enriched, fp, indent=2)
    
    print(f"\nEnriched data saved to {output_path}")
    print(json.dumps(enriched, indent=2))
    
    client.close()