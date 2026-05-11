
## searcher.py

# ===== THESE MUST BE AT THE VERY TOP, BEFORE ALL IMPORTS =====
import os
import warnings
import logging
import json
from urllib.parse import urlparse
os.environ["TOKENIZERS_PARALLELISM"] = "false"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["HF_HUB_DISABLE_PROGRESS_BARS"] = "1"
os.environ["TRANSFORMERS_NO_ADVISORY_WARNINGS"] = "1"
os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"
os.environ["HF_HUB_DISABLE_IMPLICIT_TOKEN"] = "1"
os.environ["SAFETENSORS_FAST_GPU"] = "0"

warnings.filterwarnings("ignore")

# Silence ALL loggers aggressively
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

# ===== Redirect stderr temporarily during model load =====
import sys
import io
import glob
from typing import List, Dict, Any, Optional

# ===== NOW import everything else =====
from qdrant_client import QdrantClient
import qdrant.config as config


client = QdrantClient(
    url=config.QDRANT_URL,
    api_key=config.QDRANT_API_KEY,
    timeout=30
)

# Load model with stderr suppressed to catch the LOAD REPORT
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
    """Search Qdrant for matching attack tools/techniques"""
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


def enrich_data_with_rag(data):
    """Enrich agent analysis with RAG tool matches"""

    agent_analysis = data.get("agent_analysis", {})

    # --- Enrich owasp_top10_attacks ---
    for attack in agent_analysis.get("owasp_top10_attacks", []):
        prompt = attack.get("exploitation_summary", "")
        matches = search_by_prompt(prompt) if prompt else []

        new_attack = {}
        for key, value in attack.items():
            new_attack[key] = value
            if key == "exploitation_summary":
                new_attack["rag_tool_matches"] = matches

        attack.clear()
        attack.update(new_attack)

    # --- Enrich additional_vulnerabilities ---
    for vuln in agent_analysis.get("additional_vulnerabilities", []):
        prompt = vuln.get("description", "")
        matches = search_by_prompt(prompt) if prompt else []

        new_vuln = {}
        for key, value in vuln.items():
            new_vuln[key] = value
            if key == "description":
                new_vuln["rag_tool_matches"] = matches

        vuln.clear()
        vuln.update(new_vuln)

    return data


def enrich_all(input_dir="attack_surfaces", output_dir="modified"):
    """
    Main function to enrich all analysis files with RAG matches.

    Args:
        input_dir: str - folder containing Claude analysis files
        output_dir: str - folder to save enriched files

    Returns:
        int - number of files processed
    """
    os.makedirs(output_dir, exist_ok=True)

    input_files = glob.glob(os.path.join(input_dir, "*.json"))

    if not input_files:
        print(f"No JSON files found in {input_dir}")
        return 0

    print(f"Found {len(input_files)} JSON file(s) in {input_dir}\n")

    success_count = 0
    for input_path in sorted(input_files):
        filename = os.path.basename(input_path)
        output_path = os.path.join(output_dir, filename)

        print(f"Processing: {filename} ... ", end="", flush=True)

        try:
            with open(input_path, "r") as fp:
                data = json.load(fp)

            enriched = enrich_data_with_rag(data)

            with open(output_path, "w") as fp:
                json.dump(enriched, fp, indent=2)

            print(f"saved to {output_path}")
            success_count += 1

        except Exception as e:
            print(f"SKIPPED (error: {e})")

    print(f"\nDone. {success_count}/{len(input_files)} files enriched and saved to {output_dir}/")

    return success_count


if __name__ == "__main__":

    def get_output_dir(target_url):
        """Resolve the Output/<hostname> directory from a given target URL"""
        hostname = urlparse(target_url).netloc
        if not hostname:
            raise ValueError(f"[!] Could not extract hostname from TARGET_URL: {target_url}")

        script_dir = os.path.dirname(os.path.abspath(__file__))
        output_dir = os.path.join(script_dir, 'Output', hostname)

        if not os.path.isdir(output_dir):
            raise FileNotFoundError(f"[!] Output directory not found: {output_dir}")

        return output_dir

    target_url = os.getenv('TARGET_URL')
    if not target_url:
        raise ValueError("[!] TARGET_URL is not set in .env file")

    output_dir = get_output_dir(target_url)
    analysis_output_dir = os.path.join(output_dir, 'attack_surfaces')
    print(analysis_output_dir)

    try:
        enrich_all(analysis_output_dir, output_dir)
    finally:
        client.close()

