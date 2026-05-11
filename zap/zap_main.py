## zap_main.py

import json
import os
from urllib.parse import urlparse
from dotenv import load_dotenv
from zap.tagger import run_tagger
from zap.analyzer import analyze
from zap.searcher import enrich_all, client


def load_json(filepath):
    """Load JSON file and return data"""
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def save_json(filepath, data):
    """Save data to JSON file"""
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def get_output_dir():
    """Resolve the Output/<hostname> directory from TARGET_URL in .env"""
    load_dotenv(override=True)
    target_url = os.getenv('TARGET_URL')
    if not target_url:
        raise ValueError("[!] TARGET_URL is not set in .env file")
    
    hostname = urlparse(target_url).netloc
    if not hostname:
        raise ValueError(f"[!] Could not extract hostname from TARGET_URL: {target_url}")

    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_dir = os.path.join(script_dir, 'Output', hostname)

    if not os.path.isdir(output_dir):
        raise FileNotFoundError(f"[!] Output directory not found: {output_dir}")

    return output_dir


def main():
    # Resolve output directory from .env
    output_dir = get_output_dir()
    print(f"[*] Using output directory: {output_dir}")

    # Config — all paths resolved from Output/<hostname>/
    alerts_file          = os.path.join(output_dir, 'alerts.json')
    attack_surfaces_file = os.path.join(output_dir, 'attack_surface.json')
    tagged_output_file   = os.path.join(output_dir, 'attack_info_1.json')
    analysis_output_dir  = os.path.join(output_dir, 'attack_surfaces')
    enriched_output_dir  = os.path.join(output_dir, 'modified')

    print("=" * 60)
    print("ZAP Security Analysis Pipeline")
    print("=" * 60)

    try:
        # Step 1: Load input files
        print(f"\nLoading {alerts_file}...")
        alerts_data = load_json(alerts_file)

        print(f"Loading {attack_surfaces_file}...")
        attack_surfaces_data = load_json(attack_surfaces_file)

        # Step 2: Tag alerts to attack surfaces (in-memory)
        print("\n" + "=" * 60)
        print("STEP 1: Tagging Alerts to Attack Surfaces")
        print("=" * 60)

        tagged_data = run_tagger(alerts_data, attack_surfaces_data)

        # Save tagged data for reference
        print(f"\nSaving tagged data to {tagged_output_file}...")
        save_json(tagged_output_file, tagged_data)
        print(f"Saved: {tagged_output_file}")

        # Step 3: Analyze each surface with Claude
        print("\n" + "=" * 60)
        print("STEP 2: Analyzing Surfaces with Claude")
        print("=" * 60)

        total_processed = analyze(tagged_data, analysis_output_dir)

        # Step 4: Enrich with RAG tool matches
        print("\n" + "=" * 60)
        print("STEP 3: Enriching with RAG Tool Matches")
        print("=" * 60)

        files_enriched = enrich_all(analysis_output_dir, enriched_output_dir)

        # Final summary
        print("\n" + "=" * 60)
        print("PIPELINE COMPLETE")
        print("=" * 60)
        print(f"Tagged output:     {tagged_output_file}")
        print(f"Analysis folder:   {analysis_output_dir}/")
        print(f"Enriched folder:   {enriched_output_dir}/")
        print(f"Surfaces analyzed: {total_processed}")
        print(f"Files enriched:    {files_enriched}")
        print("=" * 60)

    finally:
        # Close Qdrant client
        client.close()


if __name__ == "__main__":
    main()
