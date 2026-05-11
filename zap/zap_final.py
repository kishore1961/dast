
## zap_final.py

import asyncio
import json
import os
from urllib.parse import urlparse
from dotenv import load_dotenv
from zap.tagger import run_tagger
from zap.analyzer import analyze
from zap.searcher import enrich_all, client

# ── Import the two scanner modules ──────────────────────────────
from attack_surface import extract_all_attack_surfaces
from zap.zap_scanner import ZAPScanner


def load_json(filepath):
    """Load JSON file and return data"""
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def save_json(filepath, data):
    """Save data to JSON file"""
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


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


def main():
    load_dotenv(override=True)

    target_url = os.getenv('TARGET_URL')
    if not target_url:
        raise ValueError("[!] TARGET_URL is not set in .env file")

    print("=" * 60)
    print("ZAP Security Analysis Pipeline")
    print("=" * 60)
    print(f"[*] Target: {target_url}")

    # ── Resolve expected output paths early (dir may not exist yet) ──
    script_dir = os.path.dirname(os.path.abspath(__file__))
    hostname   = urlparse(target_url).netloc
    output_dir = os.path.join(script_dir, 'Output', hostname)

        # ADD THIS LINE:
    os.makedirs(output_dir, exist_ok=True)

    alerts_file          = os.path.join(output_dir, 'alerts.json')
    attack_surfaces_file = os.path.join(output_dir, 'attack_surface.json')

    # ── STEP 0a: Attack Surface Extraction ──────────────────────
    print("\n" + "=" * 60)
    print("STEP 0a: Attack Surface Extraction (attack_surface.py)")
    print("=" * 60)

    if os.path.exists(attack_surfaces_file):
        print(f"[*] attack_surface.json already exists — skipping extraction.")
        print(f"    Delete {attack_surfaces_file} to re-run.")
    else:
        print("[*] Running attack surface extractor...")
        asyncio.run(extract_all_attack_surfaces(target_url))
        print("[+] Attack surface extraction complete.")

    # ── STEP 0b: ZAP Active Scan ────────────────────────────────
    print("\n" + "=" * 60)
    print("STEP 0b: ZAP Active Scan (scanner.py)")
    print("=" * 60)

    if os.path.exists(alerts_file):
        print(f"[*] alerts.json already exists — skipping scan.")
        print(f"    Delete {alerts_file} to re-run.")
    else:
        print("[*] Running ZAP scanner...")
        scanner = ZAPScanner(target_url)
        success = scanner.run()
        if not success:
            raise RuntimeError("[!] ZAP scanner failed. Check ZAP is running and target is reachable.")
        print("[+] ZAP scan complete.")

    # ── Resolve output directory (now guaranteed to exist) ───────
    output_dir = get_output_dir(target_url)
    print(f"\n[*] Using output directory: {output_dir}")

    # ── Remaining paths ──────────────────────────────────────────
    tagged_output_file  = os.path.join(output_dir, 'attack_info_1.json')
    analysis_output_dir = os.path.join(output_dir, 'attack_surfaces')
    enriched_output_dir = os.path.join(output_dir, 'modified')

    try:
        # Step 1: Load input files
        print(f"\n[*] Loading {alerts_file}...")
        alerts_data = load_json(alerts_file)

        print(f"[*] Loading {attack_surfaces_file}...")
        attack_surfaces_data = load_json(attack_surfaces_file)

        # Step 2: Tag alerts to attack surfaces
        print("\n" + "=" * 60)
        print("STEP 1: Tagging Alerts to Attack Surfaces")
        print("=" * 60)

        tagged_data = run_tagger(alerts_data, attack_surfaces_data)

        print(f"\n[*] Saving tagged data to {tagged_output_file}...")
        save_json(tagged_output_file, tagged_data)
        print(f"[+] Saved: {tagged_output_file}")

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