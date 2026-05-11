### zap folder

## analyzer.py

import json
import copy
from pathlib import Path
from agent_config.src.llms.simple_claude import ask


SECTIONS = [ 'forms']

PROMPT = """
You are a security expert analyzing OWASP ZAP scan results for a web application input surface.

Given the following array of ZAP alerts (each containing alert name, description, and solution), analyze and return ONLY a valid JSON object (no markdown, no explanation) and input surface with the following structure:

{
  "input_surface_summary": "brief description of what kind of input surface this appears to be",
  "owasp_top10_attacks": [
    {
      "owasp_id": "A03:2021",
      "owasp_category": "Injection",
      "risk_level": "High/Medium/Low/Informational",
      "is_applicable": true,
      "applicable_attacks": ["SQL Injection", "Command Injection"],
      "evidence_from_alerts": ["alert name that supports this"],
      "exploitation_summary": "how an attacker could exploit this",
      "recommended_fix": "concise fix recommendation"
    }
  ],
  "additional_vulnerabilities": [
    {
      "name": "vulnerability name",
      "risk_level": "High/Medium/Low/Informational",
      "description": "brief description",
      "recommended_fix": "concise fix"
    }
  ],
  "overall_risk_rating": "Critical/High/Medium/Low",
  "priority_fixes": ["top 3-5 things to fix immediately"]
}

ZAP Alerts Data:
"""


def analyze(tagged_data, output_dir_path="attack_surfaces"):
    """
    Analyze each attack surface item with Claude.
    Creates individual JSON files in the output directory.
    
    Args:
        tagged_data: dict - the tagged attack surfaces data (from zap.tagger)
        output_dir_path: str - folder to save individual analysis files
    """
    output_dir = Path(output_dir_path)
    output_dir.mkdir(exist_ok=True)

    # Print section info
    for section in SECTIONS:
        if section in tagged_data:
            val = tagged_data[section]
            if isinstance(val, list):
                print(f"{section}: {len(val)}")
            elif isinstance(val, dict):
                print(f"{section}: (dict with keys: {list(val.keys())})")

    total_processed = 0

    for section in SECTIONS:
        section_data = tagged_data.get(section, [])
        if not isinstance(section_data, list):
            continue

        counter = 0

        for item in section_data:
            if not isinstance(item, dict):
                continue

            print("#############################################")

            # Separate attack surface from alerts
            attack_surface = copy.deepcopy(item)
            attack_surface.pop("alerts", None)

            alert_data = item.get("alerts", [])

            print(f"Section: {section}, Item: {counter}")
            print(f"Attack Surface: {attack_surface}")
            print(f"Alerts count: {len(alert_data)}")

            # Build alert array for this surface
            form_array = []
            for alert in alert_data:
                req_data = {
                    "description": alert.get("description"),
                    "solution": alert.get("solution"),
                    "alert": alert.get("alert")
                }
                form_array.append(req_data)

            # Build prompt and call Claude ONCE
            final_prompt = PROMPT + str(attack_surface) + str(form_array)
            agent_output = ask(final_prompt)
            print(agent_output)

            # Save output
            output_path = output_dir / f"{section}_{counter}.json"

            try:
                parsed_output = json.loads(agent_output)
                final_output = {
                    "section": section,
                    "attack_surface": attack_surface,
                    "agent_analysis": parsed_output
                }
                with open(output_path, "w") as f:
                    json.dump(final_output, f, indent=2)

            except json.JSONDecodeError:
                with open(output_path, "w") as f:
                    json.dump({
                        "section": section,
                        "attack_surface": attack_surface,
                        "agent_analysis_raw": agent_output,
                        "error": "Invalid JSON returned by model"
                    }, f, indent=2)

            counter += 1
            total_processed += 1

    print(f"\nTotal surfaces analyzed: {total_processed}")
    print(f"Output saved to: {output_dir_path}/")

    return total_processed

