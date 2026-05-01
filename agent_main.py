## agent_main.py

#!/usr/bin/env python3
"""
DAST - Dynamic Application Security Testing Suite
Unified entry point for reconnaissance scanning, analysis, and reporting.
"""

import sys
import os
import json
import re
from typing import Dict, Any, Optional, List

# ============================================================
# PATH SETUP - MUST BE FIRST (before any other imports)
# ============================================================

# Project root is where main.py is located
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# Add project root to path so 'DAST' package can be imported
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Also add Recon folder to path for internal imports within Recon package
RECON_ROOT = os.path.join(PROJECT_ROOT, "Recon")
if RECON_ROOT not in sys.path:
    sys.path.insert(0, RECON_ROOT)

# Add agent folder to path
AGENT_ROOT = os.path.join(PROJECT_ROOT, "agent", "src")
if AGENT_ROOT not in sys.path:
    sys.path.insert(0, AGENT_ROOT)

# ============================================================
# NOW SAFE TO IMPORT OTHER MODULES
# ============================================================

import argparse
import time
from datetime import datetime
from urllib.parse import urlparse
from typing import Dict, Any, Optional

from dotenv import load_dotenv
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

# Load environment variables
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))


# ============================================================
# BANNER
# ============================================================

def print_banner():
    """Print application banner."""
    banner = f"""
{Fore.CYAN}
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║               ██████╗  █████╗ ███████╗████████╗                      ║
║               ██╔══██╗██╔══██╗██╔════╝╚══██╔══╝                      ║
║               ██║  ██║███████║███████╗   ██║                         ║
║               ██║  ██║██╔══██║╚════██║   ██║                         ║
║               ██████╔╝██║  ██║███████║   ██║                         ║
║               ╚═════╝ ╚═╝  ╚═╝╚══════╝   ╚═╝                         ║
║                                                                      ║
║           Dynamic Application Security Testing Suite                 ║
║                                                                      ║
║                 Recon → Analysis → Report                            ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
    print(banner)


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def extract_domain(url: str) -> str:
    """
    Extract domain from URL.
    
    Args:
        url: Target URL (e.g., "https://example.com/path")
        
    Returns:
        Domain string (e.g., "example.com")
    """
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    parsed = urlparse(url)
    domain = parsed.netloc
    
    if ':' in domain:
        domain = domain.split(':')[0]

    return domain


def print_phase_header(phase: str, description: str):
    """Print a phase header."""
    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  {phase}: {description}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")


def print_module_status(status: dict):
    """
    Print status of all modules.
    
    Args:
        status: Dictionary of module statuses.
    """
    print(f"\n{Fore.CYAN}Module Status:{Style.RESET_ALL}")
    print("-" * 50)
    
    for name, info in status.items():
        available = info.get("available", False)
        description = info.get("description", "")
        
        if available:
            icon = f"{Fore.GREEN}✓{Style.RESET_ALL}"
            status_text = f"{Fore.GREEN}Available{Style.RESET_ALL}"
        else:
            icon = f"{Fore.RED}✗{Style.RESET_ALL}"
            status_text = f"{Fore.RED}Unavailable{Style.RESET_ALL}"
        
        print(f"  {icon} {name:<20} {status_text:<15} {description[:30]}")
    
    available_count = sum(1 for s in status.values() if s.get("available"))
    total_count = len(status)
    
    print("-" * 50)
    print(f"  {available_count}/{total_count} modules available")
    print()


def print_scan_summary(result):
    """Print scan summary to console."""
    sys.stdout.flush()
    sys.stderr.flush()
    time.sleep(0.2)
    
    print()
    print()
    
    print(f"{Fore.CYAN}{'═'*60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}                    SCAN SUMMARY{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'═'*60}{Style.RESET_ALL}")
    
    print(f"\n  {Fore.WHITE}Target:{Style.RESET_ALL}      {result.target}")
    print(f"  {Fore.WHITE}Domain:{Style.RESET_ALL}      {result.domain}")
    print(f"  {Fore.WHITE}Duration:{Style.RESET_ALL}    {result.total_duration}s")
    print(f"  {Fore.WHITE}Output:{Style.RESET_ALL}      {result.output_dir}")
    
    print(f"\n  {Fore.GREEN}✓ Successful:{Style.RESET_ALL}  {result.modules_success}")
    print(f"  {Fore.RED}✗ Failed:{Style.RESET_ALL}      {result.modules_failed}")
    print(f"  {Fore.YELLOW}○ Skipped:{Style.RESET_ALL}     {result.modules_skipped}")
    
    print(f"\n{Fore.CYAN}{'─'*60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}MODULE DETAILS:{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'─'*60}{Style.RESET_ALL}")
    
    if result.results:
        for name, wrapper_result in result.results.items():
            if hasattr(wrapper_result, 'status'):
                status = wrapper_result.status
                duration = wrapper_result.duration
                error = getattr(wrapper_result, 'error', None)
            elif isinstance(wrapper_result, dict):
                status = wrapper_result.get("status", "unknown")
                duration = wrapper_result.get("duration", 0)
                error = wrapper_result.get("error")
            else:
                status = "unknown"
                duration = 0
                error = None
            
            if status == "success":
                icon = f"{Fore.GREEN}✓{Style.RESET_ALL}"
                status_color = Fore.GREEN
            elif status in ["error", "failed"]:
                icon = f"{Fore.RED}✗{Style.RESET_ALL}"
                status_color = Fore.RED
            elif status == "skipped":
                icon = f"{Fore.YELLOW}○{Style.RESET_ALL}"
                status_color = Fore.YELLOW
            else:
                icon = f"{Fore.WHITE}?{Style.RESET_ALL}"
                status_color = Fore.WHITE
            
            print(f"  {icon} {name:<20} {status_color}{status:<10}{Style.RESET_ALL} ({duration}s)")
            
            if error:
                error_msg = str(error)[:50]
                print(f"      {Fore.RED}Error: {error_msg}...{Style.RESET_ALL}")
    else:
        print(f"  {Fore.YELLOW}No module results available{Style.RESET_ALL}")
    
    print(f"{Fore.CYAN}{'═'*60}{Style.RESET_ALL}")
    sys.stdout.flush()


# ============================================================
# JSON CLEANING UTILITIES
# ============================================================

def fix_truncated_json(json_string: str) -> Dict[str, Any]:
    """
    Attempt to fix and parse truncated JSON.
    
    Args:
        json_string: Potentially truncated JSON string
        
    Returns:
        Parsed dictionary or error wrapper
    """
    # Try direct parsing first
    try:
        return json.loads(json_string)
    except json.JSONDecodeError:
        pass
    
    # Try to close open brackets/braces
    fixed = json_string.strip()
    
    # Count open brackets
    open_braces = fixed.count('{') - fixed.count('}')
    open_brackets = fixed.count('[') - fixed.count(']')
    
    # Remove trailing incomplete elements
    patterns_to_try = [
        r',\s*"[^"]*$',  # Trailing incomplete key
        r',\s*"[^"]*":\s*"[^"]*$',  # Trailing incomplete string value
        r',\s*"[^"]*":\s*\{[^}]*$',  # Trailing incomplete object
        r',\s*"[^"]*":\s*\[[^\]]*$',  # Trailing incomplete array
        r',\s*$',  # Trailing comma
        r':\s*"[^"]*$',  # Incomplete value after colon
        r':\s*$',  # Just a colon at the end
    ]
    
    for pattern in patterns_to_try:
        fixed = re.sub(pattern, '', fixed)
    
    # Close remaining brackets
    fixed += ']' * open_brackets
    fixed += '}' * open_braces
    
    try:
        return json.loads(fixed)
    except json.JSONDecodeError as e:
        return {
            "parse_error": True,
            "error_message": str(e),
            "raw_content_preview": json_string[:2000] + "..." if len(json_string) > 2000 else json_string
        }


def clean_analysis_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Clean and parse the analysis result to extract proper JSON.
    
    Args:
        result: Raw analysis result from ReconAnalyzer
        
    Returns:
        Cleaned analysis result with properly parsed JSON
    """
    if result is None:
        return {"error": "No analysis result available"}
    
    final_answer = result.get('final_answer', {})
    
    # Case 1: final_answer is already a proper dict (not wrapped)
    if isinstance(final_answer, dict) and 'raw_answer' not in final_answer:
        # Check if it has the expected structure
        if 'scan_metadata' in final_answer or 'findings' in final_answer:
            return result
    
    # Case 2: final_answer contains raw_answer string
    if isinstance(final_answer, dict) and 'raw_answer' in final_answer:
        raw = final_answer.get('raw_answer', '')
        if isinstance(raw, str) and raw.strip():
            parsed = fix_truncated_json(raw)
            if not parsed.get('parse_error'):
                result['final_answer'] = parsed
            else:
                # Keep parse error info but also store cleaned version
                result['final_answer'] = parsed
    
    # Case 3: final_answer is a string
    elif isinstance(final_answer, str) and final_answer.strip():
        parsed = fix_truncated_json(final_answer)
        result['final_answer'] = parsed
    
    return result


def build_clean_json_output(
    analysis_result: Dict[str, Any],
    domain: str,
    output_dir: str
) -> Dict[str, Any]:
    """
    Build a clean JSON structure from analysis results.
    
    Args:
        analysis_result: Raw or cleaned analysis result
        domain: Target domain
        output_dir: Output directory path
        
    Returns:
        Clean JSON structure ready for saving
    """
    # Clean the result first
    cleaned = clean_analysis_result(analysis_result)
    
    # Extract final answer
    final_answer = cleaned.get('final_answer', {})
    
    # Build metadata
    metadata = {
        "target_domain": domain,
        "generated_at": datetime.now().isoformat(),
        "generator": "DAST - Dynamic Application Security Testing Suite",
        "version": "1.0",
        "output_directory": output_dir
    }
    
    # Build reasoning summary
    reasoning_summary = {
        "tools_used": cleaned.get('tools_used', []),
        "total_iterations": cleaned.get('total_iterations', 0),
        "question": cleaned.get('question', '')
    }
    
    # Check if final_answer has expected structure
    if isinstance(final_answer, dict):
        # If it has scan_metadata, it's the full analysis
        if 'scan_metadata' in final_answer:
            return {
                "metadata": metadata,
                "scan_metadata": final_answer.get('scan_metadata', {}),
                "findings": final_answer.get('findings', []),
                "attack_surface": final_answer.get('attack_surface', {}),
                "attack_chains": final_answer.get('attack_chains', []),
                "exposed_secrets": final_answer.get('exposed_secrets', []),
                "security_headers_analysis": final_answer.get('security_headers_analysis', {}),
                "ssl_tls_analysis": final_answer.get('ssl_tls_analysis', {}),
                "information_leakage": final_answer.get('information_leakage', {}),
                "robots_sitemap_analysis": final_answer.get('robots_sitemap_analysis', {}),
                "email_intelligence": final_answer.get('email_intelligence', {}),
                "summary_statistics": final_answer.get('summary_statistics', {}),
                "reasoning_summary": reasoning_summary
            }
        # If it has parse_error, return error structure
        elif final_answer.get('parse_error'):
            return {
                "metadata": metadata,
                "error": "Analysis result parsing failed",
                "parse_error_details": final_answer.get('error_message', 'Unknown error'),
                "partial_content": final_answer.get('raw_content_preview', ''),
                "reasoning_summary": reasoning_summary
            }
        # Otherwise return what we have
        else:
            return {
                "metadata": metadata,
                "analysis": final_answer,
                "reasoning_summary": reasoning_summary
            }
    
    # Fallback
    return {
        "metadata": metadata,
        "analysis": final_answer,
        "reasoning_summary": reasoning_summary
    }


def save_clean_json(
    analysis_result: Dict[str, Any],
    domain: str,
    output_dir: str,
    filename: str = "security_analysis.json"
) -> str:
    """
    Save clean JSON analysis result to the domain output folder.
    
    Args:
        analysis_result: Analysis result dictionary
        domain: Target domain
        output_dir: Base output directory (e.g., "Output")
        filename: Output filename
        
    Returns:
        Path to saved file
    """
    # Build clean JSON
    clean_json = build_clean_json_output(analysis_result, domain, output_dir)
    
    # Save to domain folder in Output directory
    domain_dir = os.path.join(output_dir, domain)
    os.makedirs(domain_dir, exist_ok=True)
    
    output_path = os.path.join(domain_dir, filename)
    
    # Save with proper formatting
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(clean_json, f, indent=2, ensure_ascii=False)
    
    return output_path


# ============================================================
# JSON CLEANING UTILITIES (ADD THIS SECTION HERE)
# ============================================================

def fix_truncated_json(json_string: str) -> Dict[str, Any]:
    """
    Attempt to fix and parse truncated JSON.
    """
    if not json_string or not json_string.strip():
        return {"parse_error": True, "error_message": "Empty JSON string"}
    
    # Try direct parsing first
    try:
        return json.loads(json_string)
    except json.JSONDecodeError:
        pass
    
    fixed = json_string.strip()
    
    # Strategy 1: Find last complete finding and truncate there
    last_complete = find_last_complete_finding(fixed)
    if last_complete:
        try:
            return json.loads(last_complete)
        except json.JSONDecodeError:
            pass
    
    # Strategy 2: Close all open brackets systematically
    fixed = close_json_brackets(fixed)
    
    try:
        return json.loads(fixed)
    except json.JSONDecodeError:
        pass
    
    # Strategy 3: Extract whatever complete sections we can
    extracted = extract_complete_sections(json_string)
    if extracted and len(extracted) > 1:  # More than just _extraction_note
        return extracted
    
    # Final fallback
    return {
        "parse_error": True,
        "error_message": "Could not parse truncated JSON",
        "raw_content_preview": json_string[:3000] + "..." if len(json_string) > 3000 else json_string
    }


def find_last_complete_finding(json_str: str) -> Optional[str]:
    """
    Find and return JSON truncated at the last complete finding object.
    """
    # Find all positions of finding IDs
    pattern = r'"id":\s*"FIND-\d+"'
    matches = list(re.finditer(pattern, json_str))
    
    if len(matches) < 2:
        return None
    
    # Try from second-to-last finding backwards
    for i in range(len(matches) - 2, -1, -1):
        match = matches[i]
        pos = match.start()
        
        # Find the opening brace for this finding
        brace_count = 0
        obj_start = -1
        for j in range(pos, -1, -1):
            if json_str[j] == '}':
                brace_count += 1
            elif json_str[j] == '{':
                if brace_count == 0:
                    obj_start = j
                    break
                brace_count -= 1
        
        if obj_start == -1:
            continue
        
        # Find the closing brace for this finding
        brace_count = 0
        obj_end = -1
        in_string = False
        escape_next = False
        
        for j in range(obj_start, len(json_str)):
            char = json_str[j]
            
            if escape_next:
                escape_next = False
                continue
            if char == '\\':
                escape_next = True
                continue
            if char == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            
            if char == '{':
                brace_count += 1
            elif char == '}':
                brace_count -= 1
                if brace_count == 0:
                    obj_end = j
                    break
        
        if obj_end != -1:
            # Truncate after this complete finding
            truncated = json_str[:obj_end + 1]
            # Close remaining brackets
            truncated = close_json_brackets(truncated)
            return truncated
    
    return None


def close_json_brackets(json_str: str) -> str:
    """
    Close all open JSON brackets and braces.
    """
    fixed = json_str.strip()
    
    # Remove trailing incomplete elements
    while True:
        original = fixed
        
        # Remove trailing comma
        fixed = re.sub(r',\s*$', '', fixed)
        
        # Remove incomplete string value: "key": "incomplete...
        fixed = re.sub(r',?\s*"[^"]*":\s*"[^"]*$', '', fixed)
        
        # Remove incomplete key: , "incomplete
        fixed = re.sub(r',?\s*"[^"]*$', '', fixed)
        
        # Remove trailing colon
        fixed = re.sub(r':\s*$', '', fixed)
        
        # Remove incomplete object start
        fixed = re.sub(r',?\s*\{[^}]*$', '', fixed)
        
        if fixed == original:
            break
    
    # Count and close brackets
    open_braces = fixed.count('{') - fixed.count('}')
    open_brackets = fixed.count('[') - fixed.count(']')
    
    # Ensure we close in correct order
    # Add closing brackets for arrays first
    if open_brackets > 0:
        fixed += ']' * open_brackets
    
    # Then close objects
    if open_braces > 0:
        fixed += '}' * open_braces
    
    return fixed


def extract_complete_sections(json_str: str) -> Optional[Dict[str, Any]]:
    """
    Extract whatever complete sections we can from truncated JSON.
    """
    result = {}
    
    # Extract scan_metadata
    scan_metadata = extract_json_section(json_str, 'scan_metadata')
    if scan_metadata:
        result['scan_metadata'] = scan_metadata
    
    # Extract complete findings
    findings = extract_findings_array(json_str)
    if findings:
        result['findings'] = findings
    
    # Extract other sections
    sections = [
        'attack_surface', 'security_headers_analysis', 'ssl_tls_analysis',
        'information_leakage', 'summary_statistics', 'attack_chains',
        'exposed_secrets', 'robots_sitemap_analysis', 'email_intelligence'
    ]
    
    for section in sections:
        data = extract_json_section(json_str, section)
        if data:
            result[section] = data
    
    if result:
        result['_extraction_note'] = "Partially extracted from truncated JSON"
        result['_findings_count'] = len(result.get('findings', []))
        return result
    
    return None


def extract_json_section(json_str: str, section_name: str) -> Optional[Any]:
    """
    Extract a specific JSON section by name.
    """
    # Find the section key
    pattern = rf'"{section_name}"\s*:\s*'
    match = re.search(pattern, json_str)
    
    if not match:
        return None
    
    start = match.end()
    
    # Skip whitespace
    while start < len(json_str) and json_str[start] in ' \t\n\r':
        start += 1
    
    if start >= len(json_str):
        return None
    
    opener = json_str[start]
    
    if opener == '{':
        closer = '}'
    elif opener == '[':
        closer = ']'
    else:
        # Simple value, find end
        end = start
        while end < len(json_str) and json_str[end] not in ',}\n':
            end += 1
        value = json_str[start:end].strip().strip(',')
        try:
            return json.loads(value)
        except:
            return None
    
    # Find matching closer
    count = 0
    in_string = False
    escape_next = False
    end = -1
    
    for i in range(start, len(json_str)):
        char = json_str[i]
        
        if escape_next:
            escape_next = False
            continue
        if char == '\\':
            escape_next = True
            continue
        if char == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        
        if char == opener:
            count += 1
        elif char == closer:
            count -= 1
            if count == 0:
                end = i
                break
    
    if end == -1:
        # Section is truncated, try to close it
        section = json_str[start:]
        section = close_json_brackets(section)
        try:
            return json.loads(section)
        except json.JSONDecodeError:
            return None
    
    section = json_str[start:end + 1]
    try:
        return json.loads(section)
    except json.JSONDecodeError:
        return None


def extract_findings_array(json_str: str) -> Optional[List[Dict[str, Any]]]:
    """
    Extract complete findings from the findings array.
    """
    # Find the findings array start
    match = re.search(r'"findings"\s*:\s*\[', json_str)
    if not match:
        return None
    
    findings = []
    current_pos = match.end()
    
    while current_pos < len(json_str):
        # Skip whitespace and commas
        while current_pos < len(json_str) and json_str[current_pos] in ' \t\n\r,':
            current_pos += 1
        
        if current_pos >= len(json_str):
            break
        
        # Check if we hit the end of the array
        if json_str[current_pos] == ']':
            break
        
        # Check if this is an object start
        if json_str[current_pos] != '{':
            break
        
        # Find the complete object
        obj_start = current_pos
        brace_count = 0
        in_string = False
        escape_next = False
        obj_end = -1
        
        for i in range(obj_start, len(json_str)):
            char = json_str[i]
            
            if escape_next:
                escape_next = False
                continue
            if char == '\\':
                escape_next = True
                continue
            if char == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            
            if char == '{':
                brace_count += 1
            elif char == '}':
                brace_count -= 1
                if brace_count == 0:
                    obj_end = i
                    break
        
        if obj_end == -1:
            # This finding is incomplete, stop here
            break
        
        # Extract and parse this finding
        finding_str = json_str[obj_start:obj_end + 1]
        try:
            finding = json.loads(finding_str)
            findings.append(finding)
            current_pos = obj_end + 1
        except json.JSONDecodeError:
            # Skip malformed finding
            current_pos = obj_end + 1
    
    return findings if findings else None


def clean_analysis_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Clean and parse the analysis result to extract proper JSON.
    """
    if result is None:
        return {"final_answer": {"error": "No analysis result available"}}
    
    final_answer = result.get('final_answer', {})
    
    # Already clean
    if isinstance(final_answer, dict):
        if 'scan_metadata' in final_answer or 'findings' in final_answer:
            return result
        
        # Has raw_answer that needs parsing
        if 'raw_answer' in final_answer:
            raw = final_answer.get('raw_answer', '')
            if isinstance(raw, str) and raw.strip():
                parsed = fix_truncated_json(raw)
                result['final_answer'] = parsed
            return result
    
    # final_answer is a string
    if isinstance(final_answer, str) and final_answer.strip():
        parsed = fix_truncated_json(final_answer)
        result['final_answer'] = parsed
    
    return result


def build_clean_json_output(
    analysis_result: Dict[str, Any],
    domain: str,
    output_dir: str
) -> Dict[str, Any]:
    """
    Build a clean JSON structure from analysis results.
    """
    # Clean the result first
    cleaned = clean_analysis_result(analysis_result)
    final_answer = cleaned.get('final_answer', {})
    
    # Build metadata
    metadata = {
        "target_domain": domain,
        "generated_at": datetime.now().isoformat(),
        "generator": "DAST - Dynamic Application Security Testing Suite",
        "version": "1.0",
        "output_directory": output_dir
    }
    
    # Build reasoning summary
    reasoning_summary = {
        "tools_used": cleaned.get('tools_used', []),
        "total_iterations": cleaned.get('total_iterations', 0)
    }
    
    if not isinstance(final_answer, dict):
        return {
            "metadata": metadata,
            "error": "Invalid analysis result format",
            "reasoning_summary": reasoning_summary
        }
    
    # Handle parse error with partial extraction
    if final_answer.get('parse_error'):
        return {
            "metadata": metadata,
            "error": "Analysis result parsing failed",
            "parse_error_details": final_answer.get('error_message', 'Unknown'),
            "reasoning_summary": reasoning_summary
        }
    
    # Build output with all available fields
    output = {"metadata": metadata}
    
    # Standard fields to copy
    fields = [
        'scan_metadata', 'findings', 'attack_surface', 'attack_chains',
        'exposed_secrets', 'security_headers_analysis', 'ssl_tls_analysis',
        'information_leakage', 'robots_sitemap_analysis', 'email_intelligence',
        'summary_statistics'
    ]
    
    for field in fields:
        if field in final_answer:
            output[field] = final_answer[field]
    
    # Check if partial extraction
    if final_answer.get('_extraction_note'):
        output['partial_extraction'] = True
        output['extracted_findings_count'] = final_answer.get('_findings_count', 0)
    
    output['reasoning_summary'] = reasoning_summary
    
    return output


# ============================================================
# ARGUMENT PARSING
# ============================================================

def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="DAST - Dynamic Application Security Testing Suite (Unified)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --target https://example.com        Full scan + analysis + report
  python main.py -t example.com                      Short form
  python main.py -t example.com --recon-only         Only run reconnaissance
  python main.py -t example.com --analyze-only       Only run analysis (requires existing data)
  python main.py -t example.com --modules port_scan,ssl  Run specific modules
  python main.py --list                              List all available modules
  
Phases:
  1. Reconnaissance  - Runs all scanning modules
  2. Analysis        - AI analyzes all collected data
  3. Reporting       - Generates PDF, HTML, Markdown reports
        """
    )
    
    parser.add_argument(
        "--target", "-t",
        type=str,
        help="Target URL (required unless using --list or --check)"
    )
    
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Output directory for scan results (default: from .env or 'Output')"
    )
    
    parser.add_argument(
        "--reports-dir",
        type=str,
        default="reports",
        help="Directory for generated reports (default: reports)"
    )
    
    parser.add_argument(
        "--modules", "-m",
        type=str,
        help="Comma-separated list of modules to run"
    )
    
    parser.add_argument(
        "--exclude", "-e",
        type=str,
        help="Comma-separated list of modules to exclude"
    )
    
    parser.add_argument(
        "--recon-only",
        action="store_true",
        help="Only run reconnaissance phase (no analysis/reports)"
    )
    
    parser.add_argument(
        "--analyze-only",
        action="store_true",
        help="Only run analysis phase (requires existing scan data)"
    )
    
    parser.add_argument(
        "--workers", "-w",
        type=int,
        default=None,
        help="Maximum number of parallel processes (default: CPU count)"
    )
    
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=15,
        help="Maximum ReAct iterations for analysis (default: 15)"
    )
    
    parser.add_argument(
        "--model",
        type=str,
        default="claude-3-5-haiku-20241022",
        help="Claude model to use (default: claude-3-5-haiku-20241022)"
    )
    
    parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="List all available modules and exit"
    )
    
    parser.add_argument(
        "--check", "-c",
        action="store_true",
        help="Check module availability and exit"
    )
    
    parser.add_argument(
        "--silent", "-s",
        action="store_true",
        help="Suppress progress output"
    )
    
    parser.add_argument(
        "--no-animation",
        action="store_true",
        help="Disable animated progress display"
    )
    
    parser.add_argument(
        "--env",
        type=str,
        default=None,
        help="Path to .env file"
    )
    
    return parser.parse_args()


# ============================================================
# LIST AND CHECK MODULES
# ============================================================

def list_modules():
    """List all registered modules."""
    from Recon.core.registry import Registry
    
    print(f"\n{Fore.CYAN}Registered Modules:{Style.RESET_ALL}")
    print("-" * 50)
    
    for name in Registry.get_names():
        print(f"  • {name}")
    
    print("-" * 50)
    print(f"  Total: {len(Registry.get_names())} modules")
    print()


def check_modules(config):
    """Check and display module availability."""
    from Recon.core.registry import Registry
    
    status = Registry.get_status(config)
    print_module_status(status)


# ============================================================
# PHASE 1: RECONNAISSANCE
# ============================================================

def run_scan(args, env_path):
    """
    Run the security scan.
    
    Args:
        args: Parsed command line arguments.
        env_path: Path to .env file.
        
    Returns:
        Tuple of (result, exit_code)
    """
    from Recon.core.config_loader import load_global_config, GlobalConfig
    from Recon.core.registry import Registry
    from Recon.core.orchestrator import Orchestrator
    from Recon.core.report_generator import generate_report
    
    # Load configuration
    try:
        config = load_global_config(env_path)
    except ValueError as e:
        print(f"{Fore.RED}[ERROR] Configuration error: {e}{Style.RESET_ALL}")
        print(f"\nMake sure TARGET_URL is set in .env file:")
        print(f"  TARGET_URL=https://example.com")
        print(f"  OUTPUT_DIR=Output")
        return None, 1
    
    # Override config with CLI arguments
    if args.target:
        config = GlobalConfig(
            target_url=args.target,
            output_dir=config.output_dir,
            project_root=PROJECT_ROOT
        )
    
    if args.output:
        config = GlobalConfig(
            target_url=config.target_url,
            output_dir=args.output,
            project_root=PROJECT_ROOT
        )
    
    # Parse include/exclude lists
    include = None
    exclude = None
    
    if args.modules:
        include = [m.strip() for m in args.modules.split(",")]
    
    if args.exclude:
        exclude = [m.strip() for m in args.exclude.split(",")]
    
    # Print info
    if not args.silent:
        print(f"{Fore.CYAN}Target:{Style.RESET_ALL} {config.target_url}")
        print(f"{Fore.CYAN}Output:{Style.RESET_ALL} {config.output_dir}")
        
        if include:
            print(f"{Fore.CYAN}Modules:{Style.RESET_ALL} {', '.join(include)}")
        elif exclude:
            print(f"{Fore.CYAN}Excluding:{Style.RESET_ALL} {', '.join(exclude)}")
        else:
            print(f"{Fore.CYAN}Modules:{Style.RESET_ALL} All available")
    
    # Determine if animated display should be used
    use_animation = not args.no_animation and not args.silent
    
    # Create orchestrator
    orchestrator = Orchestrator(
        config=config,
        include=include,
        exclude=exclude,
        max_workers=args.workers
    )
    
    # Run scan with progress display
    result = None
    try:
        result = orchestrator.run(
            silent=args.silent,
            animated=use_animation
        )
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Scan interrupted by user{Style.RESET_ALL}")
        return None, 1
    except Exception as e:
        print(f"{Fore.RED}[ERROR] Scan failed: {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        return None, 1
    
    # Ensure progress display is completely finished
    sys.stdout.flush()
    sys.stderr.flush()
    time.sleep(1.0)
    
    # Generate master report
    report_path = None
    try:
        report_path = generate_report(result)
    except Exception as e:
        print(f"{Fore.RED}[ERROR] Failed to generate report: {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
    
    # Print summary
    if not args.silent and result:
        try:
            print_scan_summary(result)
        except Exception as e:
            print()
            print(f"{'='*60}")
            print("SCAN SUMMARY")
            print(f"{'='*60}")
            print(f"  Target:     {result.target}")
            print(f"  Duration:   {result.total_duration}s")
            print(f"  Successful: {result.modules_success}")
            print(f"  Failed:     {result.modules_failed}")
            print(f"  Skipped:    {result.modules_skipped}")
            print(f"{'='*60}")
        
        if report_path:
            print(f"\n{Fore.GREEN}[✓] Master report saved:{Style.RESET_ALL} {report_path}")
        
        sys.stdout.flush()
    
    # Return result and exit code
    exit_code = 1 if (result and result.modules_failed > 0) else 0
    return result, exit_code


# ============================================================
# PHASE 2: ANALYSIS
# ============================================================

def run_analysis(domain: str, output_dir: str, args) -> tuple:
    """
    Run the AI analysis phase.
    
    Args:
        domain: Target domain
        output_dir: Output directory path
        args: Parsed command line arguments
        
    Returns:
        Tuple of (analysis_result, report_content, success)
    """
    print_phase_header("PHASE 2", "AI-POWERED ANALYSIS")
    
    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        print(f"{Fore.RED}[ERROR] ANTHROPIC_API_KEY not found in .env file{Style.RESET_ALL}")
        return None, None, False
    
    from agent_config.src.agents.recon_agent import ReconAnalyzer
    
    analyzer = ReconAnalyzer(
        api_key=api_key,
        output_dir=output_dir,
        prompts_dir=os.path.join(PROJECT_ROOT, "prompts"),
        model=args.model if hasattr(args, 'model') and args.model else "claude-3-5-haiku-20241022",
        max_iterations=args.max_iterations if hasattr(args, 'max_iterations') and args.max_iterations else 15
    )
    
    analysis_result = None
    try:
        analysis_result = analyzer.analyze(domain, verbose=not args.silent)
        
        # Clean the analysis result
        analysis_result = clean_analysis_result(analysis_result)
        
        # Save clean JSON
        json_path = save_clean_json(analysis_result, domain, output_dir)
        if not args.silent:
            print(f"\n  {Fore.GREEN}[✓] Clean JSON saved:{Style.RESET_ALL} {json_path}")
        
    except Exception as e:
        print(f"{Fore.RED}[ERROR] Analysis failed: {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        return None, None, False
    
    report_content = None
    try:
        report_content = analyzer.generate_report_content(
            analysis_result,
            domain,
            verbose=not args.silent
        )
    except Exception as e:
        print(f"{Fore.RED}[ERROR] Report content generation failed: {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        return analysis_result, None, False
    
    return analysis_result, report_content, True


# ============================================================
# PHASE 3: REPORT GENERATION
# ============================================================

def generate_reports(report_content: str, domain: str, analysis_result: dict, output_dir: str, args) -> dict:
    """
    Generate reports in multiple formats, organized by domain folder.
    
    Args:
        report_content: Report content in Markdown
        domain: Target domain
        analysis_result: Raw analysis result for JSON export
        output_dir: Output directory
        args: Parsed command line arguments
        
    Returns:
        Dictionary of format -> file_path
    """
    print_phase_header("PHASE 3", "REPORT GENERATION")
    
    results = {}
    reports_base_dir = args.reports_dir if hasattr(args, 'reports_dir') and args.reports_dir else "reports"
    
    # Create domain-specific folder
    domain_reports_dir = os.path.join(reports_base_dir, domain)
    os.makedirs(domain_reports_dir, exist_ok=True)
    
    if not args.silent:
        print(f"  {Fore.WHITE}Reports Directory:{Style.RESET_ALL} {domain_reports_dir}")
        print()
    
    # 1. Save Clean JSON
    try:
        json_path = os.path.join(domain_reports_dir, "analysis.json")
        
        clean_json = build_clean_json_output(analysis_result, domain, output_dir)
        
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(clean_json, f, indent=2, ensure_ascii=False)
        
        results['json'] = json_path
        if not args.silent:
            print(f"  {Fore.GREEN}[✓] JSON:{Style.RESET_ALL} {json_path}")
    except Exception as e:
        print(f"  {Fore.RED}[✗] JSON failed: {e}{Style.RESET_ALL}")
    
    # 2. Save Markdown
    try:
        md_path = os.path.join(domain_reports_dir, "report.md")
        
        with open(md_path, 'w', encoding='utf-8') as f:
            f.write(report_content)
        
        results['md'] = md_path
        if not args.silent:
            print(f"  {Fore.GREEN}[✓] Markdown:{Style.RESET_ALL} {md_path}")
    except Exception as e:
        print(f"  {Fore.RED}[✗] Markdown failed: {e}{Style.RESET_ALL}")
    
    # 3. Save HTML
    html_content = None
    try:
        html_path = os.path.join(domain_reports_dir, "report.html")
        
        html_content = convert_markdown_to_html(report_content, domain)
        
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        results['html'] = html_path
        if not args.silent:
            print(f"  {Fore.GREEN}[✓] HTML:{Style.RESET_ALL} {html_path}")
    except Exception as e:
        print(f"  {Fore.RED}[✗] HTML failed: {e}{Style.RESET_ALL}")
    
    # 4. Generate PDF
    try:
        pdf_path = os.path.join(domain_reports_dir, "report.pdf")
        
        # Use HTML content if available, otherwise use markdown
        content_for_pdf = html_content if html_content else report_content
        
        if generate_pdf(content_for_pdf, pdf_path):
            results['pdf'] = pdf_path
            if not args.silent:
                print(f"  {Fore.GREEN}[✓] PDF:{Style.RESET_ALL} {pdf_path}")
        else:
            if not args.silent:
                print(f"  {Fore.YELLOW}[!] PDF skipped: weasyprint/pdfkit not installed{Style.RESET_ALL}")
    except Exception as e:
        if not args.silent:
            print(f"  {Fore.YELLOW}[!] PDF skipped: {e}{Style.RESET_ALL}")
    
    # Print summary
    if not args.silent:
        print()
        print(f"  {Fore.CYAN}Reports saved to:{Style.RESET_ALL} {domain_reports_dir}/")
    
    return results

def convert_markdown_to_html(markdown_content: str, domain: str) -> str:
    """
    Convert Markdown content to HTML with styling.
    
    Args:
        markdown_content: Markdown content
        domain: Target domain for title
        
    Returns:
        HTML string
    """
    try:
        import markdown
        html_body = markdown.markdown(
            markdown_content,
            extensions=['tables', 'fenced_code', 'codehilite', 'toc']
        )
    except ImportError:
        # Fallback: basic conversion
        html_body = f"<pre>{markdown_content}</pre>"
    
    html_template = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report - {domain}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            background: white;
            padding: 40px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1, h2, h3, h4 {{ color: #1a1a2e; }}
        h1 {{ border-bottom: 3px solid #e94560; padding-bottom: 10px; }}
        h2 {{ border-bottom: 2px solid #0f3460; padding-bottom: 8px; margin-top: 30px; }}
        code {{
            background: #f4f4f4;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: 'Consolas', 'Monaco', monospace;
        }}
        pre {{
            background: #1a1a2e;
            color: #e94560;
            padding: 15px;
            border-radius: 8px;
            overflow-x: auto;
        }}
        pre code {{
            background: none;
            color: inherit;
        }}
        .critical {{ color: #dc3545; font-weight: bold; }}
        .high {{ color: #fd7e14; font-weight: bold; }}
        .medium {{ color: #ffc107; font-weight: bold; }}
        .low {{ color: #17a2b8; font-weight: bold; }}
        .info {{ color: #6c757d; }}
        ul, ol {{ padding-left: 25px; }}
        li {{ margin: 8px 0; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th, td {{
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }}
        th {{
            background: #1a1a2e;
            color: white;
        }}
        tr:nth-child(even) {{ background: #f9f9f9; }}
    </style>
</head>
<body>
    <div class="container">
        {html_body}
    </div>
</body>
</html>'''
    
    return html_template


def generate_pdf(content: str, output_path: str) -> bool:
    """
    Generate PDF from content.
    
    Args:
        content: HTML or Markdown content
        output_path: Output PDF path
        
    Returns:
        True if successful, False otherwise
    """
    try:
        from weasyprint import HTML
        HTML(string=content).write_pdf(output_path)
        return True
    except ImportError:
        pass
    
    try:
        import pdfkit
        pdfkit.from_string(content, output_path)
        return True
    except ImportError:
        pass
    
    return False


# ============================================================
# MAIN EXECUTION
# ============================================================

def main():
    """Main entry point."""
    args = parse_arguments()
    
    # Determine .env path
    env_path = args.env if args.env else os.path.join(PROJECT_ROOT, ".env")
    load_dotenv(env_path)
    
    # Handle --list flag
    if args.list:
        print_banner()
        list_modules()
        sys.exit(0)
    
    # Import config loader
    from Recon.core.config_loader import load_global_config, GlobalConfig
    
    # Handle --check flag
    if args.check:
        print_banner()
        try:
            config = load_global_config(env_path)
            check_modules(config)
        except ValueError:
            print(f"{Fore.YELLOW}[!] Set TARGET_URL in .env to check all modules{Style.RESET_ALL}")
        sys.exit(0)
    
    # Get target URL
    target_url = args.target or os.getenv("TARGET_URL")
    
    if not target_url:
        print(f"{Fore.RED}[ERROR] Target URL is required.{Style.RESET_ALL}")
        print(f"\nUsage: python main.py --target https://example.com")
        print(f"   Or: Set TARGET_URL in .env file")
        sys.exit(1)
    
    # Extract domain
    domain = extract_domain(target_url)
    
    # Get output directory from config
    try:
        base_config = load_global_config(env_path)
        output_dir = base_config.output_dir
    except ValueError:
        output_dir = os.getenv("OUTPUT_DIR", "Output")
    
    # Override with CLI argument if provided
    if args.output:
        output_dir = args.output
    
    # Print banner and info
    if not args.silent:
        print_banner()
        print(f"  {Fore.WHITE}Target URL:{Style.RESET_ALL}  {target_url}")
        print(f"  {Fore.WHITE}Domain:{Style.RESET_ALL}      {domain}")
        print(f"  {Fore.WHITE}Output:{Style.RESET_ALL}      {output_dir}")
        print(f"  {Fore.WHITE}Reports:{Style.RESET_ALL}     {args.reports_dir}")
        print(f"  {Fore.WHITE}Started:{Style.RESET_ALL}     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    overall_success = True
    report_paths = {}
    recon_result = None
    analysis_result = None
    
    # ========================================
    # PHASE 1: RECONNAISSANCE
    # ========================================
    
    if not args.analyze_only:
        print_phase_header("PHASE 1", "RECONNAISSANCE SCANNING")
        
        recon_result, exit_code = run_scan(args, env_path)
        
        if exit_code != 0 or recon_result is None:
            print(f"\n{Fore.RED}[!] Reconnaissance phase failed{Style.RESET_ALL}")
            overall_success = False
        
        # Update output_dir from result if available
        if recon_result and hasattr(recon_result, 'output_dir'):
            output_dir = os.path.dirname(recon_result.output_dir)
        
        if args.recon_only:
            if overall_success:
                print(f"\n{Fore.GREEN}[✓] Reconnaissance complete!{Style.RESET_ALL}")
                print(f"    Output: {output_dir}/{domain}/")
            sys.exit(0 if overall_success else 1)
    
    # ========================================
    # PHASE 2: ANALYSIS
    # ========================================
    
    analysis_result, report_content, success = run_analysis(domain, output_dir, args)
    
    if not success or not report_content:
        print(f"\n{Fore.RED}[!] Analysis phase failed{Style.RESET_ALL}")
        overall_success = False
    
    # ========================================
    # PHASE 3: REPORT GENERATION
    # ========================================
    
    if report_content and analysis_result:
        report_paths = generate_reports(
            report_content,
            domain,
            analysis_result,
            output_dir,
            args
        )
        
        if not report_paths:
            print(f"\n{Fore.YELLOW}[!] Report generation partially failed{Style.RESET_ALL}")
    
    # ========================================
    # FINAL SUMMARY
    # ========================================
    
    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}                    EXECUTION COMPLETE{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    
    print(f"\n  {Fore.WHITE}Target:{Style.RESET_ALL}     {domain}")
    print(f"  {Fore.WHITE}Completed:{Style.RESET_ALL}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    if report_paths:
        print(f"\n  {Fore.GREEN}Generated Reports:{Style.RESET_ALL}")
        for fmt, path in report_paths.items():
            print(f"    • {fmt.upper()}: {path}")
    
    if overall_success:
        print(f"\n  {Fore.GREEN}✓ All phases completed successfully!{Style.RESET_ALL}")
    else:
        print(f"\n  {Fore.YELLOW}⚠ Completed with some errors{Style.RESET_ALL}")
    
    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
    
    sys.exit(0 if overall_success else 1)


if __name__ == "__main__":
    main()