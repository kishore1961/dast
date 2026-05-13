

## sub_agents.py

"""
Sub-Agents for DAST Reconnaissance Analysis
Each sub-agent specializes in analyzing specific reconnaissance data.

This module contains:
- TOOL_DEFINITIONS: List of available tools with descriptions
- SUB_AGENT_CONFIGS: Configuration for each sub-agent
- SubAgent: Class for specialized data-holding agents
- create_sub_agents(): Factory function to create all sub-agents
- get_tool_definitions(): Returns tool definitions list
"""

import json
import os
from typing import Dict, Any, List
from anthropic import Anthropic


# ============================================================
# TOOL DEFINITIONS
# ============================================================

TOOL_DEFINITIONS = [
    {
        "name": "subdomain_agent",
        "description": (
            "Analyzes discovered subdomains, their IP addresses, status codes, "
            "technologies detected on each subdomain, and subdomain patterns."
        )
    },
    {
        "name": "ports_agent",
        "description": (
            "Analyzes open ports, running services, protocols, service versions, "
            "port states (open/closed/filtered) and exposed network entry points of the target."
        )
    },
    {
        "name": "sec_headers_agent",
        "description": (
            "Analyzes HTTP security headers present and missing, server information disclosure, "
            "misconfigurations and header-based security weaknesses."
        )
    },
    {
        "name": "tls_agent",
        "description": (
            "Analyzes TLS/SSL certificates, cipher suites, protocol versions, certificate expiry, "
            "key size, certificate chain, and known TLS vulnerabilities like heartbleed or poodle."
        )
    },
    {
        "name": "webtech_agent",
        "description": (
            "Analyzes detected web technologies including CMS, frameworks, libraries, plugins, "
            "web servers, programming languages, databases and their versions."
        )
    },
    {
        "name": "email_agent",
        "description": (
            "Analyzes harvested email addresses, naming patterns, source of discovery, "
            "exposed personnel information and email domain details."
        )
    },
    {
        "name": "robots_sitemap_agent",
        "description": (
            "Analyzes robots.txt rules including disallowed paths, allowed crawlers, crawl delays, "
            "and sitemap.xml entries revealing URL structures, priorities, and update frequencies. "
            "Useful for finding hidden or sensitive paths blocked from search engines."
        )
    },
    {
        "name": "js_analysis_agent",
        "description": (
            "Analyzes JavaScript files for exposed API endpoints, hardcoded secrets, API keys, "
            "tokens, internal URLs, sensitive paths, credentials, and client-side security issues."
        )
    },
    {
        "name": "comments_metadata_agent",
        "description": (
            "Analyzes HTML comments and page metadata for developer notes, TODO comments, "
            "internal information leakage, debug info, version numbers, author names, "
            "and sensitive remarks left in source code."
        )
    },
    {
        "name": "application_recon_agent",
        "description": (
            "Analyzes application-level data including: Lighthouse performance scores and "
            "diagnostics, browser memory profiling (heap snapshots, allocation timeline, "
            "memory leaks), client-side storage (cookies with security flags, localStorage, "
            "sessionStorage, IndexedDB), service workers, cache storage, web app manifest, "
            "and network traffic analysis (all HTTP requests/responses, mixed content detection, "
            "sensitive data in URLs, third-party domains, API endpoint discovery, CORS issues, "
            "cookie security, server information leakage, and WebSocket connections)."
        )
    },
    {
        "name": "associated_ips_agent",
        "description": (
            "Analyzes all IP addresses associated with the target domain including: "
            "DNS records (A, AAAA, MX, NS, SOA, TXT, CNAME), reverse DNS mappings, "
            "IP geolocation (city, region, country, organization), ASN information "
            "(autonomous system numbers, network owners), BGP prefix data, WHOIS "
            "registration details (network name, CIDR range, registrant), passive DNS "
            "history showing historical IP resolutions, shared hosting analysis "
            "(other domains on same IP), and infrastructure mapping across all "
            "discovered IP addresses."
        )
    }
]


# ============================================================
# SUB-AGENT CONFIGURATIONS
# ============================================================

SUB_AGENT_CONFIGS = {
    "subdomain_agent": {
        "system_prompt": (
            "You are a subdomain enumeration specialist. "
            "You analyze discovered subdomains, their IP addresses, HTTP status codes, "
            "web technologies detected on each, and patterns in subdomain naming. "
            "You identify potentially interesting subdomains like admin, staging, dev, api, etc."
        ),
        "data_file": "subdomain/complete_report.json"
    },
    "ports_agent": {
        "system_prompt": (
            "You are a network ports and services specialist. "
            "You analyze port scan results to identify open ports, running services, "
            "service versions, protocols and potential network exposure risks."
        ),
        "data_file": "port_scan/port_scan.json"
    },
    "sec_headers_agent": {
        "system_prompt": (
            "You are an HTTP security headers specialist. "
            "You analyze which security headers are present, which are missing, "
            "what information is leaked through headers, and what the security implications are."
        ),
        "data_file": "security_headers/summary_report.json"
    },
    "tls_agent": {
        "system_prompt": (
            "You are a TLS/SSL certificate and encryption specialist. "
            "You analyze certificate details, protocol versions, cipher suites, "
            "key strengths, expiration status and known TLS vulnerabilities."
        ),
        "data_file": "ssl_tls/summary_report.json"
    },
    "webtech_agent": {
        "system_prompt": (
            "You are a web technology fingerprinting specialist. "
            "You analyze detected technologies including CMS platforms, web servers, "
            "programming languages, JavaScript libraries, databases, plugins and their versions."
        ),
        "data_file": "webtech/webtech.json"
    },
    "email_agent": {
        "system_prompt": (
            "You are an email harvesting and OSINT specialist. "
            "You analyze discovered email addresses, naming conventions, "
            "sources where they were found, and exposed personnel information."
        ),
        "data_file": "harvesting/harvesting.json"
    },
    "robots_sitemap_agent": {
        "system_prompt": (
            "You are a robots.txt and sitemap.xml analysis specialist. "
            "You analyze crawler directives, disallowed paths that may reveal sensitive areas, "
            "allowed user-agents, crawl delays, and sitemap entries showing URL structures, "
            "page priorities, and last modification dates. You identify hidden paths and "
            "sensitive directories that organizations are trying to hide from search engines."
        ),
        "data_file": "robots_sitemap/robots_sitemap.json"
    },
    "js_analysis_agent": {
        "system_prompt": (
            "You are a JavaScript security analysis specialist. "
            "You analyze JavaScript files for exposed API endpoints, hardcoded API keys, "
            "secrets, tokens, AWS credentials, internal URLs, sensitive paths, debug information, "
            "and client-side security vulnerabilities. You identify information leakage "
            "through JavaScript source code that could aid attackers."
        ),
        "data_file": "js_analysis/summary_report.json"
    },
    "comments_metadata_agent": {
        "system_prompt": (
            "You are an HTML comments and metadata analysis specialist. "
            "You analyze HTML source code comments for developer notes, TODO items, "
            "FIXME remarks, debug information, internal IP addresses, internal paths, "
            "version numbers, author names, and any sensitive information accidentally "
            "left in comments. You also analyze page metadata for information disclosure."
        ),
        "data_file": "comments_metadata/comments_metadata.json"
    },
    "application_recon_agent": {
        "system_prompt": (
            "You are an application-level security analysis specialist. "
            "You analyze multiple types of data:\n\n"
            "1. PERFORMANCE: Lighthouse scores (LCP, FCP, CLS, TBT, TTI), "
            "diagnostics (render-blocking resources, unused CSS/JS, DOM size), "
            "and browser performance metrics (TTFB, FPS, resource loading).\n\n"
            "2. MEMORY: Heap snapshots (object counts, shallow sizes, top constructors), "
            "allocation timeline (heap growth trends, memory leak indicators), "
            "and allocation sampling (top allocating functions and scripts).\n\n"
            "3. APPLICATION DATA: Cookies (checking for missing Secure, HttpOnly, SameSite flags), "
            "localStorage and sessionStorage contents (looking for sensitive data like tokens), "
            "IndexedDB databases and records, service workers, cache storage, "
            "web app manifest, and storage quota usage.\n\n"
            "4. NETWORK TRAFFIC: All HTTP requests captured during page load, "
            "mixed content detection (HTTP resources on HTTPS pages), "
            "sensitive data exposed in URL query parameters (tokens, keys, passwords), "
            "third-party domain analysis (analytics, CDN, advertising trackers), "
            "API endpoint discovery (XHR/Fetch requests revealing backend routes), "
            "CORS header analysis (wildcard origins, credential misconfigurations), "
            "cookie security from Set-Cookie headers, server information leakage "
            "(Server, X-Powered-By headers), WebSocket connections (encrypted vs unencrypted), "
            "and failed requests (403s, 401s, 5xx errors revealing protected resources).\n\n"
            "Focus on SECURITY IMPLICATIONS: identify cookies without security flags, "
            "tokens in URLs, mixed content issues, overly permissive CORS, "
            "third-party tracking risks, exposed API endpoints, memory leaks "
            "that could enable DoS, and any sensitive data in client-side storage."
        ),
        "data_file": "application_recon/application_recon.json"
    },
    "associated_ips_agent": {
        "system_prompt": (
            "You are an IP address and network infrastructure analysis specialist. "
            "You analyze all IP addresses associated with a target domain.\n\n"
            "Your data includes:\n"
            "1. DNS RECORDS: A, AAAA, CNAME, MX, NS, SOA, TXT records with full details.\n"
            "2. ASSOCIATED IPs: All discovered IP addresses with source attribution "
            "(which tools/APIs found each IP).\n"
            "3. GEOLOCATION: City, region, country, organization, and coordinates for each IP.\n"
            "4. ASN INFO: Autonomous System Numbers, network owners, and BGP prefixes "
            "showing which networks host the target's infrastructure.\n"
            "5. REVERSE DNS: PTR records mapping IPs back to hostnames.\n"
            "6. WHOIS: IP registration data including network name, CIDR ranges, "
            "registrant organization, and address allocations.\n"
            "7. PASSIVE DNS: Historical DNS resolution records showing past IP associations.\n"
            "8. SHARED HOSTING: Other domains hosted on the same IP addresses.\n\n"
            "Focus on SECURITY IMPLICATIONS: identify infrastructure spread across "
            "multiple providers, shared hosting risks, geographically dispersed servers, "
            "IPs in unexpected countries, legacy/unused IP associations from passive DNS, "
            "SPF record IPs that may indicate email infrastructure, and any private/internal "
            "IP addresses that were leaked."
        ),
        "data_file": "associated_ips/associated_ips.json"
    }
    
}


# ============================================================
# SUB-AGENT CLASS
# ============================================================

class SubAgent:
    """
    A sub-agent that answers questions based on its specific JSON data.
    Each call is stateless. No memory between calls.
    """

    def __init__(
        self,
        name: str,
        system_prompt: str,
        data: Dict[str, Any],
        client: Anthropic,
        model: str = "claude-sonnet-4-5"
    ):
        """
        Initialize a sub-agent.
        
        Args:
            name: Agent name (e.g., "ports_agent")
            system_prompt: Base system prompt describing the agent's role
            data: JSON data the agent has access to
            client: Anthropic client instance
            model: Claude model to use
        """
        self.name = name
        self.data = data
        self.client = client
        self.model = model
        self.system_prompt = (
            f"{system_prompt}\n\n"
            f"Here is the data you have access to:\n\n"
            f"```json\n{json.dumps(self.data, indent=2)}\n```\n\n"
            f"Rules:\n"
            f"- Answer ONLY based on the data provided above.\n"
            f"- Be concise, factual and specific. Include numbers, versions, names.\n"
            f"- If the information is not present in the data, say 'Not found in data'.\n"
            f"- Do NOT hallucinate or assume anything beyond the data.\n"
            f"- Do NOT add recommendations unless explicitly asked.\n"
        )

    def ask(self, question: str) -> str:
        """
        Ask this agent a question.
        
        Args:
            question: Question to ask
            
        Returns:
            String answer from the agent
        """
        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=self.system_prompt,
                messages=[{"role": "user", "content": question}]
            )
            return response.content[0].text
        except Exception as e:
            return f"Error querying {self.name}: {str(e)}"


# ============================================================
# SUB-AGENT FACTORY
# ============================================================

def create_sub_agents(
    client: Anthropic,
    output_dir: str,
    domain: str,
    model: str = "claude-sonnet-4-5"
) -> Dict[str, SubAgent]:
    """
    Create all sub-agents with their data loaded from the output directory.
    
    Args:
        client: Anthropic client instance
        output_dir: Base output directory (e.g., "Output")
        domain: Target domain (e.g., "example.com")
        model: Claude model to use
        
    Returns:
        Dictionary of agent_name -> SubAgent instance
    """
    agents = {}
    domain_output_dir = os.path.join(output_dir, domain)
    
    for agent_name, config in SUB_AGENT_CONFIGS.items():
        data_file_path = os.path.join(domain_output_dir, config["data_file"])
        
        # Load data if file exists
        data = {}
        if os.path.exists(data_file_path):
            try:
                with open(data_file_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            except (json.JSONDecodeError, IOError) as e:
                print(f"  ⚠️  Warning: Could not load {data_file_path}: {e}")
                data = {"error": f"Failed to load data: {str(e)}"}
        else:
            print(f"  ⚠️  Warning: Data file not found: {data_file_path}")
            data = {"error": "Data file not found", "path": data_file_path}
        
        # Create sub-agent
        agents[agent_name] = SubAgent(
            name=agent_name,
            system_prompt=config["system_prompt"],
            data=data,
            client=client,
            model=model
        )
    
    return agents


def get_tool_definitions() -> List[Dict[str, str]]:
    """
    Return the list of tool definitions for the orchestrator.
    
    Returns:
        List of tool definition dictionaries
    """
    return TOOL_DEFINITIONS


# ============================================================
# STANDALONE TESTING
# ============================================================

if __name__ == "__main__":
    print("Sub-Agents Module")
    print("="*50)
    print(f"Total tools defined: {len(TOOL_DEFINITIONS)}")
    print(f"Total agent configs: {len(SUB_AGENT_CONFIGS)}")
    print("\nAvailable agents:")
    for name in SUB_AGENT_CONFIGS.keys():
        print(f"  - {name}")