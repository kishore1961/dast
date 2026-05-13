
## recon_agent.py

"""
ReAct Reconnaissance Agent
Main orchestrator that uses ReAct (Reason + Act) pattern to analyze reconnaissance data.

This module contains:
- ReActReconAgent: Main ReAct loop orchestrator
- ReconAnalyzer: High-level analysis and report generation
"""

import json
import re
import os
from datetime import datetime
from typing import Dict, Any, List
from anthropic import Anthropic

from .sub_agents import (
    SubAgent,
    create_sub_agents,
    get_tool_definitions,
    TOOL_DEFINITIONS,
    SUB_AGENT_CONFIGS
)


# ============================================================
# REACT AGENT CLASS
# ============================================================

class ReActReconAgent:
    """
    Main orchestrator agent using ReAct (Reason + Act) loop.
    Dynamically picks sub-agents as tools, generates questions,
    collects observations, and synthesizes a final JSON answer.
    """

    def __init__(
        self,
        client: Anthropic,
        sub_agents: Dict[str, SubAgent],
        model: str = "claude-sonnet-4-5",
        max_iterations: int = 15,
        max_tokens: int = 4096
    ):
        """
        Initialize the ReAct agent.
        
        Args:
            client: Anthropic client instance
            sub_agents: Dictionary of agent_name -> SubAgent instance
            model: Claude model to use
            max_iterations: Maximum ReAct loop iterations
            max_tokens: Maximum tokens for LLM response
        """
        self.client = client
        self.sub_agents = sub_agents
        self.model = model
        self.max_iterations = max_iterations
        self.max_tokens = max_tokens
        self.system_prompt = self._build_system_prompt()

    def _build_system_prompt(self) -> str:
        """Build the system prompt with available tools."""
        tool_definitions = get_tool_definitions()
        tool_list = "\n".join([
            f"  - {t['name']}: {t['description']}" for t in tool_definitions
        ])

        return (
            "You are a cybersecurity reconnaissance analyst. Your job is to answer "
            "user questions by consulting specialized agents (tools) that hold specific recon data.\n\n"
            "## Available Tools\n"
            f"{tool_list}\n\n"
            "## Response Format\n\n"
            "You MUST respond in EXACTLY one of these two formats:\n\n"
            "### Format 1 — When you need to call a tool:\n"
            "THOUGHT: <your reasoning about what information you need and why>\n"
            "ACTION: <exact tool_name from the list above>\n"
            "QUESTION: <a specific, targeted question to ask that tool>\n\n"
            "### Format 2 — When you have enough info to answer (or no tools needed):\n"
            "THOUGHT: <your final reasoning summarizing what you found>\n"
            "ACTION: final_answer\n"
            "ANSWER: <a valid JSON object with your complete answer>\n\n"
            "## Rules\n"
            "1. Generate SPECIFIC, TARGETED questions — not vague ones.\n"
            "2. Use context from previous OBSERVATIONs to form smarter follow-up questions.\n"
            "3. Do NOT call a tool unless you actually need its data.\n"
            "4. Do NOT call the same tool twice with the same question.\n"
            "5. If the user asks general knowledge (not about recon data), answer directly with final_answer.\n"
            "6. Your ANSWER in final_answer MUST be a valid JSON object.\n"
            "7. Output ONLY the format above. No extra text before or after.\n"
            "8. When performing comprehensive analysis, query ALL relevant tools systematically.\n"
            "9. Prioritize findings by severity: Critical > High > Medium > Low.\n"
            "10. Cross-reference data between tools to identify patterns and correlations.\n"
        )

    def _parse_response(self, text: str) -> Dict[str, str]:
        """
        Parse THOUGHT / ACTION / QUESTION or ANSWER from LLM output.
        
        Args:
            text: Raw LLM response text
            
        Returns:
            Dictionary with parsed components
        """
        result = {
            "thought": "",
            "action": "",
            "question": "",
            "answer": ""
        }

        # Parse THOUGHT
        thought_match = re.search(r"THOUGHT:\s*(.*?)(?=\nACTION:)", text, re.DOTALL)
        if thought_match:
            result["thought"] = thought_match.group(1).strip()

        # Parse ACTION
        action_match = re.search(r"ACTION:\s*(\S+)", text)
        if action_match:
            result["action"] = action_match.group(1).strip()

        # Parse QUESTION (only if not final_answer)
        question_match = re.search(r"QUESTION:\s*(.*?)$", text, re.DOTALL)
        if question_match and result["action"] != "final_answer":
            result["question"] = question_match.group(1).strip()

        # Parse ANSWER (only if final_answer)
        answer_match = re.search(r"ANSWER:\s*(.*?)$", text, re.DOTALL)
        if answer_match and result["action"] == "final_answer":
            raw_answer = answer_match.group(1).strip()
            # Clean up markdown code blocks
            raw_answer = re.sub(r"^```json\s*", "", raw_answer)
            raw_answer = re.sub(r"\s*```$", "", raw_answer)
            raw_answer = re.sub(r"```$", "", raw_answer)
            result["answer"] = raw_answer

        return result

    def run(self, user_question: str, verbose: bool = True) -> Dict[str, Any]:
        """
        Execute the ReAct loop for a user question.
        
        Args:
            user_question: The question or analysis prompt
            verbose: Whether to print progress
            
        Returns:
            Dictionary with:
                - question: Original user question
                - reasoning_steps: List of reasoning step dictionaries
                - final_answer: Final answer (parsed JSON or raw)
                - tools_used: List of tools that were called
                - total_iterations: Number of iterations taken
        """
        reasoning_steps: List[Dict[str, Any]] = []
        tools_used: List[str] = []

        messages = [
            {"role": "user", "content": f"User Question: {user_question}"}
        ]

        for iteration in range(self.max_iterations):
            # LLM call to main agent
            try:
                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens,
                    system=self.system_prompt,
                    messages=messages
                )
                assistant_text = response.content[0].text
            except Exception as e:
                if verbose:
                    print(f"  ❌ LLM call failed: {e}")
                return {
                    "question": user_question,
                    "reasoning_steps": reasoning_steps,
                    "final_answer": {"error": f"LLM call failed: {str(e)}"},
                    "tools_used": list(dict.fromkeys(tools_used)),
                    "total_iterations": iteration + 1
                }

            parsed = self._parse_response(assistant_text)

            # --- FINAL ANSWER ---
            if parsed["action"] == "final_answer":
                try:
                    answer = json.loads(parsed["answer"])
                except (json.JSONDecodeError, TypeError):
                    # If JSON parsing fails, return raw answer
                    answer = {"raw_answer": parsed["answer"]}

                if verbose:
                    print(f"  ✅ Analysis complete after {iteration + 1} iterations")

                return {
                    "question": user_question,
                    "reasoning_steps": reasoning_steps,
                    "final_answer": answer,
                    "tools_used": list(dict.fromkeys(tools_used)),
                    "total_iterations": iteration + 1
                }

            # --- TOOL CALL ---
            tool_name = parsed["action"]
            tool_question = parsed["question"]

            if tool_name in self.sub_agents:
                if verbose:
                    # Truncate long questions for display
                    display_question = tool_question[:60] + "..." if len(tool_question) > 60 else tool_question
                    print(f"  🔎 [{iteration + 1}] {tool_name} ← \"{display_question}\"")
                
                # Call the sub-agent
                observation = self.sub_agents[tool_name].ask(tool_question)
                tools_used.append(tool_name)
                
                if verbose:
                    print(f"  💬 [{iteration + 1}] Observation received ({len(observation)} chars)")
            else:
                observation = (
                    f"ERROR: Tool '{tool_name}' does not exist. "
                    f"Available tools: {list(self.sub_agents.keys())}"
                )
                if verbose:
                    print(f"  ❌ [{iteration + 1}] Unknown tool: {tool_name}")

            # Record reasoning step
            reasoning_steps.append({
                "step": iteration + 1,
                "thought": parsed["thought"],
                "action": tool_name,
                "question_to_agent": tool_question,
                "observation": observation
            })

            # Add to conversation history
            messages.append({"role": "assistant", "content": assistant_text})
            messages.append({"role": "user", "content": f"OBSERVATION: {observation}"})

        # --- MAX ITERATIONS REACHED ---
        if verbose:
            print(f"  ⚠️  Max iterations ({self.max_iterations}) reached")

        return {
            "question": user_question,
            "reasoning_steps": reasoning_steps,
            "final_answer": {"error": "Max iterations reached without final answer"},
            "tools_used": list(dict.fromkeys(tools_used)),
            "total_iterations": self.max_iterations
        }
    
# ============================================================
# RECON ANALYZER CLASS
# ============================================================

class ReconAnalyzer:
    """
    High-level analyzer that runs comprehensive reconnaissance analysis
    and generates reports.
    
    This class orchestrates the entire analysis workflow:
    1. Load reconnaissance data from JSON files
    2. Create specialized sub-agents for each data type
    3. Run ReAct agent to analyze all data
    4. Generate report content
    """

    def __init__(
        self,
        api_key: str,
        output_dir: str = "Output",
        prompts_dir: str = "prompts",
        model: str = "claude-sonnet-4-5",
        max_iterations: int = 15,
        max_tokens: int = 4096
    ):
        """
        Initialize the ReconAnalyzer.
        
        Args:
            api_key: Anthropic API key
            output_dir: Directory containing scan outputs (e.g., "Output")
            prompts_dir: Directory containing prompt files
            model: Claude model to use
            max_iterations: Maximum ReAct iterations
            max_tokens: Maximum tokens for LLM responses
        """
        self.client = Anthropic(api_key=api_key)
        self.output_dir = output_dir
        self.prompts_dir = prompts_dir
        self.model = model
        self.max_iterations = max_iterations
        self.max_tokens = max_tokens

    def _load_prompt(self, prompt_file: str) -> str:
        """
        Load a prompt from file.
        
        Args:
            prompt_file: Name of the prompt file
            
        Returns:
            Prompt content as string
            
        Raises:
            FileNotFoundError: If prompt file doesn't exist
        """
        prompt_path = os.path.join(self.prompts_dir, prompt_file)
        
        if os.path.exists(prompt_path):
            with open(prompt_path, 'r', encoding='utf-8') as f:
                return f.read().strip()
        else:
            raise FileNotFoundError(f"Prompt file not found: {prompt_path}")

    def _get_default_analysis_prompt(self) -> str:
        """Return default analysis prompt if file not found."""
        return (
            "Perform a comprehensive security analysis of the target. "
            "Query ALL available agents to gather complete information about: "
            "subdomains, open ports, security headers, SSL/TLS configuration, "
            "web technologies, email addresses, robots.txt/sitemap, JavaScript analysis, "
            "and HTML comments/metadata. "
            "\n\n"
            "For each area, identify:\n"
            "1. Critical security issues\n"
            "2. High-risk findings\n"
            "3. Medium-risk issues\n"
            "4. Low-risk observations\n"
            "\n"
            "Provide a complete security assessment with prioritized findings "
            "and actionable recommendations."
        )

    def _get_default_report_prompt(self) -> str:
        """Return default report prompt if file not found."""
        return (
            "Generate a comprehensive security assessment report in Markdown format. "
            "Include the following sections:\n"
            "1. Executive Summary\n"
            "2. Target Information\n"
            "3. Findings Overview (by severity)\n"
            "4. Detailed Findings\n"
            "5. Attack Surface Analysis\n"
            "6. Security Configuration Review\n"
            "7. Information Leakage Assessment\n"
            "8. Prioritized Recommendations\n"
            "9. Appendix\n"
            "\n"
            "Use clear headings, bullet points, and tables where appropriate."
        )

    def analyze(self, domain: str, verbose: bool = True) -> Dict[str, Any]:
        """
        Run comprehensive analysis on reconnaissance data for a domain.
        
        Args:
            domain: Target domain (e.g., "example.com")
            verbose: Whether to print progress
            
        Returns:
            Analysis result dictionary containing:
                - question: The analysis prompt used
                - reasoning_steps: All reasoning steps taken
                - final_answer: The comprehensive analysis result
                - tools_used: List of tools consulted
                - total_iterations: Number of iterations
        """
        if verbose:
            print(f"\n{'='*60}")
            print(f"  🔍 RECONNAISSANCE ANALYSIS")
            print(f"  Target: {domain}")
            print(f"{'='*60}\n")

        # Create sub-agents with loaded data
        if verbose:
            print("  📂 Loading reconnaissance data...")
        
        sub_agents = create_sub_agents(
            client=self.client,
            output_dir=self.output_dir,
            domain=domain,
            model=self.model
        )

        if verbose:
            print(f"  ✅ Loaded {len(sub_agents)} sub-agents\n")
            print("  🤖 Starting ReAct analysis loop...\n")

        # Create ReAct agent
        react_agent = ReActReconAgent(
            client=self.client,
            sub_agents=sub_agents,
            model=self.model,
            max_iterations=self.max_iterations,
            max_tokens=self.max_tokens
        )

        # Load analysis prompt
        try:
            analysis_prompt = self._load_prompt("analysis_prompt.txt")
        except FileNotFoundError:
            if verbose:
                print("  ⚠️  Analysis prompt file not found, using default prompt")
            analysis_prompt = self._get_default_analysis_prompt()

        # Run analysis
        result = react_agent.run(analysis_prompt, verbose=verbose)

        if verbose:
            print(f"\n  📊 Analysis complete!")
            print(f"  Tools used: {', '.join(result['tools_used'])}")
            print(f"  Iterations: {result['total_iterations']}")

        return result

    def generate_report_content(
        self,
        analysis_result: Dict[str, Any],
        domain: str,
        verbose: bool = True
    ) -> str:
        """
        Generate report content from analysis result.
        
        Args:
            analysis_result: Result dictionary from analyze()
            domain: Target domain
            verbose: Whether to print progress
            
        Returns:
            Report content in Markdown format
        """
        if verbose:
            print(f"\n  📝 Generating report content...")

        # Load report prompt
        try:
            report_prompt = self._load_prompt("report_prompt.txt")
        except FileNotFoundError:
            if verbose:
                print("  ⚠️  Report prompt file not found, using default prompt")
            report_prompt = self._get_default_report_prompt()

        # Prepare the final answer for the report
        final_answer = analysis_result.get('final_answer', {})
        
        # Handle case where final_answer might be a raw string
        if isinstance(final_answer, dict):
            final_answer_json = json.dumps(final_answer, indent=2)
        else:
            final_answer_json = str(final_answer)

        # Get tools used
        tools_used = analysis_result.get('tools_used', [])
        tools_list = ', '.join(tools_used) if tools_used else 'None'
        
        # Get iterations
        total_iterations = analysis_result.get('total_iterations', 'N/A')

        # Prepare context for report generation
        report_request = (
            f"{report_prompt}\n\n"
            f"## Target Domain\n"
            f"{domain}\n\n"
            f"## Analysis Data\n"
            f"```json\n"
            f"{final_answer_json}\n"
            f"```\n\n"
            f"## Tools Consulted\n"
            f"{tools_list}\n\n"
            f"## Analysis Iterations\n"
            f"{total_iterations}\n\n"
            f"Generate the complete security assessment report now in Markdown format.\n"
            f"Ensure the report is professional, comprehensive, and actionable."
        )

        # Generate report using LLM
        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=8192,
                messages=[{"role": "user", "content": report_request}]
            )
            report_content = response.content[0].text
        except Exception as e:
            if verbose:
                print(f"  ❌ Report generation failed: {e}")
            report_content = self._generate_fallback_report(analysis_result, domain)

        if verbose:
            print(f"  ✅ Report content generated ({len(report_content)} chars)")

        return report_content

    def _generate_fallback_report(
        self,
        analysis_result: Dict[str, Any],
        domain: str
    ) -> str:
        """
        Generate a basic fallback report if LLM call fails.
        
        Args:
            analysis_result: Analysis result dictionary
            domain: Target domain
            
        Returns:
            Basic Markdown report
        """
        final_answer = analysis_result.get('final_answer', {})
        tools_used = analysis_result.get('tools_used', [])
        total_iterations = analysis_result.get('total_iterations', 'N/A')
        
        # Format tools list
        if tools_used:
            tools_list_str = '\n'.join([f'- {tool}' for tool in tools_used])
        else:
            tools_list_str = '- None'
        
        # Format final answer
        if isinstance(final_answer, dict):
            final_answer_str = json.dumps(final_answer, indent=2)
        else:
            final_answer_str = str(final_answer)
        
        # Get current timestamp
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Build report using string concatenation (avoids f-string issues)
        report = "# Security Assessment Report\n\n"
        report += "## Executive Summary\n\n"
        report += f"This report contains the automated security reconnaissance findings for **{domain}**.\n\n"
        report += "## Target Information\n\n"
        report += "| Property | Value |\n"
        report += "|----------|-------|\n"
        report += f"| **Domain** | {domain} |\n"
        report += f"| **Generated** | {timestamp} |\n"
        report += f"| **Analysis Iterations** | {total_iterations} |\n\n"
        report += "## Tools Consulted\n\n"
        report += "The following reconnaissance tools were used in this assessment:\n\n"
        report += f"{tools_list_str}\n\n"
        report += "## Analysis Results\n\n"
        report += "```json\n"
        report += f"{final_answer_str}\n"
        report += "```\n\n"
        report += "## Recommendations\n\n"
        report += "Please review the analysis results above and take appropriate action based on the findings.\n\n"
        report += "---\n\n"
        report += "*Report generated by DAST - Dynamic Application Security Testing Suite*\n\n"
        report += f"*Generated: {timestamp}*\n"
        
        return report

    def run_full_analysis(
        self,
        domain: str,
        verbose: bool = True
    ) -> tuple:
        """
        Convenience method to run full analysis and generate report content.
        
        Args:
            domain: Target domain
            verbose: Whether to print progress
            
        Returns:
            Tuple of (analysis_result, report_content)
        """
        # Run analysis
        analysis_result = self.analyze(domain, verbose=verbose)
        
        # Generate report content
        report_content = self.generate_report_content(
            analysis_result,
            domain,
            verbose=verbose
        )
        
        return analysis_result, report_content


# ============================================================
# STANDALONE EXECUTION (for testing)
# ============================================================

if __name__ == "__main__":
    import sys
    from dotenv import load_dotenv
    
    # Load environment variables
    load_dotenv()
    
    # Get API key
    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        print("❌ Error: ANTHROPIC_API_KEY not found in environment")
        print("   Set it in your .env file or environment variables")
        sys.exit(1)
    
    # Get domain from command line or use default
    if len(sys.argv) > 1:
        domain = sys.argv[1]
    else:
        domain = "example.com"
        print(f"⚠️  No domain specified, using default: {domain}")
        print(f"   Usage: python recon_agent.py <domain>")
    
    print(f"\n🚀 Starting analysis for: {domain}\n")
    
    # Create analyzer
    analyzer = ReconAnalyzer(
        api_key=api_key,
        output_dir="Output",
        prompts_dir="prompts",
        model="claude-sonnet-4-5",
        max_iterations=15
    )
    
    # Run full analysis
    try:
        analysis_result, report_content = analyzer.run_full_analysis(domain)
        
        # Print report
        print("\n" + "="*60)
        print("📄 FINAL REPORT")
        print("="*60 + "\n")
        print(report_content)
        
        # Optionally save to file
        output_file = f"report_{domain.replace('.', '_')}.md"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report_content)
        print(f"\n✅ Report saved to: {output_file}")
        
    except Exception as e:
        print(f"\n❌ Analysis failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)