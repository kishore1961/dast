# agent_config/src/agents/example_agent.py
"""
example_agent.py - Example agent showing how to use the framework
"""

from typing import Dict, Any, List
from agent_config.src.agents.base_agent import BaseAgent, OrchestratorAgent


class ExampleAgent(BaseAgent):
    """Example agent that calls Claude and returns response"""
    
    def execute(self) -> Dict[str, Any]:
        """
        Execute agent - simple example
        
        Returns:
            Agent output with Claude's response
        """
        # Create a simple message
        messages = [
            {
                "role": "user",
                "content": "What is the capital of France?"
            }
        ]
        
        # Call Claude
        response = self.call_claude(messages)
        
        # Return result
        return {
            "agent_id": self.agent_id,
            "status": response.get('status'),
            "response": response.get('response'),
            "tokens": response.get('total_tokens'),
            "latency_ms": response.get('latency_ms')
        }


class ResearchAgent(BaseAgent):
    """Agent that does research by calling Claude"""
    
    def execute(self, topic: str) -> Dict[str, Any]:
        """
        Research a topic
        
        Args:
            topic: Topic to research
            
        Returns:
            Research findings
        """
        messages = [
            {
                "role": "user",
                "content": f"Research and provide key facts about: {topic}"
            }
        ]
        
        response = self.call_claude(messages, temperature=0.5)
        
        return {
            "agent_id": self.agent_id,
            "topic": topic,
            "findings": response.get('response'),
            "status": response.get('status')
        }


class SummarizerAgent(BaseAgent):
    """Agent that summarizes text"""
    
    def execute(self, text: str) -> Dict[str, Any]:
        """
        Summarize text
        
        Args:
            text: Text to summarize
            
        Returns:
            Summary
        """
        messages = [
            {
                "role": "user",
                "content": f"Please summarize the following text:\n\n{text}"
            }
        ]
        
        response = self.call_claude(messages, temperature=0.3)
        
        return {
            "agent_id": self.agent_id,
            "summary": response.get('response'),
            "status": response.get('status')
        }


class ExampleOrchestrator(OrchestratorAgent):
    """Example orchestrator that coordinates multiple agents"""
    
    def execute(self) -> Dict[str, Any]:
        """
        Run orchestrator
        
        Returns:
            Orchestration results
        """
        # Spawn child agents
        research_agent = self.spawn_child_agent(ResearchAgent, "research-1")
        summarizer_agent = self.spawn_child_agent(SummarizerAgent, "summarizer-1")
        
        # Run research
        research_result = research_agent.execute(topic="Climate Change")
        
        # Run summarizer on research findings
        summary_result = summarizer_agent.execute(
            text=research_result.get('findings', '')
        )
        
        return {
            "orchestrator_id": self.agent_id,
            "research": research_result,
            "summary": summary_result,
            "status": "completed"
        }