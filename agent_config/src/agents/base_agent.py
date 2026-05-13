# agent_config/src/agents/base_agent.py
"""
base_agent.py - Base class for all agents with automatic logging and tracing
"""

from typing import Dict, List, Optional, Any
from agent_config.src.core.api_client import APIClient
from agent_config.src.utils.trace_context import TraceContext
from agent_config.src.utils.trace_context import get_trace_manager

class BaseAgent:
    """Base class for all agents"""
    
    def __init__(
        self,
        agent_id: str,
        api_client: APIClient,
        trace_context: TraceContext
    ):
        """
        Initialize agent
        
        Args:
            agent_id: Unique agent identifier
            api_client: API client instance
            trace_context: Trace context for this agent
        """
        self.agent_id = agent_id
        self.api_client = api_client
        self.trace_context = trace_context
    
    def call_claude(
        self,
        messages: List[Dict[str, str]],
        model: Optional[str] = None,
        temperature: float = 0.7
    ) -> Dict[str, Any]:
        """
        Call Claude API
        
        Args:
            messages: List of messages
            model: Model to use (optional)
            temperature: Temperature for generation
            
        Returns:
            Response dict
        """
        response = self.api_client.send_message(
            llm='claude',
            messages=messages,
            model=model,
            trace_id=self.trace_context.trace_id,
            agent_id=self.agent_id,
            call_id=self.trace_context.call_id,
            parent_call_id=self.trace_context.parent_call_id,
            temperature=temperature
        )
        
        return response
    
    def execute(self) -> Any:
        """
        Execute agent logic
        
        Override this method in subclasses
        
        Returns:
            Agent output
        """
        raise NotImplementedError("Subclasses must implement execute()")


class OrchestratorAgent(BaseAgent):
    """Orchestrator agent that coordinates other agents"""
    
    def __init__(
        self,
        agent_id: str,
        api_client: APIClient,
        trace_context: TraceContext
    ):
        """Initialize orchestrator agent"""
        super().__init__(agent_id, api_client, trace_context)
        self.child_agents = []
    
    def spawn_child_agent(
        self,
        agent_class: type,
        child_agent_id: str
    ) -> BaseAgent:
        """
        Spawn a child agent
        
        Args:
            agent_class: Class of agent to create
            child_agent_id: ID for child agent
            
        Returns:
            New child agent instance
        """
        # Create trace context for child
        
        trace_manager = get_trace_manager()
        
        child_context = trace_manager.get_context(
            self.trace_context.trace_id,
            child_agent_id,
            self.trace_context.call_id
        )
        
        # Create child agent
        child_agent = agent_class(
            agent_id=child_agent_id,
            api_client=self.api_client,
            trace_context=child_context
        )
        
        self.child_agents.append(child_agent)
        return child_agent
    
    def execute(self) -> Any:
        """Execute orchestrator logic"""
        raise NotImplementedError("Subclasses must implement execute()")