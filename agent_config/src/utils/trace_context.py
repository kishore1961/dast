## trace_context.py

"""
trace_context.py - Manage trace IDs and call IDs for multi-agent workflows
"""

import uuid
from typing import Optional, Dict, List
from dataclasses import dataclass, asdict


@dataclass
class TraceContext:
    """Context for tracking a workflow trace"""
    trace_id: str
    agent_id: str
    call_id: str
    parent_call_id: Optional[str] = None
    depth: int = 0
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for logging"""
        return asdict(self)


class TraceManager:
    """Manage trace IDs and call IDs throughout workflow"""
    
    def __init__(self):
        """Initialize trace manager"""
        self._call_counter = {}  # track call_id per trace
        self._traces = {}  # store trace information
    
    def create_trace(self, agent_id: str) -> str:
        """
        Create new trace ID for workflow
        
        Args:
            agent_id: ID of starting agent
            
        Returns:
            New trace ID (UUID)
        """
        trace_id = f"trace-{uuid.uuid4().hex[:12]}"
        self._call_counter[trace_id] = 0
        self._traces[trace_id] = {
            'agent_id': agent_id,
            'created_at': self._get_timestamp(),
            'calls': []
        }
        return trace_id
    
    def generate_call_id(self, trace_id: str) -> str:
        """
        Generate next call ID for a trace
        
        Args:
            trace_id: Trace ID
            
        Returns:
            New call ID (e.g., "call-001", "call-002")
        """
        if trace_id not in self._call_counter:
            self._call_counter[trace_id] = 0
        
        self._call_counter[trace_id] += 1
        return f"call-{self._call_counter[trace_id]:03d}"
    
    def get_context(
        self,
        trace_id: str,
        agent_id: str,
        parent_call_id: Optional[str] = None
    ) -> TraceContext:
        """
        Get trace context for current agent call
        
        Args:
            trace_id: Trace ID
            agent_id: Agent ID
            parent_call_id: Parent call ID (if spawned from another call)
            
        Returns:
            TraceContext with all information
        """
        call_id = self.generate_call_id(trace_id)
        depth = self._calculate_depth(trace_id, parent_call_id)
        
        context = TraceContext(
            trace_id=trace_id,
            agent_id=agent_id,
            call_id=call_id,
            parent_call_id=parent_call_id,
            depth=depth
        )
        
        # Store in trace history
        if trace_id in self._traces:
            self._traces[trace_id]['calls'].append(asdict(context))
        
        return context
    
    def _calculate_depth(self, trace_id: str, parent_call_id: Optional[str]) -> int:
        """
        Calculate depth in call tree
        
        Args:
            trace_id: Trace ID
            parent_call_id: Parent call ID
            
        Returns:
            Depth (0 for root, increments for each child)
        """
        if not parent_call_id:
            return 0
        
        depth = 1
        current_call_id = parent_call_id
        
        # Walk up the tree to find depth
        if trace_id in self._traces:
            for call in self._traces[trace_id]['calls']:
                if call['call_id'] == current_call_id:
                    return call.get('depth', 0) + 1
        
        return depth
    
    def get_trace_history(self, trace_id: str) -> Dict:
        """
        Get full history of a trace
        
        Args:
            trace_id: Trace ID
            
        Returns:
            Trace information including all calls
        """
        return self._traces.get(trace_id, {})
    
    @staticmethod
    def _get_timestamp() -> str:
        """Get current timestamp in ISO format"""
        from datetime import datetime
        return datetime.utcnow().isoformat() + "Z"


# Global trace manager instance
_trace_manager = None


def get_trace_manager() -> TraceManager:
    """Get global trace manager instance"""
    global _trace_manager
    if _trace_manager is None:
        _trace_manager = TraceManager()
    return _trace_manager


def create_trace(agent_id: str) -> str:
    """Create new trace (convenience function)"""
    return get_trace_manager().create_trace(agent_id)


def get_context(
    trace_id: str,
    agent_id: str,
    parent_call_id: Optional[str] = None
) -> TraceContext:
    """Get trace context (convenience function)"""
    return get_trace_manager().get_context(trace_id, agent_id, parent_call_id)