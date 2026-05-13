
## api_client.py

"""
api_client.py - Generic LLM orchestrator (routes to specific LLM implementations)
"""

import importlib
import time
from typing import Dict, Any, Optional
from agent_config.src.core.logger import get_logger
from agent_config.src.utils.config_loader import ConfigLoader


class APIClient:
    """Generic API client that routes to specific LLM implementations"""
    
    def __init__(self, config_loader: ConfigLoader):
        """
        Initialize API client
        
        Args:
            config_loader: Configuration loader instance
        """
        self.config = config_loader.config
        self.logger = get_logger()
    
    def send_message(
        self,
        llm: str,
        messages: list,
        model: Optional[str] = None,
        trace_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        call_id: Optional[str] = None,
        parent_call_id: Optional[str] = None,
        temperature: float = 0.7
    ) -> Dict[str, Any]:
        """
        Send message to specified LLM
        
        This is the main entry point. It:
        1. Gets LLM config from settings.yaml
        2. Dynamically imports the LLM module
        3. Calls the LLM's send_message function
        4. Logs the response
        5. Returns the result
        
        Args:
            llm: LLM name (e.g., "claude")
            messages: List of messages
            model: Model to use (optional, uses default from config)
            trace_id: Trace ID for logging
            agent_id: Agent ID for logging
            call_id: Call ID for logging
            parent_call_id: Parent call ID for logging
            temperature: Temperature for generation
            
        Returns:
            Response dict from LLM with standardized format
        """
        # Get LLM config
        try:
            llm_config = self.config['llms'][llm]
        except KeyError:
            error_msg = f"LLM '{llm}' not found in configuration"
            self.logger.console_log('ERROR', error_msg)
            return {
                'status': 'error',
                'error': error_msg,
                'provider': llm
            }
        
        # Check if LLM is enabled
        if not llm_config.get('enabled', False):
            error_msg = f"LLM '{llm}' is not enabled in configuration"
            self.logger.console_log('WARNING', error_msg)
            return {
                'status': 'error',
                'error': error_msg,
                'provider': llm
            }
        
        # Use configured model if not provided
        model = model or llm_config.get('default_model')
        
        try:
            # Dynamically import LLM module
            module = importlib.import_module(f'agent_config.src.llms.{llm}')
            
            # Call LLM's send_message function
            start_time = time.time()
            response = module.send_message(
                messages=messages,
                model=model,
                config=llm_config,
                temperature=temperature
            )
            
            # Log the response
            if trace_id and agent_id and call_id:
                self._log_response(
                    response,
                    trace_id,
                    agent_id,
                    call_id,
                    parent_call_id,
                    llm
                )
            
            return response
        
        except ImportError as e:
            error_msg = f"Failed to import LLM module: {str(e)}"
            self.logger.console_log('ERROR', error_msg)
            return {
                'status': 'error',
                'error': error_msg,
                'provider': llm
            }
        
        except Exception as e:
            error_msg = f"Unexpected error calling LLM: {str(e)}"
            self.logger.console_log('ERROR', error_msg)
            
            if trace_id and agent_id and call_id:
                self.logger.log_error(
                    trace_id,
                    agent_id,
                    call_id,
                    llm,
                    'unexpected_error',
                    error_msg
                )
            
            return {
                'status': 'error',
                'error': error_msg,
                'provider': llm
            }
    
    def _log_response(
        self,
        response: Dict[str, Any],
        trace_id: str,
        agent_id: str,
        call_id: str,
        parent_call_id: Optional[str],
        llm: str
    ) -> None:
        """
        Log API response
        
        Args:
            response: Response from LLM
            trace_id: Trace ID
            agent_id: Agent ID
            call_id: Call ID
            parent_call_id: Parent call ID
            llm: LLM name
        """
        status = response.get('status', 'unknown')
        
        if status == 'success':
            self.logger.log_request(
                trace_id=trace_id,
                agent_id=agent_id,
                call_id=call_id,
                llm=llm,
                model=response.get('model', ''),
                request_tokens=response.get('input_tokens', 0),
                response_tokens=response.get('output_tokens', 0),
                total_tokens=response.get('total_tokens', 0),
                latency_ms=response.get('latency_ms', 0),
                status='success',
                parent_call_id=parent_call_id
            )
            
            # Log the LLM interaction (question and response)
            messages = response.get('messages', [])
            question = self._extract_question_from_messages(messages)
            
            self.logger.log_llm_interaction(
                trace_id=trace_id,
                agent_id=agent_id,
                call_id=call_id,
                llm=llm,
                model=response.get('model', ''),
                question=question,
                response=response.get('response', ''),
                tokens=response.get('total_tokens', 0),
                status='success'
            )
            
            self.logger.console_log(
                'INFO',
                f"[{trace_id}] {agent_id} ({call_id}): {response.get('total_tokens', 0)} tokens in {response.get('latency_ms', 0)}ms"
            )
        
        elif status == 'rate_limited':
            self.logger.log_rate_limit(
                trace_id=trace_id,
                call_id=call_id,
                llm=llm,
                retry_after_seconds=45,  # Default, can be extracted from response
                current_key_index=response.get('current_key_index', 0)
            )
            
            self.logger.console_log(
                'WARNING',
                f"[{trace_id}] {llm} rate limited, rotated to key {response.get('current_key_index', 0)}"
            )
        
        else:  # error
            self.logger.log_error(
                trace_id=trace_id,
                agent_id=agent_id,
                call_id=call_id,
                llm=llm,
                error_type=response.get('error_type', 'unknown_error'),
                error_message=response.get('error', ''),
                status=status
            )
            
            self.logger.console_log(
                'ERROR',
                f"[{trace_id}] {agent_id} ({call_id}): {response.get('error', 'Unknown error')}"
            )
    
    @staticmethod
    def _extract_question_from_messages(messages: list) -> str:
        """
        Extract question from messages list
        
        Args:
            messages: List of message dicts
            
        Returns:
            Extracted question or empty string
        """
        if not messages:
            return ""
        
        # Find the last user message (typically the question)
        for message in reversed(messages):
            if message.get('role') == 'user':
                content = message.get('content', '')
                # Limit to first 500 chars to keep logs manageable
                return content[:500] if content else ""
        
        return ""


def get_api_client(config_loader: ConfigLoader) -> APIClient:
    """Get API client instance"""
    return APIClient(config_loader)

