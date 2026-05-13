### core folder

## __init__.py

# src.core package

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


## logger.py

"""
logger.py - Structured JSON logging for all API calls
"""

import json
import logging
from datetime import datetime
from typing import Dict, Any, Optional
from pathlib import Path


class JSONFormatter(logging.Formatter):
    """Format log records as JSON"""
    
    def format(self, record: logging.LogRecord) -> str:
        """Format record as JSON"""
        log_data = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'level': record.levelname,
            'message': record.getMessage()
        }
        
        # Add extra fields if present
        if hasattr(record, 'extra_data'):
            log_data.update(record.extra_data)
        
        return json.dumps(log_data)


class Logger:
    """Structured logger for API calls and agent decisions"""
    
    def __init__(self, log_dir: str = "logs"):
        """
        Initialize logger
        
        Args:
            log_dir: Directory to store log files
        """
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        self.loggers = {
            'api_requests': self._create_logger('api_requests.jsonl'),
            'agent_decisions': self._create_logger('agent_decisions.jsonl'),
            'errors': self._create_logger('errors.jsonl'),
            'console': self._create_console_logger()
        }
    
    def _create_logger(self, filename: str) -> logging.Logger:
        """
        Create JSON file logger
        
        Args:
            filename: Log file name
            
        Returns:
            Configured logger
        """
        logger = logging.getLogger(filename)
        logger.setLevel(logging.INFO)
        
        # File handler
        handler = logging.FileHandler(self.log_dir / filename)
        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)
        
        return logger
    
    def _create_console_logger(self) -> logging.Logger:
        """
        Create console logger for INFO level
        
        Returns:
            Console logger
        """
        logger = logging.getLogger('console')
        logger.setLevel(logging.INFO)
        
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        return logger
    
    def log_request(
        self,
        trace_id: str,
        agent_id: str,
        call_id: str,
        llm: str,
        model: str,
        request_tokens: int,
        response_tokens: int,
        total_tokens: int,
        latency_ms: int,
        status: str,
        parent_call_id: Optional[str] = None,
        error: Optional[str] = None
    ) -> None:
        """
        Log API request
        
        Args:
            trace_id: Workflow trace ID
            agent_id: Agent ID
            call_id: Call ID
            llm: LLM used (claude, qwen, etc.)
            model: Model name
            request_tokens: Input tokens
            response_tokens: Output tokens
            total_tokens: Total tokens
            latency_ms: Response latency in milliseconds
            status: "success", "rate_limited", "error"
            parent_call_id: Parent call ID if spawned
            error: Error message if status is error
        """
        data = {
            'trace_id': trace_id,
            'agent_id': agent_id,
            'call_id': call_id,
            'parent_call_id': parent_call_id,
            'llm': llm,
            'model': model,
            'request_tokens': request_tokens,
            'response_tokens': response_tokens,
            'total_tokens': total_tokens,
            'latency_ms': latency_ms,
            'status': status
        }
        
        if error:
            data['error'] = error
        
        record = logging.LogRecord(
            name='api_requests.jsonl',
            level=logging.INFO,
            pathname='',
            lineno=0,
            msg='API Request',
            args=(),
            exc_info=None
        )
        record.extra_data = data
        
        self.loggers['api_requests'].handle(record)
    
    def log_agent_decision(
        self,
        trace_id: str,
        agent_id: str,
        call_id: str,
        decision: str,
        reasoning: Optional[str] = None
    ) -> None:
        """
        Log agent decision
        
        Args:
            trace_id: Workflow trace ID
            agent_id: Agent ID
            call_id: Call ID
            decision: What decision was made
            reasoning: Why the decision was made
        """
        data = {
            'trace_id': trace_id,
            'agent_id': agent_id,
            'call_id': call_id,
            'decision': decision,
            'reasoning': reasoning or ''
        }
        
        record = logging.LogRecord(
            name='agent_decisions.jsonl',
            level=logging.INFO,
            pathname='',
            lineno=0,
            msg='Agent Decision',
            args=(),
            exc_info=None
        )
        record.extra_data = data
        
        self.loggers['agent_decisions'].handle(record)
    
    def log_error(
        self,
        trace_id: str,
        agent_id: str,
        call_id: str,
        llm: str,
        error_type: str,
        error_message: str,
        status: str = "error"
    ) -> None:
        """
        Log error or rate limit
        
        Args:
            trace_id: Workflow trace ID
            agent_id: Agent ID
            call_id: Call ID
            llm: LLM that had error
            error_type: Type of error (rate_limited, timeout, etc.)
            error_message: Error message
            status: Error status
        """
        data = {
            'trace_id': trace_id,
            'agent_id': agent_id,
            'call_id': call_id,
            'llm': llm,
            'error_type': error_type,
            'error_message': error_message,
            'status': status
        }
        
        record = logging.LogRecord(
            name='errors.jsonl',
            level=logging.WARNING,
            pathname='',
            lineno=0,
            msg='Error',
            args=(),
            exc_info=None
        )
        record.extra_data = data
        
        self.loggers['errors'].handle(record)
    
    def log_rate_limit(
        self,
        trace_id: str,
        call_id: str,
        llm: str,
        retry_after_seconds: int,
        current_key_index: int
    ) -> None:
        """
        Log rate limit event
        
        Args:
            trace_id: Workflow trace ID
            call_id: Call ID
            llm: LLM that was rate limited
            retry_after_seconds: Seconds to wait before retry
            current_key_index: Which key is now active
        """
        data = {
            'trace_id': trace_id,
            'call_id': call_id,
            'llm': llm,
            'status': 'rate_limited',
            'retry_after_seconds': retry_after_seconds,
            'current_key_index': current_key_index
        }
        
        record = logging.LogRecord(
            name='errors.jsonl',
            level=logging.WARNING,
            pathname='',
            lineno=0,
            msg='Rate Limited',
            args=(),
            exc_info=None
        )
        record.extra_data = data
        
        self.loggers['errors'].handle(record)
    
    def log_llm_interaction(
        self,
        trace_id: str,
        agent_id: str,
        call_id: str,
        llm: str,
        model: str,
        question: str,
        response: str,
        tokens: int,
        status: str = "success"
    ) -> None:
        """
        Log LLM question and response interaction
        
        Args:
            trace_id: Workflow trace ID
            agent_id: Agent ID
            call_id: Call ID
            llm: LLM used (claude, etc.)
            model: Model name
            question: The question/prompt sent to LLM
            response: The response from LLM
            tokens: Total tokens used
            status: success/error
        """
        data = {
            'trace_id': trace_id,
            'agent_id': agent_id,
            'call_id': call_id,
            'llm': llm,
            'model': model,
            'question': question,
            'response': response,
            'tokens': tokens,
            'status': status
        }
        
        # Create a new logger for LLM interactions if it doesn't exist
        if 'llm_interactions' not in self.loggers:
            self.loggers['llm_interactions'] = self._create_logger('llm_interactions.jsonl')
        
        record = logging.LogRecord(
            name='llm_interactions.jsonl',
            level=logging.INFO,
            pathname='',
            lineno=0,
            msg='LLM Interaction',
            args=(),
            exc_info=None
        )
        record.extra_data = data
        
        self.loggers['llm_interactions'].handle(record)
    
    def console_log(self, level: str, message: str) -> None:
        """
        Log to console
        
        Args:
            level: Log level (INFO, WARNING, ERROR)
            message: Message to log
        """
        logger = self.loggers['console']
        
        if level == 'INFO':
            logger.info(message)
        elif level == 'WARNING':
            logger.warning(message)
        elif level == 'ERROR':
            logger.error(message)
        else:
            logger.info(message)


# Global logger instance
_logger = None


def get_logger() -> Logger:
    """Get global logger instance"""
    global _logger
    if _logger is None:
        _logger = Logger()
    return _logger