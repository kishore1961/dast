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