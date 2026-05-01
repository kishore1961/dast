
## streamlit_main.py

"""
Central Controller for DAST Security Scanner
Handles parallel execution of recon_run.py, bot_main.py, and main.py
with real-time log streaming, and chatbot integration.
"""

import subprocess
import sys
import threading
import queue
import time
import json
import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional
from enum import Enum
from urllib.parse import urlparse


# ============================================================
# ENUMS AND DATA CLASSES
# ============================================================

class ScanStatus(Enum):
    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class ProcessState:
    """State of a single process"""
    status: ScanStatus = ScanStatus.IDLE
    logs: List[str] = field(default_factory=list)
    result: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    start_time: Optional[float] = None
    end_time: Optional[float] = None


@dataclass
class ScanState:
    """Overall scan state"""
    target_url: str = ""
    domain: str = ""
    agent: ProcessState = field(default_factory=ProcessState)
    bot: ProcessState = field(default_factory=ProcessState)
    final: ProcessState = field(default_factory=ProcessState)
    application: ProcessState = field(default_factory=ProcessState)  # ← ADD THIS
    overall_status: ScanStatus = ScanStatus.IDLE

    def is_running(self) -> bool:
        return self.overall_status == ScanStatus.RUNNING

    def is_completed(self) -> bool:
        return (
            self.agent.status in [ScanStatus.COMPLETED, ScanStatus.FAILED] and
            self.bot.status in [ScanStatus.COMPLETED, ScanStatus.FAILED] and
            self.final.status in [ScanStatus.COMPLETED, ScanStatus.FAILED] and
            self.application.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]  # ← ADD THIS
        )

# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def extract_domain(url: str) -> str:
    """
    Extract domain from URL.
    Example: https://www.example.com/path -> example.com
    """
    if not url:
        return ""
    
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    parsed = urlparse(url)
    domain = parsed.netloc

    if ':' in domain:
        domain = domain.split(':')[0]

    if domain.startswith('www.'):
        domain = domain[4:]

    return domain


# ============================================================
# LOG STREAMER CLASS
# ============================================================

class LogStreamer:
    """Streams logs from a subprocess in real-time"""

    def __init__(self, process: subprocess.Popen, log_queue: queue.Queue, name: str):
        self.process = process
        self.log_queue = log_queue
        self.name = name
        self.thread = None
        self.running = False

    def start(self):
        """Start streaming logs in background thread"""
        self.running = True
        self.thread = threading.Thread(target=self._stream_logs, daemon=True)
        self.thread.start()

    def stop(self):
        """Stop streaming"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)

    def _stream_logs(self):
        """Read stdout line by line and push to queue"""
        try:
            for line in iter(self.process.stdout.readline, ''):
                if not self.running:
                    break
                if line:
                    self.log_queue.put({
                        "source": self.name,
                        "line": line.rstrip('\n'),
                        "timestamp": time.time()
                    })

            # Process finished - get return code
            self.process.wait()
            self.log_queue.put({
                "source": self.name,
                "event": "finished",
                "return_code": self.process.returncode,
                "timestamp": time.time()
            })
        except Exception as e:
            self.log_queue.put({
                "source": self.name,
                "event": "error",
                "error": str(e),
                "timestamp": time.time()
            })


# ============================================================
# DAST SCANNER CLASS
# ============================================================

class DastScanner:
    """
    Main scanner class that orchestrates parallel execution
    of recon_run.py, bot_main.py, and main.py
    """

    def __init__(self):
        # Get the project root (parent of streamlit folder)
        self.base_path = Path(__file__).parent.parent
        self.scan_state: Optional[ScanState] = None
        self.log_queue = queue.Queue()
        self.processes: Dict[str, subprocess.Popen] = {}
        self.streamers: Dict[str, LogStreamer] = {}
        self._lock = threading.Lock()

    def start_scan(self, target_url: str) -> ScanState:
        """
        Start parallel scan of target URL.
        Returns initial scan state.
        """
        domain = extract_domain(target_url)

        # Initialize scan state
        self.scan_state = ScanState(
            target_url=target_url,
            domain=domain,
            overall_status=ScanStatus.RUNNING
        )

        # Clear previous logs
        self._clear_queue()

        # ========================================
        # UPDATE .env FILE WITH NEW TARGET URL
        # ========================================
        env_file_path = self.base_path / ".env"
        self._update_env_file(env_file_path, "TARGET_URL", target_url)

        # Start all FOUR processes in parallel
        self._start_agent(target_url)
        self._start_bot(target_url)
        self._start_final(target_url)
        self._start_application(target_url)  # ← ADD THIS

        return self.scan_state

    def _update_env_file(self, env_path: Path, key: str, value: str):
        """
        Update a key in the .env file.
        If key exists, update it. If not, append it.
        
        Args:
            env_path: Path to the .env file
            key: Environment variable name (e.g., "TARGET_URL")
            value: New value to set
        """
        env_path = Path(env_path)
        
        lines = []
        key_found = False
        
        # Read existing content
        if env_path.exists():
            with open(env_path, 'r', encoding='utf-8') as f:
                for line in f:
                    stripped = line.strip()
                    # Check if this line contains the key (handle comments)
                    if stripped.startswith(f"{key}="):
                        lines.append(f"{key}={value}\n")
                        key_found = True
                    elif stripped.startswith(f"# {key}="):
                        # Keep commented lines as-is
                        lines.append(line)
                    else:
                        lines.append(line)
        
        # If key not found, append it
        if not key_found:
            # Add newline if file doesn't end with one
            if lines and not lines[-1].endswith('\n'):
                lines.append('\n')
            lines.append(f"{key}={value}\n")
        
        # Write back
        with open(env_path, 'w', encoding='utf-8') as f:
            f.writelines(lines)

    def _start_agent(self, target_url: str):
        """Start recon_run.py as subprocess (5-phase pipeline)"""
        script_path = self.base_path / "recon_run.py"

        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(script_path),
                    "--target", target_url
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=str(self.base_path),
                env={**os.environ, "PYTHONUNBUFFERED": "1"}
            )

            self.processes["agent"] = process
            self.scan_state.agent.status = ScanStatus.RUNNING
            self.scan_state.agent.start_time = time.time()

            streamer = LogStreamer(process, self.log_queue, "agent")
            streamer.start()
            self.streamers["agent"] = streamer

        except Exception as e:
            self.scan_state.agent.status = ScanStatus.FAILED
            self.scan_state.agent.error = str(e)

    def _start_bot(self, target_url: str):
        """Start bot_main.py as subprocess"""
        script_path = self.base_path / "bot_main.py"
        
        domain = extract_domain(target_url)
        bot_output_dir = self.base_path / "Output" / domain
        bot_output_dir.mkdir(parents=True, exist_ok=True)
        bot_output_file = bot_output_dir / "bot_detection.json"

        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(script_path),
                    target_url,
                    "--output", "json",
                    "--outfile", str(bot_output_file)
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=str(self.base_path),
                env={**os.environ, "PYTHONUNBUFFERED": "1"}
            )

            self.processes["bot"] = process
            self.scan_state.bot.status = ScanStatus.RUNNING
            self.scan_state.bot.start_time = time.time()

            streamer = LogStreamer(process, self.log_queue, "bot")
            streamer.start()
            self.streamers["bot"] = streamer

        except Exception as e:
            self.scan_state.bot.status = ScanStatus.FAILED
            self.scan_state.bot.error = str(e)

    def _start_final(self, target_url: str):
        """Start main.py as subprocess — TARGET_URL injected via env"""
        script_path = self.base_path / "main.py"

        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(script_path)
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=str(self.base_path),
                env={**os.environ, "PYTHONUNBUFFERED": "1", "TARGET_URL": target_url}
            )

            self.processes["final"] = process
            self.scan_state.final.status = ScanStatus.RUNNING
            self.scan_state.final.start_time = time.time()

            streamer = LogStreamer(process, self.log_queue, "final")
            streamer.start()
            self.streamers["final"] = streamer

        except Exception as e:
            self.scan_state.final.status = ScanStatus.FAILED
            self.scan_state.final.error = str(e)
    
    def _start_application(self, target_url: str):
        """Start application.py as subprocess — reads URL from .env"""
        script_path = self.base_path / "application.py"

        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    str(script_path)
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=str(self.base_path),
                env={**os.environ, "PYTHONUNBUFFERED": "1"}
            )

            self.processes["application"] = process
            self.scan_state.application.status = ScanStatus.RUNNING
            self.scan_state.application.start_time = time.time()

            streamer = LogStreamer(process, self.log_queue, "application")
            streamer.start()
            self.streamers["application"] = streamer

        except Exception as e:
            self.scan_state.application.status = ScanStatus.FAILED
            self.scan_state.application.error = str(e)

    def get_new_logs(self) -> List[Dict[str, Any]]:
        """
        Get all new log entries since last call.
        Non-blocking - returns immediately.
        """
        new_logs = []

        while True:
            try:
                log_entry = self.log_queue.get_nowait()
                new_logs.append(log_entry)

                if log_entry.get("event") == "finished":
                    self._handle_process_finished(log_entry)
                elif log_entry.get("event") == "error":
                    self._handle_process_error(log_entry)

            except queue.Empty:
                break

        return new_logs

    def _handle_process_finished(self, log_entry: Dict[str, Any]):
        """Handle when a process completes"""
        source = log_entry["source"]
        return_code = log_entry.get("return_code", -1)

        with self._lock:
            if source == "agent":
                self.scan_state.agent.end_time = time.time()
                if return_code == 0:
                    self.scan_state.agent.status = ScanStatus.COMPLETED
                    self.scan_state.agent.result = self._load_agent_results()
                else:
                    self.scan_state.agent.status = ScanStatus.FAILED
                    self.scan_state.agent.error = f"Exit code: {return_code}"

            elif source == "bot":
                self.scan_state.bot.end_time = time.time()
                if return_code == 0:
                    self.scan_state.bot.status = ScanStatus.COMPLETED
                    self.scan_state.bot.result = self._load_bot_results()
                else:
                    self.scan_state.bot.status = ScanStatus.FAILED
                    self.scan_state.bot.error = f"Exit code: {return_code}"

            elif source == "final":
                self.scan_state.final.end_time = time.time()
                if return_code == 0:
                    self.scan_state.final.status = ScanStatus.COMPLETED
                    self.scan_state.final.result = self._load_final_results()
                else:
                    self.scan_state.final.status = ScanStatus.FAILED
                    self.scan_state.final.error = f"Exit code: {return_code}"

            # ← ADD THIS BLOCK
            elif source == "application":
                self.scan_state.application.end_time = time.time()
                if return_code == 0:
                    self.scan_state.application.status = ScanStatus.COMPLETED
                    self.scan_state.application.result = self._load_application_results()
                else:
                    self.scan_state.application.status = ScanStatus.FAILED
                    self.scan_state.application.error = f"Exit code: {return_code}"

            self._check_overall_completion()

    def _handle_process_error(self, log_entry: Dict[str, Any]):
        """Handle process error"""
        source = log_entry["source"]
        error = log_entry.get("error", "Unknown error")

        with self._lock:
            if source == "agent":
                self.scan_state.agent.status = ScanStatus.FAILED
                self.scan_state.agent.error = error
            elif source == "bot":
                self.scan_state.bot.status = ScanStatus.FAILED
                self.scan_state.bot.error = error
            elif source == "final":
                self.scan_state.final.status = ScanStatus.FAILED
                self.scan_state.final.error = error
            # ← ADD THIS
            elif source == "application":
                self.scan_state.application.status = ScanStatus.FAILED
                self.scan_state.application.error = error

            self._check_overall_completion()

    def _check_overall_completion(self):
        """Check if overall scan is complete"""
        if self.scan_state.is_completed():
            agent_ok = self.scan_state.agent.status == ScanStatus.COMPLETED
            bot_ok = self.scan_state.bot.status == ScanStatus.COMPLETED
            final_ok = self.scan_state.final.status == ScanStatus.COMPLETED
            application_ok = self.scan_state.application.status == ScanStatus.COMPLETED

            if agent_ok and bot_ok and final_ok and application_ok:
                self.scan_state.overall_status = ScanStatus.COMPLETED
            else:
                self.scan_state.overall_status = ScanStatus.FAILED

    def _load_agent_results(self) -> Dict[str, Any]:
        """Load results from recon_run.py output (5 phases)"""
        domain = self.scan_state.domain
        results = {}
        
        try:
            # Phase 4 output: OWASP classification
            owasp_file = self.base_path / "Output" / domain / "recon_agent_vuln.json"
            if owasp_file.exists():
                results["owasp_classification"] = json.loads(owasp_file.read_text())

            # Phase 5 output: RAG enrichment
            rag_file = self.base_path / "Output" / domain / "output.json"
            if rag_file.exists():
                results["rag_enrichment"] = json.loads(rag_file.read_text())

            # Phase 2 output: Security analysis
            analysis_file = self.base_path / "Output" / domain / "security_analysis.json"
            if analysis_file.exists():
                results["security_analysis"] = json.loads(analysis_file.read_text())

            # Phase 3 output: Report
            report_file = self.base_path / "reports" / domain / "report.md"
            if report_file.exists():
                results["report_generated"] = True
                results["report_path"] = str(report_file)

            if results:
                results["status"] = "completed"
                return results

        except Exception as e:
            return {"error": f"Failed to load results: {e}"}

        return {
            "status": "completed",
            "message": "Pipeline completed. Check Output folder for detailed results."
        }

    def _load_bot_results(self) -> Dict[str, Any]:
        """Load results from bot detection output"""
        domain = self.scan_state.domain
        
        try:
            result_file = self.base_path / "Output" / domain / "bot_detection.json"
            if result_file.exists():
                return json.loads(result_file.read_text())

        except Exception as e:
            return {"error": f"Failed to load results: {e}"}

        return {
            "protection": "Unknown",
            "waf_detected": False,
            "bot_score": 0,
            "captcha": "None",
            "status": "completed"
        }

    def _load_final_results(self) -> Dict[str, Any]:
        """Load results from main.py ZAP pipeline output"""
        domain = self.scan_state.domain

        try:
            # Try enriched/modified folder first (final step output)
            modified_dir = self.base_path / "Output" / domain / "modified"
            if modified_dir.exists():
                json_files = list(modified_dir.glob("*.json"))
                if json_files:
                    return {
                        "status": "completed",
                        "enriched_files": len(json_files),
                        "output_dir": str(modified_dir)
                    }

            # Fallback: check attack_info_1.json
            tagged_file = self.base_path / "Output" / domain / "attack_info_1.json"
            if tagged_file.exists():
                return json.loads(tagged_file.read_text())

        except Exception as e:
            return {"error": f"Failed to load results: {e}"}

        return {
            "status": "completed",
            "message": "ZAP pipeline completed. Check Output folder for detailed results."
        }

    def _load_application_results(self) -> Dict[str, Any]:
        """Load results from application.py DevTools output"""
        domain = self.scan_state.domain
        results = {}

        try:
            output_dir = self.base_path / "Output" / domain

            # Check each DevTools output file
            application_file = output_dir / "application.json"
            if application_file.exists():
                results["application"] = json.loads(application_file.read_text())

            memory_file = output_dir / "memory.json"
            if memory_file.exists():
                results["memory"] = json.loads(memory_file.read_text())

            performance_file = output_dir / "performance.json"
            if performance_file.exists():
                results["performance"] = json.loads(performance_file.read_text())

            lighthouse_file = output_dir / "lighthouse.json"
            if lighthouse_file.exists():
                results["lighthouse"] = json.loads(lighthouse_file.read_text())

            if results:
                results["status"] = "completed"
                return results

        except Exception as e:
            return {"error": f"Failed to load results: {e}"}

        return {
            "status": "completed",
            "message": "DevTools extraction completed. Check Output folder for detailed results."
        }


    def get_scan_state(self) -> Optional[ScanState]:
        """Get current scan state"""
        return self.scan_state

    def stop_scan(self):
        """Stop all running processes"""
        for name, process in self.processes.items():
            try:
                process.terminate()
                process.wait(timeout=5)
            except:
                process.kill()

        for streamer in self.streamers.values():
            streamer.stop()

        self.processes.clear()
        self.streamers.clear()

        if self.scan_state:
            self.scan_state.overall_status = ScanStatus.FAILED

    def _clear_queue(self):
        """Clear the log queue"""
        while not self.log_queue.empty():
            try:
                self.log_queue.get_nowait()
            except queue.Empty:
                break


# ============================================================
# CHAT HANDLER CLASS
# ============================================================

class ChatHandler:
    """
    Handles chat interactions using the ReAct agent from chatbot.py.
    Non-interactive mode for Streamlit integration.
    """

    def __init__(self):
        self.base_path = Path(__file__).parent.parent
        self.chat_history: List[Dict[str, str]] = []
        self.react_agent = None
        self.current_domain = None
        self.is_initialized = False

    def initialize(self, domain: str, output_dir: str = "Output") -> bool:
        try:
            sys.path.insert(0, str(self.base_path))
            
            from dotenv import load_dotenv
            load_dotenv(self.base_path / ".env")
            
            api_key = os.getenv("ANTHROPIC_API_KEY")
            if not api_key:
                return False

            from anthropic import Anthropic
            
            from chatbot import (
                load_scan_data,
                create_agents,
                ReActAgent,
                DEFAULT_MODEL,
                MAX_ITERATIONS
            )

            full_output_dir = str(self.base_path / output_dir)
            scan_data = load_scan_data(full_output_dir, domain)

            client = Anthropic(api_key=api_key)
            sub_agents = create_agents(client, scan_data)

            self.react_agent = ReActAgent(
                client=client,
                sub_agents=sub_agents,
                max_iterations=MAX_ITERATIONS,
                model=DEFAULT_MODEL
            )

            self.current_domain = domain
            self.is_initialized = True
            return True

        except Exception as e:
            print(f"Chat initialization error: {e}")
            return False

    def send_message(self, message: str, verbose: bool = False) -> Dict[str, Any]:
        if not self.is_initialized or not self.react_agent:
            return {
                "answer": "Chat not initialized. Please run a scan first.",
                "tools_used": [],
                "iterations": 0,
                "error": True
            }

        try:
            result = self.react_agent.run(message, verbose=verbose)

            self.chat_history.append({"role": "user", "content": message})
            self.chat_history.append({
                "role": "assistant",
                "content": result.get("answer", "No answer available")
            })

            return result

        except Exception as e:
            return {
                "answer": f"Error: {str(e)}",
                "tools_used": [],
                "iterations": 0,
                "error": True
            }

    def get_history(self) -> List[Dict[str, str]]:
        return self.chat_history

    def clear_history(self):
        self.chat_history.clear()

    def reset(self):
        self.react_agent = None
        self.current_domain = None
        self.is_initialized = False
        self.chat_history.clear()


# ============================================================
# SINGLETON INSTANCES
# ============================================================

_scanner_instance: Optional[DastScanner] = None
_chat_instance: Optional[ChatHandler] = None


def get_scanner() -> DastScanner:
    global _scanner_instance
    if _scanner_instance is None:
        _scanner_instance = DastScanner()
    return _scanner_instance


def get_chat_handler() -> ChatHandler:
    global _chat_instance
    if _chat_instance is None:
        _chat_instance = ChatHandler()
    return _chat_instance