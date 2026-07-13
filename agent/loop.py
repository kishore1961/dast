
## agent/loop.py 
from __future__ import annotations
import json
import logging
from typing import Any, Dict, List

from llm.interface import LLMClient
from config.schema import AgentConfig
from observability.events import EventEmitter, EventType
from observability.tracer import Tracer
from observability.collector import MetricsCollector
from state.session import Session
from tools.executor import ToolExecutor
from tools.registry import ToolRegistry
from agent.prompts import PromptBuilder

logger = logging.getLogger(__name__)


class AgentLoop:
    """Main agent reasoning and tool-use loop."""

    def __init__(
        self,
        session: Session,
        executor: ToolExecutor,
        prompt_builder: PromptBuilder,
        registry: ToolRegistry,
        emitter: EventEmitter,
        tracer: Tracer,
        metrics: MetricsCollector,
        agent_config: AgentConfig,
        llm_client: LLMClient,
    ):
        self.session = session
        self.executor = executor
        self.prompts = prompt_builder
        self.registry = registry
        self.emitter = emitter
        self.tracer = tracer
        self.metrics = metrics
        self.config = agent_config
        self.llm = llm_client
        self.messages: List[Dict[str, Any]] = []

    # ── Interactive Mode ──────────────────────────────

    async def run_interactive(self) -> None:
        await self.session.start()
        self._print_banner()

        try:
            while True:
                try:
                    user_input = input("Input: ").strip()
                except (EOFError, KeyboardInterrupt):
                    print("\n  Interrupted. Saving state...")
                    break

                if not user_input:
                    continue
                if user_input.lower() in ("exit", "quit", "q", "bye"):
                    break

                message_content = self.prompts.build_user_message(user_input, self.session)
                self.messages.append({"role": "user", "content": message_content})

                await self._agent_loop()
                print()

        except Exception as e:
            logger.exception("Agent loop error: %s", e)
            print(f"\n  ❌ Error: {e}")

        finally:
            await self._cleanup()

    # ── Automated Mode ────────────────────────────────

    async def run_automated(self, prompt: str) -> Dict[str, Any]:
        await self.session.start()

        logger.info("Automated scan started: %s — %s",
                     self.session.scan_label, self.session.environment.get_target())

        try:
            message_content = self.prompts.build_user_message(prompt, self.session)
            self.messages.append({"role": "user", "content": message_content})

            await self._agent_loop()

        except Exception as e:
            logger.error("Automated scan failed (%s): %s",
                         self.session.scan_label, e)
            await self.session.fail(str(e))
            return self.session.to_report()

        finally:
            await self._cleanup()

        return self.session.to_report()

    # ── Cleanup ───────────────────────────────────────

    async def _cleanup(self) -> None:
        try:
            if self.session.status.value == "running":
                await self.session.complete()
        except Exception as e:
            logger.error("Failed to complete session: %s", e)
            try:
                await self.session.memory.persist_all()
            except Exception as e2:
                logger.error("Failed to persist memory: %s", e2)

        self._print_report()

    # ── Core Agent Loop ───────────────────────────────

    async def _agent_loop(self) -> None:
        max_iter = self.config.max_iterations
        loop_count = 0

        while loop_count < max_iter:
            loop_count += 1
            self.session.iteration += 1

            async with self.tracer.span(f"iteration:{self.session.iteration}"):
                available = self.session.get_available_tools(
                    self.registry.get_claude_tools()
                )

                # Call LLM (provider-agnostic)
                #
                # Bug found in testing: once every tool has been used, `available`
                # becomes empty and this used to pass tools=None. AWS Bedrock's
                # Converse API rejects that ("toolConfig field must be defined when
                # using toolUse and toolResult content blocks") as soon as the
                # conversation history contains any prior tool call — which it always
                # does after iteration 1. Fall back to the full registered tool list
                # (not just "available"/unused ones) so toolConfig is always present
                # once any tools exist; re-selecting an already-used tool is still
                # rejected downstream by session.is_tool_used() in the tool-call
                # handling below, so this doesn't risk duplicate tool execution.
                self.metrics.increment("llm.calls")
                response = self.llm.chat(
                    messages=self.messages,
                    system=self.prompts.get_system_prompt(),
                    tools=available or self.registry.get_claude_tools() or None,
                    max_tokens=self.config.max_tokens,
                )

                # Track token usage
                if response.usage:
                    self.metrics.observe("llm.input_tokens", response.usage.get("input_tokens", 0))
                    self.metrics.observe("llm.output_tokens", response.usage.get("output_tokens", 0))

                # Store assistant response
                self.messages.append(
                    self.llm.format_assistant_message(response)
                )

                # End turn — model wants to stop
                if response.is_done:
                    for text in response.text_blocks:
                        print(f"\nAgent: {text}")
                    return

                # Print thinking
                for text in response.text_blocks:
                    print(f"\n[THINKING]: {text}")

                # No tool calls — done
                if not response.has_tool_calls:
                    return

                # Process tool calls
                tool_results = []

                for call in response.tool_calls:
                    tool_name = call.name
                    reason = call.get_reason()

                    if self.session.is_tool_used(tool_name):
                        tool_results.append(
                            self.llm.format_tool_result(
                                call.id,
                                f"ERROR: '{tool_name}' already used.",
                                is_error=True,
                            )
                        )
                        continue

                    server = self.executor._servers.get_server_for_tool(tool_name)
                    print(f"\n{'─'*50}")
                    print(f"  [{self.session.scan_label}] Iteration: {self.session.iteration}")
                    print(f"  Tool    : {tool_name}")
                    print(f"  Server  : {server}")
                    print(f"  Reason  : {reason}")
                    print(f"{'─'*50}\n")

                    result = await self.executor.execute(
                        tool_name, reason, self.session,
                    )

                    if result.stdout:
                        print(f"--- {tool_name} stdout ---")
                        print(result.stdout)
                        print(f"--- end ---\n")

                    tool_results.append(
                        self.llm.format_tool_result(
                            call.id,
                            self.prompts.format_tool_result(result),
                            is_error=not result.success,
                        )
                    )

                # Feed results back
                continuation = self.prompts.build_continuation_context(
                    self.session,
                )
                self.messages.append(
                    self.llm.format_tool_results_message(
                        tool_results, continuation,
                    )
                )

    # ── Print Helpers ─────────────────────────────────
    def _print_banner(self) -> None:
        env = self.session.environment
        display = env.get_display_fields()

        print(f"\n{'='*60}")
        print(f"  DAST Agent — Session {self.session.id[:8]}")
        print(f"{'='*60}")
        print(f"  Label        : {self.session.scan_label}")
        print(f"  LLM          : {self.llm.provider_name}/{self.llm.model_name}")
        print(f"  Surface Type : {self.session.surface_type}")
        print(f"  Target       : {env.get_target()}")

        if env.initial.method:
            print(f"  Method       : {env.initial.method}")
        if env.initial.params:
            print(f"  Params       : {env.initial.params}")
        if display:
            print(f"  Surface      : {display}")

        print(f"  Tools        : {self.registry.get_tool_names()}")
        print(f"{'='*60}")
        print(f"\n  Type instructions. 'quit' to exit.\n")

    def _print_report(self) -> None:
        report = self.session.to_report()
        findings = report["findings"]

        if not self.session.tool_history:
            print(f"\n  [{self.session.scan_label}] No tools were used.\n")
            return

        print(f"\n{'='*60}")
        print(f"  SCAN REPORT — {self.session.scan_label}")
        print(f"{'='*60}")
        print(f"  LLM        : {self.llm.provider_name}/{self.llm.model_name}")
        print(f"  Target     : {report['target']}")
        print(f"  Iterations : {report['iterations']}")
        print(f"  Tools      : {report['tools_used']}")
        print(f"  Findings   : {len(findings)}")

        if findings:
            for f in findings:
                print(f"    [{f['severity'].upper()}] {f['title']}")
                if f.get("payload"):
                    print(f"      payload: {f['payload'][:100]}")

        print(f"  Debug Dir  : {report['debug_dir']}")
        print(f"{'='*60}")

        report_path = self.session.run_dir / "report.json"
        with open(report_path, "w") as fp:
            json.dump(report, fp, indent=2, default=str)
        print(f"  Report saved: {report_path}")

        self.metrics.save(self.session.run_dir / "metrics.json")