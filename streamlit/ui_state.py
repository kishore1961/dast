## ui_state.py

"""Centralized Streamlit session-state reset helpers."""

from __future__ import annotations

from typing import Any


def _set(state: Any, **updates: Any) -> None:
    for key, value in updates.items():
        state[key] = value


def reset_attack_memory_state(state: Any) -> None:
    _set(
        state,
        current_attack_run="",
        current_attack_file="",
        current_attack_scope="linked",
        current_attack_group="all",
        attack_search_query="",
        current_attack_page=0,
        current_memory_run="",
        current_memory_job="",
        current_memory_iteration="",
        current_memory_panel="overview",
    )


def prepare_cached_reports_state(state: Any, domain: str) -> None:
    _set(
        state,
        current_domain=domain,
        show_reports=True,
        using_cached_reports=True,
        scan_started=True,
        current_report_view="agent",
    )
    reset_attack_memory_state(state)


def prepare_fresh_scan_state(state: Any, target_url: str, domain: str) -> None:
    _set(
        state,
        scan_results=None,
        chat_open=False,
        is_thinking=False,
        pending_message=None,
        chat_initialized=False,
        chat_history=[],
        agent_logs=[],
        bot_logs=[],
        final_logs=[],
        application_logs=[],
        target_url=target_url,
        current_domain=domain,
        current_log_view="agent",
        current_report_view="agent",
        show_reports=False,
        scan_started=True,
        using_cached_reports=False,
    )
    if "chat_handler" in state:
        state.chat_handler.reset()
    reset_attack_memory_state(state)


def prepare_clear_state(state: Any) -> None:
    _set(
        state,
        agent_logs=[],
        bot_logs=[],
        final_logs=[],
        application_logs=[],
        scan_results=None,
        chat_history=[],
        target_url="",
        chat_initialized=False,
        current_domain="",
        current_log_view="agent",
        current_report_view="agent",
        chat_open=False,
        show_reports=False,
        scan_started=False,
        using_cached_reports=False,
        is_thinking=False,
        pending_message=None,
    )
    if "chat_handler" in state:
        state.chat_handler.reset()
    reset_attack_memory_state(state)


def prepare_rescan_state(state: Any) -> None:
    _set(
        state,
        scan_results=None,
        chat_open=False,
        chat_initialized=False,
        is_thinking=False,
        pending_message=None,
        chat_history=[],
    )
    reset_attack_memory_state(state)

