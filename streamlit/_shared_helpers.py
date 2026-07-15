"""Shared helpers for the Streamlit UI views.

Extracted from attacks_view.py and memory_story_view.py, which previously
each defined identical copies of _base_path()/_parallel_dir()/_run_sort_key()
independently — kept as bare (non-package) imports here since every other
module in this directory imports its siblings the same way (Streamlit runs
this directory as a script root, adding it to sys.path).
"""
from __future__ import annotations

from pathlib import Path


def _base_path() -> Path:
    return Path(__file__).resolve().parent.parent


def _parallel_dir(domain: str) -> Path:
    return _base_path() / "Output" / domain / "parallel"


def _run_sort_key(run_name: str) -> tuple[int, str]:
    # Run folder names are expected like: 20260327_132245_endpoint
    prefix = "_".join(run_name.split("_", 2)[:2])
    if len(prefix) == 15 and prefix[8] == "_":
        return (0, prefix)
    return (1, run_name)
