## registry.py
#
# The hybrid tool-optional engine described in reconnaissance/tools.md section 1:
# ToolRegistry decides, per technique, whether to use an installed external tool or fall
# back to the technique's own Python implementation. Nothing else in this module should
# call shutil.which()/subprocess directly for a recon tool — go through here so the
# httpx-collision guard (tools.md section 2) is applied consistently everywhere.

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .._config import HTTPX_PD_BIN, RECON_HTTP_TIMEOUT, log
from .catalog import TECHNIQUE_TOOLS, TOOLS

# Substrings that appear in ProjectDiscovery httpx's own help/banner output but never in
# the Python httpx library CLI's banner ("HTTPX \U0001f98b — A next generation HTTP
# client."). Used to disambiguate a bare `httpx` found on PATH — see tools.md section 2.
_PD_HTTPX_BANNER_MARKERS = ("projectdiscovery", "multi-purpose http", "-silent", "-json")


@dataclass
class ToolRunResult:
    tool: str
    ok: bool
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    parsed: Any = None
    error: str = ""


class ToolRegistry:
    """Resolves and (optionally) executes external recon tools, with a Python-fallback
    contract: `choose(technique)` always returns a usable tool key or None (meaning
    "use the technique's own Python fallback"), it never raises just because a tool is
    missing."""

    def __init__(self) -> None:
        self._availability_cache: Dict[str, bool] = {}
        self._path_cache: Dict[str, Optional[str]] = {}

    # ── availability ────────────────────────────────────────────────────────────
    def resolve_path(self, tool_key: str) -> Optional[str]:
        if tool_key in self._path_cache:
            return self._path_cache[tool_key]
        spec = TOOLS.get(tool_key)
        if not spec:
            self._path_cache[tool_key] = None
            return None

        # "api" tools have no binary — they're called directly via requests by the
        # technique module itself (see exposure_search.py). There's no real "path";
        # is_available() below decides availability from env_keys instead, so this
        # just needs to return a truthy sentinel when the keys are set (never None,
        # which choose()/is_available() would read as "not available").
        if spec.get("type") == "api":
            path = tool_key if self._api_env_keys_set(spec) else None
            self._path_cache[tool_key] = path
            return path

        path = None
        if spec.get("pd_httpx"):
            path = self._resolve_pd_httpx()
        else:
            for bin_name in spec.get("bin_names", []):
                found = shutil.which(bin_name)
                if found:
                    path = found
                    break
        self._path_cache[tool_key] = path
        return path

    @staticmethod
    def _api_env_keys_set(spec) -> bool:
        env_keys = spec.get("env_keys", [])
        return bool(env_keys) and all(os.getenv(k) for k in env_keys)

    def _resolve_pd_httpx(self) -> Optional[str]:
        """The collision-safe resolution described in tools.md section 2."""
        if HTTPX_PD_BIN and os.path.isfile(HTTPX_PD_BIN) and os.access(HTTPX_PD_BIN, os.X_OK):
            return HTTPX_PD_BIN

        go_bin = os.path.expanduser("~/go/bin/httpx")
        if os.path.isfile(go_bin) and os.access(go_bin, os.X_OK):
            return go_bin

        found = shutil.which("httpx")
        if not found:
            return None
        # A bare `httpx` was found on PATH — it might be the python-httpx library's CLI
        # (as it is by default on this project's dev machine). Only trust it as the PD
        # prober if its own help output looks like PD's, never assume by name alone.
        try:
            proc = subprocess.run(
                [found, "-h"], capture_output=True, text=True, timeout=5
            )
            banner = (proc.stdout + proc.stderr).lower()
            if any(marker in banner for marker in _PD_HTTPX_BANNER_MARKERS):
                return found
        except Exception:
            pass
        return None

    def is_available(self, tool_key: str) -> bool:
        if tool_key not in self._availability_cache:
            self._availability_cache[tool_key] = self.resolve_path(tool_key) is not None
        return self._availability_cache[tool_key]

    def choose(self, technique: str) -> Optional[str]:
        """Return the best available tool key for a technique, or None to signal
        'use the Python fallback'. Never raises."""
        prefs = TECHNIQUE_TOOLS.get(technique, {})
        candidates: List[str] = []
        if prefs.get("primary"):
            candidates.append(prefs["primary"])
        candidates.extend(prefs.get("alternatives", []))
        for tool_key in candidates:
            if self.is_available(tool_key):
                return tool_key
        return None

    # ── execution ───────────────────────────────────────────────────────────────
    def run(
        self,
        tool_key: str,
        args: List[str],
        timeout: Optional[float] = None,
        parse: str = "raw",
        input_text: Optional[str] = None,
    ) -> ToolRunResult:
        spec = TOOLS.get(tool_key, {})
        if spec.get("type") == "api":
            # "api" tools have no subprocess to run — there's no binary, just a
            # REST endpoint. The technique module (e.g. exposure_search.py) calls
            # requests.get(...) itself and only uses is_available()/choose() to
            # decide whether to try; run() is a programming-error guard here.
            return ToolRunResult(tool=tool_key, ok=False, error=f"'{tool_key}' is an API tool — call it directly via requests, not registry.run()")

        path = self.resolve_path(tool_key)
        if not path:
            return ToolRunResult(tool=tool_key, ok=False, error=f"'{tool_key}' not available")
        timeout = timeout or RECON_HTTP_TIMEOUT * 6
        try:
            proc = subprocess.run(
                [path] + args, capture_output=True, text=True, timeout=timeout,
                input=input_text,
            )
            result = ToolRunResult(
                tool=tool_key, ok=proc.returncode == 0,
                returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
            )
        except subprocess.TimeoutExpired:
            return ToolRunResult(tool=tool_key, ok=False, error=f"'{tool_key}' timed out after {timeout}s")
        except Exception as e:
            return ToolRunResult(tool=tool_key, ok=False, error=str(e))

        if parse == "lines":
            result.parsed = [ln for ln in result.stdout.splitlines() if ln.strip()]
        elif parse == "json":
            try:
                result.parsed = json.loads(result.stdout)
            except Exception:
                # Some tools (nuclei, ffuf -json) emit JSON-lines, not one JSON blob.
                lines = []
                for ln in result.stdout.splitlines():
                    ln = ln.strip()
                    if not ln:
                        continue
                    try:
                        lines.append(json.loads(ln))
                    except Exception:
                        continue
                result.parsed = lines
        return result

    # ── temp-file output helper ────────────────────────────────────────────────────
    # Some installed tool builds (e.g. this box's ffuf 2.1.0-dev) don't support "-" as
    # a stdout alias for -o and instead create a literal file named "-" in the cwd —
    # confirmed by testing directly against this env. Tools whose output format is
    # only reliable via a real file should use this helper instead of relying on
    # captured stdout.
    def temp_output_path(self, suffix: str = ".json") -> str:
        fd, path = tempfile.mkstemp(suffix=suffix, prefix="recon_")
        os.close(fd)
        os.remove(path)  # let the tool create it fresh; some tools refuse to overwrite
        return path

    def read_and_cleanup_json(self, path: str) -> Any:
        parsed: Any = None
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    parsed = json.load(f)
            except Exception:
                parsed = None
            finally:
                try:
                    os.remove(path)
                except OSError:
                    pass
        return parsed

    def describe(self) -> Dict[str, Any]:
        """Availability snapshot for logging/diagnostics."""
        return {key: self.is_available(key) for key in TOOLS}


_default_registry: Optional[ToolRegistry] = None


def get_registry() -> ToolRegistry:
    global _default_registry
    if _default_registry is None:
        _default_registry = ToolRegistry()
    return _default_registry
