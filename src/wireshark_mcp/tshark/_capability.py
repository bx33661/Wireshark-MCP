"""Capability discovery and tool resolution mixin."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import shutil

# Subprocess execution is restricted to resolved Wireshark binaries and never uses a shell.
import subprocess  # nosec B404
import sys
from typing import Any

from ..toolchain import (
    WIRESHARK_CAPTURE_BACKEND_ORDER,
    WIRESHARK_TOOL_ORDER,
    WIRESHARK_TOOL_PURPOSES,
    WIRESHARK_TOOL_REQUIREMENTS,
    find_wireshark_tool_path,
    is_executable_file,
    select_capture_backend,
)

logger = logging.getLogger("wireshark_mcp")

# Git builds print `TShark (Wireshark) 4.6.10 (Git commit eac916f07299).`.
# The last token is the commit, not the release. Banner lines are matched so a
# later library version (GLib 2.90.1) cannot win.
_BANNER_RE = re.compile(r"\b(?:Wireshark|TShark|Capinfos|Mergecap|Editcap|Dumpcap|Text2pcap)\b", re.IGNORECASE)
_VERSION_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


def parse_suite_version(stdout: str) -> str:
    """Return the release on a suite tool's `-v` banner, or ``unknown``."""
    lines = stdout.splitlines() or [stdout]
    banner_lines = [line for line in lines if _BANNER_RE.search(line)]
    for line in banner_lines or lines:
        match = _VERSION_RE.search(line)
        if match:
            return match.group(1)
    return "unknown"


class CapabilityMixin:
    """Tool path resolution, availability checks, and capability reporting."""

    _tool_paths: dict[str, str | None]
    _TOOL_ENV_VARS: dict[str, str]

    def _resolve_tool_path(self, tool_name: str, preferred: str | None = None) -> str | None:
        """Resolve a suite tool using env overrides, PATH, or standard install paths."""
        env_override = os.environ.get(self._TOOL_ENV_VARS[tool_name])
        if env_override:
            return env_override

        if preferred and preferred != tool_name:
            return shutil.which(preferred) or preferred

        return find_wireshark_tool_path(tool_name) or preferred

    @staticmethod
    def _tool_is_available(tool_path: str | None) -> bool:
        """Return True when a binary path or command is executable."""
        if not tool_path:
            return False
        if os.path.dirname(tool_path):
            return is_executable_file(tool_path)
        return is_executable_file(tool_path) or shutil.which(tool_path) is not None

    def _select_capture_backend(self) -> str:
        """Pick the best available capture backend without making optional tools mandatory."""
        return select_capture_backend(
            {
                tool_name: self._tool_is_available(self._tool_paths.get(tool_name))
                for tool_name in WIRESHARK_CAPTURE_BACKEND_ORDER
            }
        )

    def _select_capture_backend_path(self) -> str:
        """Return the resolved executable for the preferred capture backend."""
        return self._get_checked_tool_path(self._select_capture_backend())

    def _capability_snapshot(self) -> dict[str, Any]:
        """Return the current suite capability map without version probing."""
        capabilities: dict[str, Any] = {}
        for tool_name in WIRESHARK_TOOL_ORDER:
            path = self._tool_paths.get(tool_name)
            capabilities[tool_name] = {
                "available": self._tool_is_available(path),
                "requirement": WIRESHARK_TOOL_REQUIREMENTS[tool_name],
                "purpose": WIRESHARK_TOOL_PURPOSES[tool_name],
            }

        capabilities["_meta"] = {
            "required": [name for name, level in WIRESHARK_TOOL_REQUIREMENTS.items() if level == "required"],
            "recommended": [name for name, level in WIRESHARK_TOOL_REQUIREMENTS.items() if level == "recommended"],
            "optional": [name for name, level in WIRESHARK_TOOL_REQUIREMENTS.items() if level == "optional"],
            "capture_backend": self._select_capture_backend(),
        }
        return capabilities

    def describe_capabilities(self) -> dict[str, Any]:
        """Public capability snapshot for resources and diagnostics."""
        return self._capability_snapshot()

    def _require_tool(self, tool_name: str) -> dict[str, Any]:
        """Return success or a ToolNotFound error payload for an optional suite tool."""
        tool_path = self._tool_paths.get(tool_name)
        if self._tool_is_available(tool_path):
            return {"success": True}
        return {
            "success": False,
            "error": {
                "type": "ToolNotFound",
                "message": f"{tool_name} tool not found",
                "details": {
                    "tool": tool_name,
                    "requirement": WIRESHARK_TOOL_REQUIREMENTS[tool_name],
                    "env_var": self._TOOL_ENV_VARS[tool_name],
                },
            },
        }

    def _get_checked_tool_path(self, tool_name: str) -> str:
        """Return a tool path after availability has already been validated."""
        tool_path = self._tool_paths.get(tool_name)
        if tool_path is None or not self._tool_is_available(tool_path):
            raise RuntimeError(f"{tool_name} tool not available")
        return tool_path

    async def check_capabilities(self) -> dict[str, Any]:
        """Check availability and version of all Wireshark suite tools."""

        async def get_version(tool_path: str | None) -> dict[str, Any]:
            if tool_path is None or not self._tool_is_available(tool_path):
                return {"available": False}
            try:
                process_kwargs: dict[str, Any] = {
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.PIPE,
                    "stdin": subprocess.DEVNULL,
                }
                if sys.platform == "win32":
                    create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    if create_no_window:
                        process_kwargs["creationflags"] = create_no_window
                proc = await asyncio.create_subprocess_exec(tool_path, "-v", **process_kwargs)
                try:
                    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                except asyncio.TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        await proc.wait()
                    return {"available": True, "version": "unknown"}
                except asyncio.CancelledError:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                    with contextlib.suppress(Exception):
                        await proc.wait()
                    raise
                version = parse_suite_version(stdout.decode("utf-8", errors="replace"))
                return {"available": True, "version": version}
            except Exception:
                return {"available": False}

        from .client import _get_baseline_stderr_lines

        capabilities = self._capability_snapshot()
        for tool_name in WIRESHARK_TOOL_ORDER:
            capabilities[tool_name].update(await get_version(self._tool_paths.get(tool_name)))

        tshark_path = self._tool_paths.get("tshark") or ""
        baseline_warnings = sorted(_get_baseline_stderr_lines(tshark_path))
        if baseline_warnings:
            capabilities["_meta"]["environment_warnings"] = baseline_warnings

        return {"success": True, "data": capabilities}
