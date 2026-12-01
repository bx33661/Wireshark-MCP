"""Shared Wireshark suite tool metadata, discovery, and capability helpers."""

from __future__ import annotations

import logging
import ntpath
import os
import posixpath
import shutil
import sys
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = logging.getLogger("wireshark_mcp")

ToolRequirement = Literal["required", "recommended", "optional"]

WIRESHARK_TOOL_ENV_VARS: dict[str, str] = {
    "tshark": "WIRESHARK_MCP_TSHARK_PATH",
    "capinfos": "WIRESHARK_MCP_CAPINFOS_PATH",
    "mergecap": "WIRESHARK_MCP_MERGECAP_PATH",
    "editcap": "WIRESHARK_MCP_EDITCAP_PATH",
    "dumpcap": "WIRESHARK_MCP_DUMPCAP_PATH",
    "text2pcap": "WIRESHARK_MCP_TEXT2PCAP_PATH",
}

WIRESHARK_TOOL_REQUIREMENTS: dict[str, ToolRequirement] = {
    "tshark": "required",
    "capinfos": "recommended",
    "mergecap": "recommended",
    "editcap": "optional",
    "dumpcap": "optional",
    "text2pcap": "optional",
}

WIRESHARK_TOOL_PURPOSES: dict[str, str] = {
    "tshark": "Core packet analysis and protocol dissection",
    "capinfos": "Capture-file metadata and summary statistics",
    "mergecap": "Capture-file merging",
    "editcap": "Capture trimming, splitting, time shifting, and deduplication",
    "dumpcap": "Preferred backend for live capture",
    "text2pcap": "Import ASCII/hex dumps into capture files",
}

WIRESHARK_CAPTURE_BACKEND_ORDER = ("dumpcap", "tshark")
# Set to "tshark" to capture with tshark even when dumpcap is installed.
# dumpcap does not load extcap plugins (USBPcap, sshdump, etwdump and others).
WIRESHARK_CAPTURE_BACKEND_ENV = "WIRESHARK_MCP_CAPTURE_BACKEND"


def join_platform_path(*parts: str, platform: str | None = None) -> str:
    """Join path segments using separators for the target platform."""
    path_mod = ntpath if (platform or sys.platform) == "win32" else posixpath
    return str(path_mod.normpath(path_mod.join(*parts)))


def is_executable_file(path: str | None, *, platform: str | None = None) -> bool:
    """Return True when path names an existing executable regular file."""
    if not path or not os.path.isfile(path):
        return False
    if (platform or sys.platform) == "win32":
        # os.access(..., os.X_OK) is a no-op on Windows; extension/execution is checked on launch.
        return True
    return os.access(path, os.X_OK)


def iter_wireshark_search_dirs(
    *,
    platform: str | None = None,
    home: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return common install directories for Wireshark CLI tools."""
    plat = platform or sys.platform
    resolved_home = home or os.path.expanduser("~")
    environ = os.environ if env is None else env

    if plat == "win32":
        local_appdata = environ.get("LOCALAPPDATA") or join_platform_path(
            resolved_home, "AppData", "Local", platform="win32"
        )
        roots = [
            environ.get("PROGRAMFILES") or r"C:\Program Files",
            environ.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)",
            join_platform_path(local_appdata, "Programs", platform="win32"),
        ]
        dirs: list[str] = []
        seen: set[str] = set()
        for root in roots:
            if not root:
                continue
            candidate = join_platform_path(root, "Wireshark", platform="win32")
            normalized = ntpath.normcase(ntpath.normpath(candidate))
            if normalized not in seen:
                seen.add(normalized)
                dirs.append(candidate)
        return dirs

    if plat == "darwin":
        return [
            "/Applications/Wireshark.app/Contents/MacOS",
            "/Applications/Wireshark.app/Contents/Helpers",
            join_platform_path(resolved_home, "Applications", "Wireshark.app", "Contents", "MacOS", platform="darwin"),
            join_platform_path(
                resolved_home, "Applications", "Wireshark.app", "Contents", "Helpers", platform="darwin"
            ),
            "/opt/homebrew/bin",
            "/usr/local/bin",
        ]

    return [
        "/usr/bin",
        "/usr/local/bin",
        join_platform_path(resolved_home, ".local", "bin", platform=plat),
        "/snap/bin",
        "/home/linuxbrew/.linuxbrew/bin",
        join_platform_path(resolved_home, ".linuxbrew", "bin", platform=plat),
    ]


def find_wireshark_tool_path(
    tool_name: str,
    *,
    platform: str | None = None,
    home: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Find an executable Wireshark CLI tool using env overrides, PATH, and standard directories."""
    plat = platform or sys.platform
    environ = os.environ if env is None else env
    path_mod = ntpath if plat == "win32" else posixpath
    env_var = WIRESHARK_TOOL_ENV_VARS[tool_name]
    candidates: list[str] = []

    env_value = environ.get(env_var)
    if env_value:
        candidates.append(env_value)
        if not path_mod.dirname(env_value):
            try:
                resolved_override = shutil.which(env_value, path=environ.get("PATH"))
            except AttributeError:
                resolved_override = None
            if resolved_override:
                candidates.append(resolved_override)

    try:
        resolved = shutil.which(tool_name, path=environ.get("PATH"))
    except AttributeError:
        resolved = None
    if resolved:
        candidates.append(resolved)

    executable_name = f"{tool_name}.exe" if plat == "win32" else tool_name
    for directory in iter_wireshark_search_dirs(platform=plat, home=home, env=environ):
        candidates.append(join_platform_path(directory, executable_name, platform=plat))

    seen: set[str] = set()
    for candidate in candidates:
        normalized = path_mod.normcase(path_mod.normpath(candidate))
        if normalized in seen:
            continue
        seen.add(normalized)
        if is_executable_file(candidate, platform=plat):
            return candidate

    return None


def capture_backend_forced_to_tshark() -> bool:
    """Return True when the user asked for tshark as the live capture backend."""
    raw = os.environ.get(WIRESHARK_CAPTURE_BACKEND_ENV, "").strip()
    if not raw:
        return False
    normalized = raw.lower()
    if normalized == "tshark":
        return True
    if normalized != "dumpcap":
        logger.warning(
            "Ignoring unrecognized %s=%r; expected 'tshark' or 'dumpcap'", WIRESHARK_CAPTURE_BACKEND_ENV, raw
        )
    return False


def select_capture_backend(available_tools: Mapping[str, bool]) -> str:
    """Pick the preferred available capture backend."""
    if capture_backend_forced_to_tshark():
        return "tshark"
    for tool_name in WIRESHARK_CAPTURE_BACKEND_ORDER:
        if available_tools.get(tool_name, False):
            return tool_name
    return "tshark"


WIRESHARK_TOOL_ORDER = tuple(WIRESHARK_TOOL_ENV_VARS.keys())
