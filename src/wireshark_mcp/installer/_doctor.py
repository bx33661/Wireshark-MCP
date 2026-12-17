"""Doctor diagnostics — health-check for Python, Wireshark tools, and client configs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import sys
from typing import Any, cast

from ..toolchain import (
    WIRESHARK_TOOL_ENV_VARS,
    WIRESHARK_TOOL_ORDER,
    WIRESHARK_TOOL_PURPOSES,
    WIRESHARK_TOOL_REQUIREMENTS,
    is_executable_file,
    select_capture_backend,
)
from ._detection import _detect_wireshark_tool_paths, _get_python_executable
from ._writer import _build_client_targets_payload, _print_rows, _print_title


def _windows_npcap_warning(tool_path: str | None) -> str | None:
    """Warn when a Windows capture tool cannot load Npcap.

    Missing ``wpcap.dll`` makes ``dumpcap -D`` exit before it prints any interface.
    The check is skipped when the tool path is not a real file, so diagnostics for
    configured-but-absent paths stay free of a subprocess.
    """
    if sys.platform != "win32" or not tool_path or not os.path.isfile(tool_path):
        return None
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "stdin": subprocess.DEVNULL,
        "timeout": 5,
    }
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if creationflags:
        kwargs["creationflags"] = creationflags
    try:
        completed = subprocess.run([tool_path, "-D"], **kwargs)  # nosec B603
    except (OSError, subprocess.TimeoutExpired):
        return None
    details = f"{completed.stderr or ''}\n{completed.stdout or ''}".lower()
    if completed.returncode != 0 and "wpcap.dll" in details:
        return (
            "Npcap (wpcap.dll) is not installed, so local network interfaces cannot be captured. "
            "Extcap interfaces can still be listed."
        )
    return None


def _build_doctor_payload(selected_clients: list[str] | None = None) -> dict[str, Any]:
    """Build a machine-readable payload for doctor diagnostics."""
    detected_tools = _detect_wireshark_tool_paths()
    tools: dict[str, dict[str, Any]] = {}
    for tool_name in WIRESHARK_TOOL_ORDER:
        env_var = WIRESHARK_TOOL_ENV_VARS[tool_name]
        tool_path = detected_tools.get(env_var)
        tools[tool_name] = {
            "available": bool(tool_path),
            "path": tool_path,
            "requirement": WIRESHARK_TOOL_REQUIREMENTS[tool_name],
            "purpose": WIRESHARK_TOOL_PURPOSES[tool_name],
        }

    warnings: list[str] = []
    for _tool_name, env_var in WIRESHARK_TOOL_ENV_VARS.items():
        raw_env = os.environ.get(env_var)
        if raw_env and not is_executable_file(raw_env) and shutil.which(raw_env) is None:
            warnings.append(f"{env_var}={raw_env!r} is missing or not executable.")

    capture_backend: str | None = None
    if not detected_tools["WIRESHARK_MCP_TSHARK_PATH"]:
        warnings.append(
            "tshark was not found. Install Wireshark CLI tools or set WIRESHARK_MCP_TSHARK_PATH before starting the MCP server."
        )
    else:
        capture_backend = select_capture_backend(
            {
                "dumpcap": bool(detected_tools.get("WIRESHARK_MCP_DUMPCAP_PATH")),
                "tshark": bool(detected_tools.get("WIRESHARK_MCP_TSHARK_PATH")),
            }
        )
        driver_path = detected_tools.get("WIRESHARK_MCP_DUMPCAP_PATH") or detected_tools.get(
            "WIRESHARK_MCP_TSHARK_PATH"
        )
        npcap_warning = _windows_npcap_warning(driver_path)
        if npcap_warning:
            warnings.append(npcap_warning)

    client_payload = _build_client_targets_payload(selected_clients)
    return {
        "python_executable": _get_python_executable(),
        "wireshark_tools": tools,
        "capture_backend": capture_backend,
        "warnings": warnings,
        "clients": client_payload["clients"],
        "client_summary": client_payload["summary"],
    }


def print_install_doctor(*, selected_clients: list[str] | None = None, output_format: str = "text") -> None:
    """Print install diagnostics for Python, Wireshark tools, and client configs."""
    payload = _build_doctor_payload(selected_clients)
    if output_format == "json":
        print(json.dumps(payload, indent=2))
        return

    _print_title("Wireshark MCP doctor")
    print(f"Python executable : {payload['python_executable']}")
    print()
    print("Wireshark suite tools")
    print("---------------------")

    tools = cast("dict[str, dict[str, Any]]", payload["wireshark_tools"])
    for requirement in ("required", "recommended", "optional"):
        print(f"{requirement.title()}:")
        for tool_name in WIRESHARK_TOOL_ORDER:
            if WIRESHARK_TOOL_REQUIREMENTS[tool_name] != requirement:
                continue
            tool_path = cast("str | None", tools[tool_name]["path"])
            marker = "[OK]" if tool_path else "[MISS]"
            print(f"  {marker:<6} {tool_name:<10} {tool_path or 'not found'}")

    print()
    warnings = cast("list[str]", payload["warnings"])
    for warning in warnings:
        print(f"[WARN] {warning}")

    capture_backend = cast("str | None", payload["capture_backend"])
    if capture_backend is not None:
        print(f"Preferred capture backend : {capture_backend}")
        if capture_backend == "dumpcap":
            print(
                "Note: dumpcap excludes extcap interfaces (USBPcap, sshdump, etwdump); "
                "set WIRESHARK_MCP_CAPTURE_BACKEND=tshark to include them."
            )

    print()
    print("MCP client targets")
    print("------------------")
    client_rows = cast("list[dict[str, str]]", payload["clients"])
    _print_rows(client_rows)

    summary = [f"{count} {status}" for status, count in cast("dict[str, int]", payload["client_summary"]).items()]
    if summary:
        print()
        print("Summary: " + ", ".join(summary))
