"""Python environment and Wireshark tool path detection."""

from __future__ import annotations

import ntpath
import os
import posixpath
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import types

from ..toolchain import (
    WIRESHARK_TOOL_ENV_VARS,
    find_wireshark_tool_path,
    iter_wireshark_search_dirs,
    join_platform_path,
)


def _same_path(a: str, b: str) -> bool:
    """Compare paths after resolving symlinks and host case rules."""
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _venv_python_path(venv: str) -> str:
    """Return the expected interpreter path inside a virtual environment."""
    if sys.platform == "win32":
        return os.path.join(venv, "Scripts", "python.exe")
    return os.path.join(venv, "bin", "python3")


def _pythonpath_hosts_package(pythonpath: str) -> bool:
    """Return True if PYTHONPATH resolves wireshark_mcp outside the active prefix."""
    try:
        import wireshark_mcp
    except Exception:
        return False
    pkg_file = getattr(wireshark_mcp, "__file__", None)
    if not pkg_file:
        return False
    resolved_pkg = Path(os.path.realpath(pkg_file))
    if resolved_pkg.is_relative_to(Path(os.path.realpath(sys.prefix))):
        return False
    for raw_entry in pythonpath.split(os.pathsep):
        if raw_entry and resolved_pkg.is_relative_to(Path(os.path.realpath(raw_entry))):
            return True
    return False


def _get_python_executable() -> str:
    """Resolve the actual Python executable path."""
    # Directly invoking a venv script does not set VIRTUAL_ENV. Its sys.path
    # still includes the base interpreter's stdlib zip: choosing that zip's
    # interpreter loses the environment containing wireshark-mcp.
    if sys.prefix != sys.base_prefix and os.path.isfile(sys.executable):
        return sys.executable
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        python = _venv_python_path(venv)
        if os.path.exists(python):
            return python

    for path in sys.path:
        split = path.replace("/", os.sep).split(os.sep)
        if split and split[-1].endswith(".zip"):
            parent = os.path.dirname(path)
            if sys.platform == "win32":
                candidate = os.path.join(parent, "python.exe")
            else:
                candidate = os.path.abspath(os.path.join(parent, "..", "bin", "python3"))
            if os.path.exists(candidate):
                return candidate

    return sys.executable


def _collect_python_env() -> dict[str, str]:
    """Collect Python-related environment variables scoped to the resolved interpreter."""
    env: dict[str, str] = {}
    in_isolated_venv = sys.prefix != sys.base_prefix and os.path.isfile(sys.executable)
    venv = os.environ.get("VIRTUAL_ENV", "")
    venv_selected = bool(not in_isolated_venv and venv and os.path.exists(_venv_python_path(venv)))

    if venv and (_same_path(venv, sys.prefix) if in_isolated_venv else (venv_selected or _same_path(venv, sys.prefix))):
        env["VIRTUAL_ENV"] = venv

    pythonhome = os.environ.get("PYTHONHOME")
    if pythonhome and not in_isolated_venv and not venv_selected and _same_path(pythonhome, sys.base_prefix):
        env["PYTHONHOME"] = pythonhome

    pythonpath = os.environ.get("PYTHONPATH")
    if pythonpath and _pythonpath_hosts_package(pythonpath):
        env["PYTHONPATH"] = pythonpath

    if not in_isolated_venv and not venv_selected:
        for var in ("PYTHONPLATLIBDIR", "PYTHONUSERBASE"):
            value = os.environ.get(var)
            if value:
                env[var] = value

    for var in ("PYTHONSAFEPATH", "PYTHONPYCACHEPREFIX", "PYTHONNOUSERSITE"):
        value = os.environ.get(var)
        if value:
            env[var] = value
    return env


def _collect_runtime_env() -> dict[str, str]:
    """Collect runtime env vars needed by GUI MCP clients."""
    env = _collect_python_env()

    for var in ("PATH",):
        value = os.environ.get(var)
        if value:
            env[var] = value

    if sys.platform == "win32":
        for var in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            value = os.environ.get(var)
            if value:
                env[var] = value

    for env_var, tool_path in _detect_wireshark_tool_paths().items():
        if tool_path:
            env[env_var] = tool_path

    return env


def _get_path_module(platform: str | None = None) -> types.ModuleType:
    """Return the path module matching the target platform."""
    if (platform or sys.platform) == "win32":
        return ntpath
    return posixpath


def _join_path(*parts: str, platform: str | None = None) -> str:
    """Join paths using separators for the target platform."""
    return join_platform_path(*parts, platform=platform or sys.platform)


def _get_linux_config_home(home: str | None = None) -> str:
    """Return the XDG config home on Linux."""
    return os.environ.get("XDG_CONFIG_HOME") or _join_path(home or os.path.expanduser("~"), ".config")


def _iter_wireshark_search_dirs() -> list[str]:
    """Return common install directories for Wireshark CLI tools."""
    return iter_wireshark_search_dirs(platform=sys.platform, home=os.path.expanduser("~"), env=os.environ)


def _find_wireshark_tool_path(tool_name: str) -> str | None:
    """Find a Wireshark CLI tool using env overrides, PATH, and common install locations."""
    return find_wireshark_tool_path(tool_name, platform=sys.platform, home=os.path.expanduser("~"), env=os.environ)


def _detect_wireshark_tool_paths() -> dict[str, str | None]:
    """Resolve absolute paths for Wireshark CLI tools."""
    return {env_var: _find_wireshark_tool_path(tool_name) for tool_name, env_var in WIRESHARK_TOOL_ENV_VARS.items()}
