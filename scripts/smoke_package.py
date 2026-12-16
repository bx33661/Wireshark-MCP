#!/usr/bin/env python3
"""End-to-end smoke check for an installed wireshark-mcp wheel outside the git checkout."""

from __future__ import annotations

import asyncio
import importlib.resources as importlib_resources
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client


def _resolve_cli() -> str:
    cli = shutil.which("wireshark-mcp")
    if cli is None:
        raise RuntimeError("wireshark-mcp console script not found on PATH")
    return cli


async def _stdio_handshake(cli: str, isolated_cwd: str) -> int:
    params = StdioServerParameters(
        command=cli,
        args=["serve", "--profile", "analysis"],
        cwd=isolated_cwd,
    )
    async with Client(stdio_client(params), read_timeout_seconds=30.0) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools.tools}
        required = {"wireshark_open_file", "wireshark_aggregate", "wireshark_extract_fields"}
        missing = required - names
        if missing:
            raise AssertionError(f"Packaged server missing expected tools: {sorted(missing)}")
        forbidden = {"wireshark_capture", "wireshark_merge_pcaps", "wireshark_export_objects"}
        leaked = forbidden & names
        if leaked:
            raise AssertionError(f"Packaged analysis profile exposed write/capture tools: {sorted(leaked)}")
        return len(names)


def main() -> int:
    import wireshark_mcp

    repo_root = Path(__file__).resolve().parents[1]
    installed_init = Path(wireshark_mcp.__file__).resolve()
    if installed_init.is_relative_to((repo_root / "src").resolve()):
        raise AssertionError(f"Expected installed wheel, but imported from source tree: {installed_init}")

    rules_ref = importlib_resources.files("wireshark_mcp") / "data" / "yara" / "basic_rules.yar"
    if not rules_ref.is_file() or "Webshell_PHP" not in rules_ref.read_text(encoding="utf-8"):
        raise AssertionError("Bundled data/yara/basic_rules.yar missing or unreadable in installed wheel")

    cli = _resolve_cli()
    with tempfile.TemporaryDirectory(prefix="wireshark-pkg-smoke-") as isolated:
        for cmd in (
            [cli, "--version"],
            [sys.executable, "-m", "wireshark_mcp.server", "--version"],
            [cli, "config"],
            [cli, "doctor"],
            [cli, "doctor", "--format", "json"],
            [cli, "clients"],
            [cli, "clients", "--format", "json"],
            [cli, "--config"],
        ):
            subprocess.run(cmd, cwd=isolated, check=True)

        tool_count = asyncio.run(_stdio_handshake(cli, isolated))
        print(
            f"Packaged wheel + stdio MCP smoke passed from {isolated}: {tool_count} analysis tools ({installed_init})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
