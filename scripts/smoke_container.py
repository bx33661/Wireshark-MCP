#!/usr/bin/env python3
"""End-to-end smoke test for the published/built Wireshark MCP Docker image."""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "pcaps"
TARGET_FIXTURE = "dns_tunnel_candidate.pcap"


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _ensure_fixtures(fixtures_dir: Path) -> Path:
    target = fixtures_dir / TARGET_FIXTURE
    if not target.is_file():
        generator = REPO_ROOT / "tests" / "fixtures" / "generate_pcaps.py"
        if not generator.is_file():
            raise FileNotFoundError(f"Missing PCAP fixture {target} and generator {generator}")
        subprocess.run([sys.executable, str(generator)], cwd=REPO_ROOT, check=True)
    if not target.is_file():
        raise FileNotFoundError(f"Fixture generation did not create {target}")
    return target


def _parse_mcp_body(raw_body: str, content_type: str, expected_id: int | None = None) -> dict[str, Any]:
    text = raw_body.strip()
    if not text:
        return {}
    if "text/event-stream" in content_type.lower() or text.startswith(("event:", "data:")):
        parsed_events: list[dict[str, Any]] = []
        data_lines: list[str] = []
        for line in text.splitlines():
            if line == "":
                if data_lines:
                    payload = json.loads("\n".join(data_lines))
                    if isinstance(payload, dict):
                        parsed_events.append(payload)
                    data_lines = []
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if data_lines:
            payload = json.loads("\n".join(data_lines))
            if isinstance(payload, dict):
                parsed_events.append(payload)
        if expected_id is not None:
            for item in parsed_events:
                if item.get("id") == expected_id:
                    return item
        if parsed_events:
            return parsed_events[-1]
        raise ValueError(f"No JSON-RPC payload found in SSE response: {raw_body[:400]}")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in MCP response, got {type(data).__name__}")
    return data


def _post_mcp(
    url: str,
    payload: dict[str, Any],
    *,
    session_id: str | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["mcp-session-id"] = session_id

    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        raw_body = resp.read().decode("utf-8", errors="replace")

    expected_id = payload.get("id")
    parsed = _parse_mcp_body(
        raw_body,
        resp_headers.get("content-type", ""),
        expected_id=expected_id if isinstance(expected_id, int) else None,
    )
    return status, resp_headers, parsed


def _container_is_running(container_name: str) -> bool:
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def _extract_tool_text(response: dict[str, Any]) -> tuple[bool, str]:
    if "error" in response:
        raise AssertionError(f"JSON-RPC error from server: {response['error']}")
    result = response.get("result")
    if not isinstance(result, dict):
        raise AssertionError(f"Missing result dict in response: {response}")
    is_error = bool(result.get("isError", False))
    content = result.get("content") or []
    texts = [item.get("text", "") for item in content if isinstance(item, dict) and item.get("type") == "text"]
    return is_error, "\n".join(texts)


def run_smoke(*, image: str, platform: str | None, fixtures_dir: Path, timeout: float) -> None:
    _ensure_fixtures(fixtures_dir)
    port = _pick_free_port()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    container_name = f"wireshark-mcp-smoke-{uuid.uuid4().hex[:10]}"

    with tempfile.TemporaryDirectory(prefix="wireshark-container-smoke-", ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        results_dir = tmp_path / "results"
        index_dir = tmp_path / "index"
        results_dir.mkdir()
        index_dir.mkdir()
        # Container runs as non-root uid 10001; host mount targets must be writable by it.
        os.chmod(tmp_path, 0o755)
        os.chmod(results_dir, 0o777)
        os.chmod(index_dir, 0o777)

        cmd = ["docker", "run", "-d", "--name", container_name]
        if platform:
            cmd.extend(["--platform", platform])
        cmd.extend(
            [
                "-p",
                f"127.0.0.1:{port}:8080",
                "-v",
                f"{fixtures_dir.resolve()}:/captures:ro",
                "-v",
                f"{results_dir}:/results",
                "-v",
                f"{index_dir}:/index",
                image,
            ]
        )
        subprocess.run(cmd, check=True)

        succeeded = False
        try:
            deadline = time.monotonic() + timeout
            session_id: str | None = None
            last_error: Exception | None = None

            while time.monotonic() < deadline:
                if not _container_is_running(container_name):
                    raise RuntimeError(f"Container {container_name} exited before becoming ready")
                try:
                    status, headers, init_body = _post_mcp(
                        mcp_url,
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {},
                                "clientInfo": {"name": "smoke-container", "version": "1.0"},
                            },
                        },
                        timeout=10.0,
                    )
                    if status == 200 and "result" in init_body:
                        session_id = headers.get("mcp-session-id")
                        if not session_id:
                            raise RuntimeError(f"Missing mcp-session-id header in initialize response: {headers}")
                        break
                except (
                    urllib.error.URLError,
                    urllib.error.HTTPError,
                    http.client.HTTPException,
                    OSError,
                    TimeoutError,
                    json.JSONDecodeError,
                    ValueError,
                ) as exc:
                    last_error = exc
                    time.sleep(1.0)
            else:
                raise TimeoutError(
                    f"Timed out waiting {timeout}s for MCP server at {mcp_url}; last error: {last_error}"
                )

            _post_mcp(
                mcp_url,
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                session_id=session_id,
            )

            _, _, tools_body = _post_mcp(
                mcp_url,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                session_id=session_id,
            )
            tools = tools_body.get("result", {}).get("tools", [])
            tool_names = {tool["name"] for tool in tools if isinstance(tool, dict) and "name" in tool}
            expected_tools = {"wireshark_open_file", "wireshark_aggregate", "wireshark_index"}
            missing_tools = expected_tools - tool_names
            if missing_tools:
                raise AssertionError(f"Missing expected tools in container tools/list: {sorted(missing_tools)}")
            forbidden_in_analysis = {
                "wireshark_capture",
                "wireshark_export_objects",
                "wireshark_merge_pcaps",
                "wireshark_filter_save",
            }
            leaked_tools = forbidden_in_analysis & tool_names
            if leaked_tools:
                raise AssertionError(
                    f"Default container analysis profile exposed write/capture tools: {sorted(leaked_tools)}"
                )

            _, _, open_body = _post_mcp(
                mcp_url,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "wireshark_open_file",
                        "arguments": {"pcap_file": f"/captures/{TARGET_FIXTURE}"},
                    },
                },
                session_id=session_id,
            )
            is_error, open_text = _extract_tool_text(open_body)
            if is_error or "Protocols" not in open_text or "dns" not in open_text.lower():
                raise AssertionError(f"Unexpected wireshark_open_file result (is_error={is_error}): {open_text[:500]}")

            _, _, blocked_body = _post_mcp(
                mcp_url,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "wireshark_open_file",
                        "arguments": {"pcap_file": "/etc/passwd"},
                    },
                },
                session_id=session_id,
            )
            _, blocked_text = _extract_tool_text(blocked_body)
            if "PermissionDenied" not in blocked_text and "outside allowed directories" not in blocked_text:
                raise AssertionError(
                    f"Expected default container sandbox to block /etc/passwd, got: {blocked_text[:500]}"
                )

            _, _, index_body = _post_mcp(
                mcp_url,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "wireshark_index",
                        "arguments": {
                            "pcap_file": f"/captures/{TARGET_FIXTURE}",
                            "action": "build",
                        },
                    },
                },
                session_id=session_id,
            )
            is_error, index_text = _extract_tool_text(index_body)
            duckdb_files = list(index_dir.glob("*.duckdb"))
            if is_error or not duckdb_files:
                raise AssertionError(
                    f"Expected wireshark_index build to create a .duckdb file in {index_dir} "
                    f"(is_error={is_error}, files={duckdb_files}): {index_text[:500]}"
                )

            _, _, agg_body = _post_mcp(
                mcp_url,
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "wireshark_aggregate",
                        "arguments": {
                            "pcap_file": f"/captures/{TARGET_FIXTURE}",
                            "group_by": "ip.src",
                        },
                    },
                },
                session_id=session_id,
            )
            agg_is_error, agg_text = _extract_tool_text(agg_body)
            agg_payload = json.loads(agg_text)
            if (
                agg_is_error
                or not agg_payload.get("success")
                or agg_payload.get("coverage", {}).get("source") != "index"
            ):
                raise AssertionError(
                    f"Expected wireshark_aggregate to serve from DuckDB index (is_error={agg_is_error}): "
                    f"{agg_text[:500]}"
                )

            print(
                f"Container Streamable HTTP smoke passed: "
                f"tools={len(tool_names)}, "
                f"open_file=ok, "
                f"sandbox_deny=ok, "
                f"duckdb_index={duckdb_files[0].name}, "
                f"index_query=ok"
            )
            succeeded = True
        finally:
            if not succeeded:
                logs = subprocess.run(
                    ["docker", "logs", container_name],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                print("--- Container logs ---", file=sys.stderr)
                if logs.stdout:
                    print(logs.stdout, file=sys.stderr)
                if logs.stderr:
                    print(logs.stderr, file=sys.stderr)
            # Remove container-created files inside bind mounts as uid 10001 (e.g., DuckDB's
            # 0700 /index/.spill) before removing the container so host cleanup succeeds cleanly.
            with contextlib.suppress(subprocess.TimeoutExpired):
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        container_name,
                        "python",
                        "-c",
                        (
                            "import pathlib, shutil; "
                            "[shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True) "
                            "for root in ('/index', '/results') for p in pathlib.Path(root).iterdir()]"
                        ),
                    ],
                    capture_output=True,
                    check=False,
                    timeout=15,
                )
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Container image tag to run and verify.")
    parser.add_argument("--platform", default=None, help="Optional Docker --platform override (e.g. linux/amd64).")
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=DEFAULT_FIXTURES_DIR,
        help="Host directory containing PCAP fixtures mounted at /captures:ro.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Startup timeout in seconds waiting for Streamable HTTP /mcp.",
    )
    args = parser.parse_args()
    run_smoke(image=args.image, platform=args.platform, fixtures_dir=args.fixtures_dir, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
