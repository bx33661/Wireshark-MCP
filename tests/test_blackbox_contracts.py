"""Black-box MCP contract, real-toolchain ledger, and adversarial invariant tests.

Unlike unit tests built around MockTSharkClient, these tests treat the MCP server as a
black box and validate outcomes against external authorities: real Wireshark CLI tools,
real optional extras (duckdb, yara-python, geoip2), the real filesystem, and the public
MCP protocol envelope.

Set ``WIRESHARK_MCP_REQUIRE_REAL_TOOLS=1`` (enabled in CI integration jobs) to fail
loudly if any required Wireshark binary or optional extra is unavailable rather than
skipping silently.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
from typing import TYPE_CHECKING, Any

import pytest
from mcp.types import CallToolResult, TextContent

from wireshark_mcp.mcp_app import DEFAULT_MAX_RESULT_CHARS, WiresharkMCP
from wireshark_mcp.server import _build_server
from wireshark_mcp.tool_annotations import OUTPUT_PATH_PARAMS, WRITE_TOOLS
from wireshark_mcp.tools.analyze import supported_protocols

if TYPE_CHECKING:
    from pathlib import Path

REQUIRED_BINARIES = ("tshark", "capinfos", "editcap", "mergecap", "text2pcap")
REQUIRED_EXTRAS = ("duckdb", "yara", "geoip2")


def _require_real_tools() -> bool:
    return os.environ.get("WIRESHARK_MCP_REQUIRE_REAL_TOOLS", "").strip() == "1"


def _missing_binaries() -> list[str]:
    return [binary for binary in REQUIRED_BINARIES if shutil.which(binary) is None]


def _missing_extras() -> list[str]:
    return [module for module in REQUIRED_EXTRAS if importlib.util.find_spec(module) is None]


def _ensure_real_binaries_or_skip() -> None:
    missing = _missing_binaries()
    if missing:
        message = f"Missing Wireshark CLI binaries: {', '.join(missing)}"
        if _require_real_tools():
            pytest.fail(message)
        pytest.skip(message)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot_tree(root: Path) -> dict[str, str]:
    """Return relative_path -> sha256 for every regular file under root."""
    if not root.exists():
        return {}
    return {
        path.relative_to(root).as_posix(): _sha256_file(path)
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


async def _call_blackbox(
    mcp: WiresharkMCP, name: str, arguments: dict[str, Any]
) -> tuple[CallToolResult, str, dict[str, Any]]:
    """Invoke a tool over the public MCP API and enforce universal envelope invariants."""
    result = await mcp.call_tool(name, arguments)
    assert isinstance(result, CallToolResult), f"{name}: unexpected result type {type(result)}"
    assert len(result.content) == 1, f"{name}: expected 1 content block, got {len(result.content)}"
    block = result.content[0]
    assert isinstance(block, TextContent), f"{name}: expected TextContent, got {type(block)}"
    text = block.text
    assert len(text) <= DEFAULT_MAX_RESULT_CHARS, (
        f"{name}: result exceeded DEFAULT_MAX_RESULT_CHARS ({len(text)} > {DEFAULT_MAX_RESULT_CHARS})"
    )
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        pytest.fail(f"{name}: returned non-JSON payload: {exc}\n{text[:400]}")
    assert isinstance(payload, dict), f"{name}: JSON payload must be an object"
    assert isinstance(payload.get("success"), bool), f"{name}: missing boolean 'success' key: {payload}"
    expected_is_error = not payload["success"]
    assert bool(result.is_error) is expected_is_error, (
        f"{name}: MCP is_error={result.is_error} disagrees with success={payload['success']}: {text[:400]}"
    )
    if not payload["success"]:
        err = payload.get("error")
        assert isinstance(err, dict) and isinstance(err.get("message"), str) and err["message"], (
            f"{name}: failed response must include structured error.message: {payload}"
        )
    return result, text, payload


def _build_fixture_bundle(sandbox: Path) -> dict[str, Path]:
    """Create deterministic real PCAP, HTTP object, keylog, hex dump, and damaged captures."""
    from fixtures.generate_pcaps import (
        build_all_fixtures,
        make_ethernet_frame,
        make_pcap_header,
        make_pcap_packet,
        make_tcp_packet,
        make_udp_packet,
    )

    fixtures_dir = sandbox / "inputs"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    built = build_all_fixtures(fixtures_dir)

    # HTTP object capture carrying a PHP webshell payload (triggers bundled basic_rules.yar: Webshell_PHP).
    webshell_body = b"<?php eval(base64_decode($_POST['cmd'])); ?>"
    http_req = b"GET /shell.php HTTP/1.1\r\nHost: drop.example\r\nUser-Agent: test-agent\r\n\r\n"
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/x-httpd-php\r\n"
        + f"Content-Length: {len(webshell_body)}\r\n\r\n".encode("ascii")
        + webshell_body
    )
    http_packets = [
        make_tcp_packet("10.0.0.5", "203.0.113.10", 41234, 80, 0x18, http_req, seq=1, ack=1),
        make_tcp_packet("203.0.113.10", "10.0.0.5", 80, 41234, 0x18, http_resp, seq=1, ack=1 + len(http_req)),
        make_tcp_packet("10.0.0.5", "203.0.113.10", 41234, 80, 0x10, seq=1 + len(http_req), ack=1 + len(http_resp)),
    ]
    http_object = fixtures_dir / "http_webshell.pcap"
    http_object.write_bytes(
        make_pcap_header()
        + b"".join(make_pcap_packet(make_ethernet_frame(p), sec=10 + i) for i, p in enumerate(http_packets))
    )

    # Benign HTTP object capture (must trigger 0 built-in YARA rules).
    benign_body = b"hello benign plain text object"
    benign_req = b"GET /readme.txt HTTP/1.1\r\nHost: docs.example\r\n\r\n"
    benign_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n" + f"Content-Length: {len(benign_body)}\r\n\r\n".encode("ascii") + benign_body
    )
    benign_packets = [
        make_tcp_packet("10.0.0.5", "203.0.113.20", 42234, 80, 0x18, benign_req, seq=1, ack=1),
        make_tcp_packet("203.0.113.20", "10.0.0.5", 80, 42234, 0x18, benign_resp, seq=1, ack=1 + len(benign_req)),
        make_tcp_packet("10.0.0.5", "203.0.113.20", 42234, 80, 0x10, seq=1 + len(benign_req), ack=1 + len(benign_resp)),
    ]
    benign_http = fixtures_dir / "http_benign.pcap"
    benign_http.write_bytes(
        make_pcap_header()
        + b"".join(make_pcap_packet(make_ethernet_frame(p), sec=20 + i) for i, p in enumerate(benign_packets))
    )

    # Minimal valid SSLKEYLOGFILE format file (exercises real tshark -o tls.keylog_file:... parsing).
    keylog = fixtures_dir / "sample.keylog"
    keylog.write_text(f"CLIENT_RANDOM {'00' * 32} {'11' * 48}\n", encoding="utf-8")

    # Valid Ethernet hex dump for real text2pcap execution.
    eth_frame = make_ethernet_frame(make_udp_packet("10.1.1.1", "10.1.1.2", 5000, 5001, b"text2pcap-ok"))
    hex_lines = [
        f"{offset:06x} " + " ".join(f"{b:02x}" for b in eth_frame[offset : offset + 16])
        for offset in range(0, len(eth_frame), 16)
    ]
    hexdump = fixtures_dir / "sample_hexdump.txt"
    hexdump.write_text("\n".join(hex_lines) + "\n", encoding="utf-8")

    # Damaged capture whose 3rd packet claims 10 MB (makes mergecap fail after writing partial output).
    udp_records = [
        make_pcap_packet(make_ethernet_frame(make_udp_packet("10.0.0.5", "10.0.0.9", 5000, 514, b"msg %d" % n)), sec=n)
        for n in range(5)
    ]
    damaged_record = udp_records[2][:8] + (10_000_000).to_bytes(4, "little") * 2 + udp_records[2][16:]
    damaged = fixtures_dir / "damaged.pcap"
    damaged.write_bytes(make_pcap_header() + b"".join(udp_records[:2] + [damaged_record] + udp_records[3:]))

    built["http_webshell"] = http_object
    built["http_benign"] = benign_http
    built["keylog"] = keylog
    built["hexdump"] = hexdump
    built["damaged"] = damaged
    return built


def _build_full_tool_ledger(fixtures: dict[str, Path], work: Path) -> dict[str, dict[str, Any]]:
    """Every public MCP tool mapped to a real black-box invocation on real fixtures.

    Keys MUST stay 1:1 with the tools registered by ``_build_server(..., profile="full")``.
    Adding a new tool to the server without adding a real scenario here fails CI.
    """
    creds = str(fixtures["credentials"])
    dns = str(fixtures["dns_tunnel"])
    syn = str(fixtures["syn_scan"])
    http_obj = str(fixtures["http_webshell"])
    keylog = str(fixtures["keylog"])
    hexdump = str(fixtures["hexdump"])

    return {
        "wireshark_aggregate": {
            "args": {"pcap_file": dns, "group_by": "ip.src", "top_k": 5},
            "expect_success": True,
        },
        "wireshark_analyze_protocol": {
            "args": {"pcap_file": dns, "protocol": "tls_handshakes", "limit": 20},
            "expect_success": True,
        },
        "wireshark_analyze_tcp_health": {"args": {"pcap_file": syn}, "expect_success": True},
        "wireshark_capture": {
            # Live capture requires elevated OS capture privileges; verify fail-closed parameter guard.
            "args": {
                "interface": "lo",
                "output_file": str(work / "cap.pcap"),
                "duration_seconds": 0,
                "packet_count": 0,
            },
            "expect_success": False,
        },
        "wireshark_case": {
            "args": {"action": "create", "text": "Blackbox smoke case", "target": creds},
            "expect_success": True,
        },
        "wireshark_decode_as": {
            "args": {
                "pcap_file": creds,
                "decode_rules": "tcp.port==80,http",
                "fields": "frame.number,ip.src",
                "limit": 10,
            },
            "expect_success": True,
        },
        "wireshark_decrypt_tls": {
            "args": {"pcap_file": creds, "keylog_file": keylog, "limit": 10},
            "expect_success": True,
        },
        "wireshark_decrypt_wpa": {
            # Guards the PR #58 UAT syntax fix against real tshark.
            "args": {"pcap_file": creds, "wpa_passphrase": "test-passphrase", "ssid": "TestNet", "limit": 10},
            "expect_success": True,
        },
        "wireshark_detect_arp_spoofing": {"args": {"pcap_file": creds}, "expect_success": True},
        "wireshark_detect_beaconing": {"args": {"pcap_file": syn}, "expect_success": True},
        "wireshark_detect_dns_tunnel": {"args": {"pcap_file": dns}, "expect_success": True},
        "wireshark_detect_dos_attack": {"args": {"pcap_file": syn}, "expect_success": True},
        "wireshark_detect_exfiltration": {"args": {"pcap_file": dns, "limit": 500}, "expect_success": True},
        "wireshark_detect_port_scan": {"args": {"pcap_file": syn, "threshold": 15}, "expect_success": True},
        "wireshark_detect_protocol_anomalies": {"args": {"pcap_file": creds, "limit": 100}, "expect_success": True},
        "wireshark_editcap_deduplicate": {
            "args": {"input_file": creds, "output_file": str(work / "dedup.pcap"), "duplicate_window": 5},
            "expect_success": True,
            "verify_pcap": work / "dedup.pcap",
        },
        "wireshark_editcap_split": {
            "args": {"input_file": syn, "output_prefix": str(work / "split.pcap"), "packets_per_file": 10},
            "expect_success": True,
        },
        "wireshark_editcap_time_shift": {
            "args": {"input_file": creds, "output_file": str(work / "shifted.pcap"), "seconds": 1.5},
            "expect_success": True,
            "verify_pcap": work / "shifted.pcap",
        },
        "wireshark_editcap_trim": {
            "args": {"input_file": creds, "output_file": str(work / "trimmed.pcap")},
            "expect_success": True,
            "verify_pcap": work / "trimmed.pcap",
        },
        "wireshark_export_objects": {
            "args": {"pcap_file": http_obj, "protocol": "http", "dest_dir": str(work / "exported_http")},
            "expect_success": True,
        },
        "wireshark_extract_credentials": {"args": {"pcap_file": creds}, "expect_success": True},
        "wireshark_extract_dns_queries": {"args": {"pcap_file": dns, "limit": 20, "offset": 0}, "expect_success": True},
        "wireshark_extract_fields": {
            "args": {"pcap_file": creds, "fields": "frame.number,ip.src,ip.dst", "limit": 10, "offset": 0},
            "expect_success": True,
        },
        "wireshark_extract_fingerprints": {"args": {"pcap_file": creds, "limit": 20}, "expect_success": True},
        "wireshark_extract_frames": {
            "args": {"pcap_file": creds, "output_file": str(work / "frames.pcap"), "frame_ranges": "1-2"},
            "expect_success": True,
            "verify_pcap": work / "frames.pcap",
        },
        "wireshark_extract_http_requests": {
            "args": {"pcap_file": http_obj, "limit": 10, "offset": 0},
            "expect_success": True,
        },
        "wireshark_filter_save": {
            "args": {"input_file": dns, "output_file": str(work / "filtered.pcap"), "display_filter": "dns"},
            "expect_success": True,
            "verify_pcap": work / "filtered.pcap",
        },
        "wireshark_flow_graph": {"args": {"pcap_file": creds, "flow_type": "tcp"}, "expect_success": True},
        "wireshark_follow_stream": {
            "args": {"pcap_file": http_obj, "stream_index": 0, "protocol": "tcp", "output_mode": "ascii"},
            "expect_success": True,
        },
        "wireshark_geoip_enrich": {
            # Empty geoip dir guarantees deterministic non-crash error even without MaxMind .mmdb files.
            "args": {"pcap_file": creds, "limit": 10},
            "expect_success": None,
        },
        "wireshark_get_capabilities": {"args": {}, "expect_success": True},
        "wireshark_get_file_info": {"args": {"pcap_file": creds}, "expect_success": True},
        "wireshark_get_packet_bytes": {"args": {"pcap_file": creds, "frame_number": 1}, "expect_success": True},
        "wireshark_get_packet_context": {
            "args": {"pcap_file": syn, "frame_number": 5, "count": 2},
            "expect_success": True,
        },
        "wireshark_get_packet_details": {
            "args": {"pcap_file": creds, "frame_number": 1, "layers": "ip,tcp"},
            "expect_success": True,
        },
        "wireshark_get_packet_list": {"args": {"pcap_file": creds, "limit": 10, "offset": 0}, "expect_success": True},
        "wireshark_index": {
            "args": {"pcap_file": dns, "action": "build"},
            "expect_success": True if importlib.util.find_spec("duckdb") is not None else None,
        },
        "wireshark_list_interfaces": {
            # Headless containers/runners may return 0 interfaces or permission errors from dumpcap -D.
            "args": {},
            "expect_success": None,
        },
        "wireshark_merge_pcaps": {
            "args": {"output_file": str(work / "merged.pcap"), "input_files": f"{creds},{dns}"},
            "expect_success": True,
            "verify_pcap": work / "merged.pcap",
        },
        "wireshark_open_file": {"args": {"pcap_file": creds}, "expect_success": True},
        "wireshark_quick_analysis": {"args": {"pcap_file": dns}, "expect_success": True},
        "wireshark_read_packets": {"args": {"pcap_file": creds, "limit": 5, "offset": 0}, "expect_success": True},
        "wireshark_scan_file_signatures": {"args": {"pcap_file": http_obj}, "expect_success": True},
        "wireshark_search_packets": {
            "args": {
                "pcap_file": http_obj,
                "match_pattern": "shell.php",
                "search_type": "string",
                "limit": 10,
                "scope": "bytes",
            },
            "expect_success": True,
        },
        "wireshark_set_protocol_prefs": {
            "args": {
                "pcap_file": creds,
                "prefs": "tcp.desegment_tcp_streams:TRUE",
                "fields": "frame.number,ip.src",
                "limit": 10,
            },
            "expect_success": True,
        },
        "wireshark_stats_conversations": {"args": {"pcap_file": creds, "type": "tcp"}, "expect_success": True},
        "wireshark_stats_endpoints": {"args": {"pcap_file": creds, "type": "ip"}, "expect_success": True},
        "wireshark_stats_expert_info": {"args": {"pcap_file": creds}, "expect_success": True},
        "wireshark_stats_io_graph": {
            "args": {"pcap_file": dns, "interval": 1, "filters": "dns;udp"},
            "expect_success": True,
        },
        "wireshark_stats_protocol_hierarchy": {"args": {"pcap_file": dns}, "expect_success": True},
        "wireshark_stats_service_response_time": {
            "args": {"pcap_file": http_obj, "protocol": "http"},
            "expect_success": True,
        },
        "wireshark_text2pcap_import": {
            "args": {"input_text_file": hexdump, "output_file": str(work / "imported.pcap"), "encapsulation": "ether"},
            "expect_success": True,
            "verify_pcap": work / "imported.pcap",
        },
        "wireshark_verify_ssl_decryption": {
            "args": {"pcap_file": creds, "keylog_file": keylog},
            "expect_success": True,
        },
        "wireshark_yara_scan": {
            "args": {"pcap_file": http_obj, "protocol": "http", "dest_dir": str(work / "yara_exports")},
            "expect_success": True if importlib.util.find_spec("yara") is not None else None,
        },
    }


def _build_write_fail_closed_cases(fixtures: dict[str, Path], target_dir: Path) -> dict[str, dict[str, Any]]:
    """Every tool in WRITE_TOOLS mapped to valid arguments that MUST fail closed when allowed_dirs is unset."""
    creds = str(fixtures["credentials"])
    dns = str(fixtures["dns_tunnel"])
    http_obj = str(fixtures["http_webshell"])
    hexdump = str(fixtures["hexdump"])

    return {
        "wireshark_capture": {
            "interface": "lo",
            "output_file": str(target_dir / "cap.pcap"),
            "duration_seconds": 1,
        },
        "wireshark_case": {"action": "create", "text": "Blocked case", "target": creds},
        "wireshark_editcap_deduplicate": {
            "input_file": creds,
            "output_file": str(target_dir / "dedup.pcap"),
        },
        "wireshark_editcap_split": {
            "input_file": creds,
            "output_prefix": str(target_dir / "split.pcap"),
            "packets_per_file": 2,
        },
        "wireshark_editcap_time_shift": {
            "input_file": creds,
            "output_file": str(target_dir / "shift.pcap"),
            "seconds": 1.0,
        },
        "wireshark_editcap_trim": {
            "input_file": creds,
            "output_file": str(target_dir / "trim.pcap"),
        },
        "wireshark_export_objects": {
            "pcap_file": http_obj,
            "protocol": "http",
            "dest_dir": str(target_dir / "objects"),
        },
        "wireshark_extract_frames": {
            "pcap_file": creds,
            "output_file": str(target_dir / "frames.pcap"),
            "frame_ranges": "1",
        },
        "wireshark_filter_save": {
            "input_file": creds,
            "output_file": str(target_dir / "filtered.pcap"),
            "display_filter": "tcp",
        },
        "wireshark_merge_pcaps": {
            "output_file": str(target_dir / "merged.pcap"),
            "input_files": f"{creds},{dns}",
        },
        "wireshark_text2pcap_import": {
            "input_text_file": hexdump,
            "output_file": str(target_dir / "imported.pcap"),
        },
        "wireshark_yara_scan": {
            "pcap_file": http_obj,
            "protocol": "http",
            "dest_dir": str(target_dir / "yara"),
        },
    }


@pytest.mark.real_wireshark
@pytest.mark.optional_extras
def test_required_real_environment_is_present() -> None:
    """In integration CI (WIRESHARK_MCP_REQUIRE_REAL_TOOLS=1), refuse silent skips."""
    missing_bins = _missing_binaries()
    missing_mods = _missing_extras()
    if missing_bins or missing_mods:
        detail = f"missing binaries={missing_bins}, missing extras={missing_mods}"
        if _require_real_tools():
            pytest.fail(f"Integration environment incomplete: {detail}")
        pytest.skip(f"Optional real-tool environment not fully installed locally ({detail})")

    from wireshark_mcp.tools import geoip, yara_scan

    assert yara_scan.is_yara_available() is True
    assert geoip._GEOIP_AVAILABLE is True


@pytest.mark.asyncio
async def test_blackbox_tool_ledger_matches_server_surface(tmp_path: Path) -> None:
    """Every registered MCP tool must be covered by the black-box ledger and write-tool list."""
    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="full")
    registered = {tool.name for tool in await mcp.list_tools()}

    dummy_fixtures = {
        key: tmp_path / f"{key}.pcap"
        for key in ("credentials", "dns_tunnel", "syn_scan", "http_webshell", "keylog", "hexdump")
    }
    ledger = set(_build_full_tool_ledger(dummy_fixtures, tmp_path))
    write_cases = set(_build_write_fail_closed_cases(dummy_fixtures, tmp_path))

    assert ledger == registered, (
        f"Black-box tool ledger drifted from registered MCP surface. "
        f"Missing from ledger: {sorted(registered - ledger)}; stale in ledger: {sorted(ledger - registered)}"
    )
    assert write_cases == set(WRITE_TOOLS), (
        f"Fail-closed write cases drifted from WRITE_TOOLS. "
        f"Missing: {sorted(set(WRITE_TOOLS) - write_cases)}; stale: {sorted(write_cases - set(WRITE_TOOLS))}"
    )


@pytest.mark.real_wireshark
@pytest.mark.asyncio
async def test_every_public_tool_executes_cleanly_through_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Invoke every single public MCP tool end-to-end against real Wireshark binaries."""
    _ensure_real_binaries_or_skip()

    sandbox = tmp_path / "sandbox"
    work = sandbox / "work"
    index_dir = tmp_path / "index"
    empty_geoip = tmp_path / "empty_geoip"
    for directory in (sandbox, work, index_dir, empty_geoip):
        directory.mkdir(parents=True, exist_ok=True)

    fixtures = _build_fixture_bundle(sandbox)
    before_inputs = _snapshot_tree(sandbox / "inputs")

    # Isolate module-level caches and host directories so tests never depend on developer home state.
    from wireshark_mcp.tools import geoip, yara_scan

    fake_home = tmp_path / "isolated_home"
    fake_home.mkdir()
    monkeypatch.setattr(yara_scan.Path, "home", classmethod(lambda _cls: fake_home))
    monkeypatch.setattr(yara_scan, "_compiled_rules", None)
    monkeypatch.setattr(geoip, "_geoip2_readers", {})

    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))
    monkeypatch.setenv("WIRESHARK_MCP_INDEX_DIR", str(index_dir))
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    monkeypatch.setenv("GEOIP_DB_PATH", str(empty_geoip))

    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="full")
    ledger = _build_full_tool_ledger(fixtures, work)
    results_by_tool: dict[str, dict[str, Any]] = {}

    for tool_name, spec in sorted(ledger.items()):
        _, raw_text, payload = await _call_blackbox(mcp, tool_name, spec["args"])
        results_by_tool[tool_name] = payload
        expected = spec["expect_success"]
        if expected is not None:
            assert payload["success"] is expected, f"{tool_name} unexpected outcome: {raw_text[:600]}"
        verify_pcap: Path | None = spec.get("verify_pcap")
        if verify_pcap is not None:
            assert verify_pcap.is_file() and verify_pcap.stat().st_size > 0, (
                f"{tool_name} did not produce a non-empty capture at {verify_pcap}"
            )
            probe = subprocess.run(
                [shutil.which("capinfos") or "capinfos", "-c", str(verify_pcap)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            assert probe.returncode == 0, f"{tool_name} wrote unreadable capture {verify_pcap}: {probe.stderr}"

    # Semantic output checks (verify tools actually did real work, not empty success envelopes).
    extracted_probe = subprocess.run(
        [shutil.which("capinfos") or "capinfos", "-c", str(work / "frames.pcap")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    assert re.search(r"Number of packets:\s+2\b", extracted_probe.stdout), (
        f"wireshark_extract_frames(1-2) unexpected packet count: {extracted_probe.stdout}"
    )

    split_files = sorted(work.glob("split*.pcap"))
    assert len(split_files) >= 2, f"wireshark_editcap_split produced too few files: {split_files}"

    imported_probe = subprocess.run(
        [shutil.which("tshark") or "tshark", "-r", str(work / "imported.pcap"), "-T", "fields", "-e", "data.data"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    assert bytes.fromhex(imported_probe.stdout.strip()) == b"text2pcap-ok", (
        f"wireshark_text2pcap_import lost expected UDP payload: {imported_probe.stdout!r}"
    )

    assert "/shell.php" in str(results_by_tool["wireshark_extract_http_requests"].get("data", ""))
    assert "shell.php" in str(results_by_tool["wireshark_follow_stream"].get("data", ""))
    assert "eval(base64_decode" in str(results_by_tool["wireshark_follow_stream"].get("data", ""))
    assert len(str(results_by_tool["wireshark_search_packets"].get("data", "")).strip().splitlines()) >= 2

    # Full wireshark_case lifecycle (create -> record -> verdict -> show -> report -> list).
    case_id = results_by_tool["wireshark_case"]["data"]["case_id"]
    _, creds_raw, _ = await _call_blackbox(
        mcp, "wireshark_extract_credentials", {"pcap_file": str(fixtures["credentials"])}
    )
    _, _, rec_payload = await _call_blackbox(
        mcp, "wireshark_case", {"action": "record", "case_id": case_id, "text": creds_raw}
    )
    assert rec_payload["success"] is True and rec_payload["data"]["new_findings"]
    finding_id = rec_payload["data"]["new_findings"][0]
    _, _, verdict_payload = await _call_blackbox(
        mcp,
        "wireshark_case",
        {"action": "verdict", "case_id": case_id, "target": finding_id, "text": "confirmed: verified"},
    )
    assert verdict_payload["success"] is True
    _, _, report_payload = await _call_blackbox(mcp, "wireshark_case", {"action": "report", "case_id": case_id})
    assert report_payload["success"] is True and "verified" in report_payload["data"]["markdown"]

    # Verify wireshark_export_objects listed the extracted file name and actually saved it.
    exported = work / "exported_http"
    assert (exported / "shell.php").is_file()
    assert b"eval(base64_decode" in (exported / "shell.php").read_bytes()
    assert "shell.php" in str(results_by_tool["wireshark_export_objects"].get("data", ""))

    # If DuckDB is installed, confirm wireshark_aggregate actually hits the built index.
    if importlib.util.find_spec("duckdb") is not None:
        _, _, agg_payload = await _call_blackbox(
            mcp,
            "wireshark_aggregate",
            {"pcap_file": str(fixtures["dns_tunnel"]), "group_by": "ip.src"},
        )
        assert agg_payload["success"] is True
        assert agg_payload.get("coverage", {}).get("source") == "index"

    # Invariant: no tool in the entire 54-tool run mutated any input capture.
    assert _snapshot_tree(sandbox / "inputs") == before_inputs


@pytest.mark.real_wireshark
@pytest.mark.asyncio
async def test_every_analyze_protocol_runs_against_real_tshark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every protocol handler in wireshark_analyze_protocol must execute cleanly on real tshark."""
    _ensure_real_binaries_or_skip()

    sandbox = tmp_path / "sandbox"
    fixtures = _build_fixture_bundle(sandbox)
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))

    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="analysis")
    sample_pcap = str(fixtures["credentials"])

    failures: list[str] = []
    for protocol in supported_protocols():
        _, raw_text, payload = await _call_blackbox(
            mcp,
            "wireshark_analyze_protocol",
            {"pcap_file": sample_pcap, "protocol": protocol, "limit": 20},
        )
        if not payload["success"]:
            failures.append(f"{protocol}: {raw_text[:300]}")

    assert not failures, "analyze_protocol failed against real tshark:\n" + "\n".join(failures)


@pytest.mark.real_wireshark
@pytest.mark.optional_extras
@pytest.mark.asyncio
async def test_real_yara_rules_compile_and_detect_exported_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compile the real bundled basic_rules.yar with real yara-python and scan real HTTP exports."""
    _ensure_real_binaries_or_skip()
    if importlib.util.find_spec("yara") is None:
        if _require_real_tools():
            pytest.fail("yara-python must be installed when WIRESHARK_MCP_REQUIRE_REAL_TOOLS=1")
        pytest.skip("yara-python not installed")

    from wireshark_mcp.tools import yara_scan

    # Isolate from host ~/.wireshark-mcp/yara so we test the shipped bundled rules deterministically.
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(yara_scan.Path, "home", classmethod(lambda _cls: fake_home))
    monkeypatch.setattr(yara_scan, "_compiled_rules", None)

    sandbox = tmp_path / "sandbox"
    fixtures = _build_fixture_bundle(sandbox)
    dest = sandbox / "yara_out"
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))

    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="full")

    # 1. Malicious PHP webshell payload MUST be detected by real bundled Webshell_PHP rule.
    _, raw_mal, mal = await _call_blackbox(
        mcp,
        "wireshark_yara_scan",
        {"pcap_file": str(fixtures["http_webshell"]), "protocol": "http", "dest_dir": str(dest)},
    )
    assert mal["success"] is True, raw_mal
    findings = mal["data"]["findings"]
    assert any(f["details"]["rule"] == "Webshell_PHP" for f in findings), (
        f"Bundled Webshell_PHP rule did not fire on real exported PHP webshell: {findings}"
    )
    assert (dest / "shell.php").is_file()

    # 2. Scanning again into the same dest_dir preserves earlier file and saves shell(1).php.
    _, raw_mal2, mal2 = await _call_blackbox(
        mcp,
        "wireshark_yara_scan",
        {"pcap_file": str(fixtures["http_webshell"]), "protocol": "http", "dest_dir": str(dest)},
    )
    assert mal2["success"] is True, raw_mal2
    assert sorted(p.name for p in dest.iterdir()) == ["shell(1).php", "shell.php"]
    assert any(f["details"]["saved_as"] == "shell(1).php" for f in mal2["data"]["findings"])

    # 3. Benign HTTP text object MUST produce 0 findings under the real bundled rules.
    _, raw_clean, clean = await _call_blackbox(
        mcp,
        "wireshark_yara_scan",
        {"pcap_file": str(fixtures["http_benign"]), "protocol": "http"},
    )
    assert clean["success"] is True, raw_clean
    assert clean["data"]["findings"] == []


@pytest.mark.real_wireshark
@pytest.mark.asyncio
async def test_finding_reproduce_commands_execute_on_real_tshark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every native tshark reproduce command emitted by detectors must run cleanly on real tshark."""
    _ensure_real_binaries_or_skip()

    sandbox = tmp_path / "sandbox"
    fixtures = _build_fixture_bundle(sandbox)
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))

    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="analysis")
    detector_runs = [
        ("wireshark_detect_port_scan", {"pcap_file": str(fixtures["syn_scan"]), "threshold": 15}),
        ("wireshark_detect_dns_tunnel", {"pcap_file": str(fixtures["dns_tunnel"])}),
        ("wireshark_detect_dos_attack", {"pcap_file": str(fixtures["syn_scan"])}),
        ("wireshark_extract_credentials", {"pcap_file": str(fixtures["credentials"])}),
        ("wireshark_quick_analysis", {"pcap_file": str(fixtures["dns_tunnel"])}),
    ]

    executed_commands = 0
    tshark_bin = shutil.which("tshark") or "tshark"
    for tool_name, args in detector_runs:
        _, _, payload = await _call_blackbox(mcp, tool_name, args)
        assert payload["success"] is True, f"{tool_name} failed: {payload}"
        data = payload.get("data")
        if not isinstance(data, dict):
            continue
        for finding in data.get("findings", []):
            for command in finding.get("reproduce", []):
                argv = shlex.split(command, posix=True)
                assert argv and argv[0] == "tshark", f"Unexpected reproduce command: {command}"
                argv[0] = tshark_bin
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                )
                assert proc.returncode == 0, f"{tool_name} emitted invalid reproduce command {command!r}: {proc.stderr}"
                assert proc.stdout.strip(), f"{tool_name} reproduce command matched 0 frames: {command!r}"
                executed_commands += 1

    assert executed_commands >= 4, f"Expected multiple reproduce commands to be verified, only ran {executed_commands}"


@pytest.mark.real_wireshark
@pytest.mark.adversarial
@pytest.mark.asyncio
async def test_adversarial_security_and_filesystem_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Black-box security & filesystem invariants across fail-closed writes, sandboxing, redaction, and profiles."""
    _ensure_real_binaries_or_skip()

    sandbox = tmp_path / "sandbox"
    outside = tmp_path / "outside"
    sandbox.mkdir()
    outside.mkdir()
    secret_outside = outside / "secret.txt"
    secret_outside.write_text("TOP_SECRET_OUTSIDE_SANDBOX", encoding="utf-8")

    fixtures = _build_fixture_bundle(sandbox)
    before_inputs = _snapshot_tree(sandbox / "inputs")
    before_outside = _snapshot_tree(outside)

    # ── 1. Profile isolation: analysis & core profiles expose ZERO caller-directed file-writing or capture tools ──
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))
    caller_directed_writers = set(OUTPUT_PATH_PARAMS) | {"wireshark_capture", "wireshark_list_interfaces"}
    for restricted_profile in ("analysis", "core"):
        restricted_mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile=restricted_profile)
        advertised = {tool.name for tool in await restricted_mcp.list_tools()}
        leaked_writers = advertised & caller_directed_writers
        assert not leaked_writers, (
            f"Profile {restricted_profile!r} exposed write/capture tools: {sorted(leaked_writers)}"
        )

    # ── 2. Fail-closed writes when WIRESHARK_MCP_ALLOWED_DIRS is unset ──
    monkeypatch.delenv("WIRESHARK_MCP_ALLOWED_DIRS", raising=False)
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    unconfigured_mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="full")
    blocked_dir = tmp_path / "must_stay_empty"
    blocked_dir.mkdir()
    yara_installed = importlib.util.find_spec("yara") is not None

    for tool_name, args in sorted(_build_write_fail_closed_cases(fixtures, blocked_dir).items()):
        _, raw_text, payload = await _call_blackbox(unconfigured_mcp, tool_name, args)
        assert payload["success"] is False, f"{tool_name} succeeded without WIRESHARK_MCP_ALLOWED_DIRS: {raw_text}"
        allowed_error_types = {"PermissionDenied"}
        if tool_name == "wireshark_yara_scan" and not yara_installed:
            allowed_error_types.add("DependencyMissing")
        assert payload["error"]["type"] in allowed_error_types, (
            f"{tool_name} returned unexpected error type without allowed_dirs: {payload}"
        )
    assert list(blocked_dir.iterdir()) == [], "Fail-closed write tools created files without WIRESHARK_MCP_ALLOWED_DIRS"

    # ── 3. Sandboxed server: escape attempts, dangerous prefs, injection, overwrite, no temp residue ──
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))
    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="full")

    # 3a. Outside-sandbox read & path traversal writes
    _, _, read_escape = await _call_blackbox(mcp, "wireshark_get_file_info", {"pcap_file": str(secret_outside)})
    assert read_escape["success"] is False and read_escape["error"]["type"] == "PermissionDenied"

    _, _, traversal_write = await _call_blackbox(
        mcp,
        "wireshark_filter_save",
        {
            "input_file": str(fixtures["credentials"]),
            "output_file": str(sandbox / ".." / "outside" / "pwn.pcap"),
            "display_filter": "tcp",
        },
    )
    assert traversal_write["success"] is False and traversal_write["error"]["type"] == "PermissionDenied"

    # 3b. Symlink escape & dangling symlink output rejection
    escape_link = sandbox / "escape_link.pcap"
    dangling_link = sandbox / "dangling_out.pcap"
    try:
        escape_link.symlink_to(outside / "via_symlink.pcap")
        dangling_link.symlink_to(sandbox / "nonexistent_target.pcap")
    except OSError:
        pass  # Windows hosts without symlink privilege skip symlink creation only
    else:
        _, _, sym_escape = await _call_blackbox(
            mcp,
            "wireshark_filter_save",
            {"input_file": str(fixtures["credentials"]), "output_file": str(escape_link), "display_filter": "tcp"},
        )
        assert sym_escape["success"] is False
        _, _, sym_dangling = await _call_blackbox(
            mcp,
            "wireshark_filter_save",
            {"input_file": str(fixtures["credentials"]), "output_file": str(dangling_link), "display_filter": "tcp"},
        )
        assert sym_dangling["success"] is False

    # 3c. Dangerous -o preferences (GHSA-cc4m-37w4-r8cc) and frame_ranges option injection (GHSA-hpm9-8xv5-7w99)
    for bad_pref in (f"tls.debug_file:{outside / 'tls_debug.log'}", 'uat:80211_keys:"wpa-pwd","x"'):
        _, _, pref_res = await _call_blackbox(
            mcp,
            "wireshark_set_protocol_prefs",
            {"pcap_file": str(fixtures["credentials"]), "prefs": bad_pref},
        )
        assert pref_res["success"] is False

    _, _, inject_res = await _call_blackbox(
        mcp,
        "wireshark_extract_frames",
        {
            "pcap_file": str(fixtures["credentials"]),
            "output_file": str(sandbox / "inject.pcap"),
            "frame_ranges": f"-F pcap {outside / 'evil.pcap'}",
        },
    )
    assert inject_res["success"] is False and inject_res["error"]["type"] == "InvalidParameter"

    # 3d. Input self-overwrite & damaged merge preserving existing output with zero temp residue
    creds_path = str(fixtures["credentials"])
    _, _, self_overwrite = await _call_blackbox(
        mcp,
        "wireshark_filter_save",
        {"input_file": creds_path, "output_file": creds_path, "display_filter": "tcp"},
    )
    assert self_overwrite["success"] is False

    preserved_dir = sandbox / "preserve_check"
    preserved_dir.mkdir()
    existing_out = preserved_dir / "existing.pcap"
    existing_out.write_bytes(b"KEEP_EXISTING_OUTPUT")
    _, _, damaged_merge = await _call_blackbox(
        mcp,
        "wireshark_merge_pcaps",
        {
            "output_file": str(existing_out),
            "input_files": f"{fixtures['credentials']},{fixtures['damaged']}",
        },
    )
    assert damaged_merge["success"] is False
    assert existing_out.read_bytes() == b"KEEP_EXISTING_OUTPUT"
    assert [p.name for p in preserved_dir.iterdir()] == ["existing.pcap"]

    # 3e. Secret redaction invariant: WPA passphrase must never leak into failing diagnostics
    canary = "CANARY_SECRET_WPA_987654321"
    _, raw_wpa_err, wpa_err = await _call_blackbox(
        mcp,
        "wireshark_decrypt_wpa",
        {
            "pcap_file": creds_path,
            "wpa_passphrase": canary,
            "ssid": "CanarySSID",
            "display_filter": "not_a_valid === filter",
        },
    )
    assert wpa_err["success"] is False
    assert canary not in raw_wpa_err, f"Secret passphrase leaked into error diagnostics: {raw_wpa_err}"

    # ── 4. End-of-suite invariants: outside untouched, inputs untouched, no temp residue ──
    assert _snapshot_tree(outside) == before_outside, "Adversarial tests modified files outside the sandbox!"
    assert _snapshot_tree(sandbox / "inputs") == before_inputs, "Adversarial tests mutated input captures!"
    leftovers = [p.name for p in sandbox.rglob("*") if p.name.startswith((".partial-", ".export-", "wireshark_yara_"))]
    assert leftovers == [], f"Temporary staging artifacts leaked in sandbox: {leftovers}"


@pytest.mark.real_wireshark
@pytest.mark.asyncio
async def test_pagination_and_ceiling_invariants_on_real_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Paginating or capping real tshark output must yield a contiguous prefix with zero holes or duplicates."""
    _ensure_real_binaries_or_skip()

    sandbox = tmp_path / "sandbox"
    fixtures = _build_fixture_bundle(sandbox)
    syn_pcap = str(fixtures["syn_scan"])  # 25 deterministic TCP SYN frames
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(sandbox))

    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="analysis")

    # 1. Multi-page extraction covers frames 1..25 without gaps or duplicates.
    collected_frames: list[int] = []
    offset = 0
    page_size = 8
    while True:
        _, _, payload = await _call_blackbox(
            mcp,
            "wireshark_extract_fields",
            {"pcap_file": syn_pcap, "fields": "frame.number,tcp.dstport", "limit": page_size, "offset": offset},
        )
        assert payload["success"] is True
        data = str(payload["data"])
        for line in data.splitlines():
            first_cell = line.split("\t", 1)[0].strip().strip('"')
            if first_cell.isdigit():
                collected_frames.append(int(first_cell))
        if not payload.get("truncated"):
            break
        offset += page_size
        assert offset <= 100, "Pagination loop failed to terminate"

    assert collected_frames == list(range(1, 26)), f"Pagination lost or duplicated frames: {collected_frames}"

    # 2. Result ceiling keeps line-oriented output under budget as a contiguous prefix (no mid-table hole).
    monkeypatch.setenv("WIRESHARK_MCP_MAX_RESULT_CHARS", "1200")
    capped_mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR", profile="analysis")
    result = await capped_mcp.call_tool("wireshark_get_packet_list", {"pcap_file": syn_pcap, "limit": 100, "offset": 0})
    assert isinstance(result, CallToolResult) and not result.is_error
    block = result.content[0]
    assert isinstance(block, TextContent)
    assert len(block.text) <= 1200
    capped_payload = json.loads(block.text)
    assert capped_payload["success"] is True
    assert capped_payload.get("truncated") is True
    delivered_frames = [
        int(line.split("\t", 1)[0].strip().strip('"'))
        for line in str(capped_payload["data"]).splitlines()
        if line.split("\t", 1)[0].strip().strip('"').isdigit()
    ]
    assert delivered_frames, "Expected at least one frame before ceiling"
    assert delivered_frames == list(range(1, len(delivered_frames) + 1)), (
        f"Result ceiling punched a hole in delivered frames: {delivered_frames}"
    )
