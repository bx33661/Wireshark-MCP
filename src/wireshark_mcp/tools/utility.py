"""Utility, suite, file manipulation, and capture tools for Wireshark MCP."""

from __future__ import annotations

import glob
import os
from pathlib import Path
from typing import TYPE_CHECKING

from .envelope import error_response, normalize_tool_result, parse_tool_result, success_response

if TYPE_CHECKING:
    from mcp.server import MCPServer

    from ..tshark.client import TSharkClient


def register_utility_tools(mcp: MCPServer, client: TSharkClient) -> None:
    """Register all utility, file manipulation, capture, and suite tools."""

    # ── Suite Capabilities ──────────────────────────────────────────────
    @mcp.tool()
    async def wireshark_get_capabilities() -> str:
        """List available Wireshark suite tools and versions."""
        return normalize_tool_result(await client.check_capabilities())

    # ── File Operations ────────────────────────────────────────────────
    @mcp.tool()
    async def wireshark_get_file_info(pcap_file: str) -> str:
        """Get capture file metadata (type, packet count, duration, size) via capinfos."""
        return normalize_tool_result(await client.get_file_info(pcap_file))

    @mcp.tool()
    async def wireshark_merge_pcaps(output_file: str, input_files: str) -> str:
        """Merge multiple capture files into one. input_files: comma-separated paths."""
        files = [f.strip() for f in input_files.split(",")]
        return normalize_tool_result(await client.merge_pcap_files(output_file, files))

    # ── Text2pcap Import ───────────────────────────────────────────────
    @mcp.tool()
    async def wireshark_text2pcap_import(
        input_text_file: str,
        output_file: str,
        encapsulation: str = "ether",
        timestamp_format: str = "",
        ascii_mode: bool = False,
    ) -> str:
        """Convert ASCII or hex dump to a capture via text2pcap (encapsulation: link-layer type)."""
        return normalize_tool_result(
            await client.text2pcap_import(input_text_file, output_file, encapsulation, timestamp_format, ascii_mode)
        )

    # ── Capture Operations ─────────────────────────────────────────────
    @mcp.tool()
    async def wireshark_list_interfaces() -> str:
        """List available network interfaces for capture."""
        return normalize_tool_result(await client.list_interfaces())

    @mcp.tool()
    async def wireshark_capture(
        interface: str,
        output_file: str,
        duration_seconds: int = 10,
        packet_count: int = 0,
        capture_filter: str = "",
        ring_buffer: str = "",
    ) -> str:
        """Capture live network traffic. capture_filter: BPF syntax. ring_buffer: "filesize:1024,files:5"."""
        if duration_seconds <= 0 and packet_count <= 0:
            return error_response(
                "Provide a positive duration_seconds or packet_count for live capture",
                error_type="InvalidParameter",
            )
        res = await client.capture_packets(
            interface, output_file, duration_seconds, packet_count, capture_filter, ring_buffer=ring_buffer
        )

        wrapped = parse_tool_result(res)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        expanded_out = os.path.expanduser(output_file)
        if os.path.exists(expanded_out):
            return success_response(f"Capture saved to {output_file}\n{wrapped['data']}")

        if ring_buffer:
            out_path = Path(expanded_out)
            pattern = f"{glob.escape(out_path.stem)}_*{glob.escape(out_path.suffix)}"
            ring_files = sorted(out_path.parent.glob(pattern))
            if ring_files:
                file_list = "\n".join(f"  - {p}" for p in ring_files)
                return success_response(
                    f"Ring-buffer capture saved ({len(ring_files)} file(s)):\n{file_list}\n{wrapped['data']}"
                )

        return success_response(f"Capture completed but file not found:\n{wrapped['data']}")

    @mcp.tool()
    async def wireshark_filter_save(input_file: str, output_file: str, display_filter: str) -> str:
        """Save packets matching display_filter to output_file."""
        return normalize_tool_result(await client.filter_and_save(input_file, output_file, display_filter))

    # ── Editcap Operations ─────────────────────────────────────────────
    @mcp.tool()
    async def wireshark_editcap_trim(
        input_file: str,
        output_file: str,
        start_time: str = "",
        stop_time: str = "",
    ) -> str:
        """Trim capture to a timestamp window. Times in editcap format."""
        return normalize_tool_result(await client.editcap_trim(input_file, output_file, start_time, stop_time))

    @mcp.tool()
    async def wireshark_editcap_split(
        input_file: str,
        output_prefix: str,
        packets_per_file: int = 0,
        seconds_per_file: int = 0,
    ) -> str:
        """Split a capture into smaller files by packet count or interval."""
        return normalize_tool_result(
            await client.editcap_split(input_file, output_prefix, packets_per_file, seconds_per_file)
        )

    @mcp.tool()
    async def wireshark_editcap_time_shift(input_file: str, output_file: str, seconds: float) -> str:
        """Shift packet timestamps by a relative offset in seconds."""
        return normalize_tool_result(await client.editcap_time_shift(input_file, output_file, seconds))

    @mcp.tool()
    async def wireshark_editcap_deduplicate(input_file: str, output_file: str, duplicate_window: int = 5) -> str:
        """Remove duplicate packets within a sliding packet window."""
        return normalize_tool_result(await client.editcap_deduplicate(input_file, output_file, duplicate_window))
