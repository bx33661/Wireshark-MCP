import asyncio
import logging
from typing import TYPE_CHECKING, Any, Literal

from mcp.server import MCPServer

from ..tshark.client import TSharkClient
from .envelope import normalize_tool_result

if TYPE_CHECKING:
    from ..index.store import CaptureIndexStore

logger = logging.getLogger("wireshark_mcp")
INDEX_EXTRACT_TIMEOUT = 60


async def _extract_from_index(
    index_store: "CaptureIndexStore",
    client: TSharkClient,
    pcap_file: str,
    fields: list[str],
    display_filter: str,
    limit: int,
    offset: int,
) -> str | None:
    """tshark's exact extract_fields output rebuilt from a fresh index, or None."""
    from ..index import fields as indexed_fields

    if not client._validate_file(pcap_file)["success"]:
        return None
    handle = await asyncio.to_thread(index_store.lookup, pcap_file)
    if handle is None or handle.meta.get("tshark") != await index_store.tshark_version():
        return None
    try:
        return await asyncio.to_thread(
            indexed_fields.render,
            handle,
            index_store,
            fields,
            display_filter,
            limit,
            offset,
            INDEX_EXTRACT_TIMEOUT,
        )
    except Exception as exc:  # the tshark path stays authoritative
        logger.warning("Index extract failed, using tshark: %s", exc)
        return None


def register_extract_tools(
    mcp: MCPServer, client: TSharkClient, index_store: "CaptureIndexStore | None" = None
) -> None:
    """Register core extract tools (always available)."""

    @mcp.tool()
    async def wireshark_get_packet_list(
        pcap_file: str, limit: int = 20, offset: int = 0, display_filter: str = "", custom_columns: str = ""
    ) -> str:
        """[Summary] Packet list (top pane). TSV: No/Time/Src/Dst/Proto/Len/Info. custom_columns: comma-separated fields."""
        columns = [c.strip() for c in custom_columns.split(",")] if custom_columns else None
        return normalize_tool_result(await client.get_packet_list(pcap_file, limit, offset, display_filter, columns))

    @mcp.tool()
    async def wireshark_get_packet_details(pcap_file: str, frame_number: int, layers: str = "") -> str:
        """[Detail] Full JSON for one packet. layers: comma-separated protocol filter (e.g. "ip,tcp,http")."""
        layer_list = [layer.strip() for layer in layers.split(",")] if layers else None
        return normalize_tool_result(await client.get_packet_details(pcap_file, frame_number, layer_list))

    @mcp.tool()
    async def wireshark_get_packet_bytes(pcap_file: str, frame_number: int) -> str:
        """[Bytes] Raw hex/ASCII dump of a single packet."""
        return normalize_tool_result(await client.get_packet_bytes(pcap_file, frame_number))

    @mcp.tool()
    async def wireshark_get_packet_context(pcap_file: str, frame_number: int, count: int = 5) -> str:
        """[Context] Packets surrounding a specific frame (count before and after)."""
        span = max(0, count)
        start = max(1, frame_number - span)
        end = frame_number + span
        limit = (end - start + 1) + 1  # account for the TSV header line
        d_filter = f"frame.number >= {start} && frame.number <= {end}"
        return normalize_tool_result(
            await client.get_packet_list(pcap_file, limit=limit, offset=0, display_filter=d_filter)
        )

    @mcp.tool()
    async def wireshark_read_packets(
        pcap_file: str, limit: int = 100, offset: int = 0, display_filter: str = ""
    ) -> str:
        """[DEPRECATED] JSON packet data. Use get_packet_list + get_packet_details instead."""
        return normalize_tool_result(await client.read_packets_json(pcap_file, limit, display_filter, offset))

    @mcp.tool()
    async def wireshark_extract_fields(
        pcap_file: str, fields: str, display_filter: str = "", limit: int = 100, offset: int = 0
    ) -> str:
        """[Tabular] Extract fields as TSV. fields: comma-separated; limit/offset count lines including the header."""
        field_list = [f.strip() for f in fields.split(",")]
        if index_store is not None:
            indexed = await _extract_from_index(
                index_store, client, pcap_file, field_list, display_filter, limit, offset
            )
            if indexed is not None:
                return normalize_tool_result(indexed)
        return normalize_tool_result(
            await client.extract_fields(pcap_file, field_list, display_filter, limit=limit, offset=offset)
        )

    @mcp.tool()
    async def wireshark_search_packets(
        pcap_file: str,
        match_pattern: str,
        search_type: Literal["string", "hex", "regex"] = "string",
        limit: int = 50,
        scope: Literal["bytes", "details", "filter"] = "bytes",
    ) -> str:
        """[Search] Find packets by content."""
        return normalize_tool_result(
            await client.search_packet_contents(pcap_file, match_pattern, search_type, limit=limit, scope=scope)
        )

    @mcp.tool()
    async def wireshark_follow_stream(
        pcap_file: str,
        stream_index: int,
        protocol: str = "tcp",
        output_mode: str = "ascii",
        limit_lines: int = 500,
        offset_lines: int = 0,
        search_content: str = "",
    ) -> str:
        """[Stream] Reassemble stream with pagination. protocol: tcp|udp|tls|http|http2. output_mode: ascii|hex|raw."""
        return normalize_tool_result(
            await client.follow_stream(
                pcap_file,
                stream_index,
                protocol,
                output_mode,
                limit_lines=limit_lines,
                offset_lines=offset_lines,
                search_content=search_content,
            )
        )


def make_extract_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build extract tools."""

    async def wireshark_extract_http_requests(pcap_file: str, limit: int = 100, offset: int = 0) -> str:
        """[HTTP] HTTP requests as TSV (limit/offset include header)."""
        return normalize_tool_result(
            await client.extract_fields(
                pcap_file,
                ["http.request.method", "http.request.uri", "http.host", "http.user_agent"],
                display_filter="http.request",
                limit=limit,
                offset=offset,
            )
        )

    async def wireshark_extract_dns_queries(pcap_file: str, limit: int = 100, offset: int = 0) -> str:
        """[DNS] DNS queries as TSV (limit/offset include header)."""
        return normalize_tool_result(
            await client.extract_fields(
                pcap_file,
                ["dns.qry.name", "dns.qry.type", "dns.flags.response"],
                display_filter="dns",
                limit=limit,
                offset=offset,
            )
        )

    async def wireshark_export_objects(pcap_file: str, protocol: str, dest_dir: str) -> str:
        """[Export] Extract embedded files from traffic. protocol: 'http'|'smb'|'tftp'|'imf'|'dicom'."""
        return normalize_tool_result(await client.export_objects(pcap_file, protocol, dest_dir))

    async def wireshark_verify_ssl_decryption(pcap_file: str, keylog_file: str) -> str:
        """[TLS] Verify TLS decryption with SSLKEYLOGFILE-format keylog file."""
        return normalize_tool_result(await client.decrypt_ssl(pcap_file, keylog_file))

    return [
        ("wireshark_extract_http_requests", wireshark_extract_http_requests),
        ("wireshark_extract_dns_queries", wireshark_extract_dns_queries),
        ("wireshark_export_objects", wireshark_export_objects),
        ("wireshark_verify_ssl_decryption", wireshark_verify_ssl_decryption),
    ]
