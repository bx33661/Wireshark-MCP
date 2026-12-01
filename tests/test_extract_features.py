"""Tests for extract tools and TSharkClient packet reading methods."""

import pytest
from conftest import MockTSharkClient, call_tool_text
from mcp.server import MCPServer

from wireshark_mcp.tools.envelope import parse_tool_result, success_response
from wireshark_mcp.tools.extract import make_extract_tools
from wireshark_mcp.tools.registry import ToolRegistry


class TestGetPacketList:
    """Tests for get_packet_list command construction."""

    @pytest.mark.asyncio
    async def test_default_columns(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.get_packet_list("test.pcap")
        assert "-e frame.number" in res
        assert "-e _ws.col.Info" in res
        assert "-e _ws.col.Source" in res

    @pytest.mark.asyncio
    async def test_custom_columns(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.get_packet_list("test.pcap", custom_columns=["ip.src", "http.host"])
        assert "-e ip.src" in res
        assert "-e http.host" in res
        assert "-e _ws.col.Info" not in res

    @pytest.mark.asyncio
    async def test_display_filter(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.get_packet_list("test.pcap", display_filter="http")
        assert "-Y http" in res


class TestGetPacketDetails:
    """Tests for get_packet_details command construction."""

    @pytest.mark.asyncio
    async def test_with_layer_filter(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.get_packet_details("test.pcap", 42, included_layers=["ip", "http"])
        assert "-Y frame.number == 42" in res
        assert "-j ip http" in res

    @pytest.mark.asyncio
    async def test_without_layer_filter(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.get_packet_details("test.pcap", 42)
        assert "-Y frame.number == 42" in res
        assert "-j" not in res


class TestExtractFields:
    """Tests for extract_fields command construction."""

    @pytest.mark.asyncio
    async def test_basic_extraction(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.extract_fields("test.pcap", ["ip.src", "ip.dst"])
        assert "-e ip.src" in res
        assert "-e ip.dst" in res
        assert "header=y" in res

    @pytest.mark.asyncio
    async def test_with_filter(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.extract_fields("test.pcap", ["http.host"], display_filter="http.request")
        assert "-Y http.request" in res


class TestSearchPacketContents:
    """Tests for search_packet_contents filter construction."""

    @pytest.mark.asyncio
    async def test_string_search_bytes_scope(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.search_packet_contents("test.pcap", "password", scope="bytes")
        assert 'frame contains "password"' in parse_tool_result(res)["data"]

    @pytest.mark.asyncio
    async def test_regex_search_details_scope(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.search_packet_contents("test.pcap", "pass.*word", search_type="regex", scope="details")
        assert 'frame matches "pass.*word"' in parse_tool_result(res)["data"]

    @pytest.mark.asyncio
    async def test_filter_scope(self, mock_client: MockTSharkClient) -> None:
        res = await mock_client.search_packet_contents("test.pcap", "http.response.code == 200", scope="filter")
        assert "http.response.code == 200" in res


class TestPagedExtractTools:
    """DNS and HTTP extracts must honor the offset their own footer advertises."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("tool_name", "display_filter", "field"),
        [
            ("wireshark_extract_dns_queries", "dns", "dns.qry.name"),
            ("wireshark_extract_http_requests", "http.request", "http.request.method"),
        ],
    )
    async def test_offset_reaches_extract_fields(
        self, mock_client: MockTSharkClient, tool_name: str, display_filter: str, field: str
    ) -> None:
        seen: dict[str, object] = {}

        async def spy(pcap_file, fields, display_filter="", separator="\t", limit=100, offset=0, **_kwargs):
            seen["pcap"] = pcap_file
            seen["fields"] = fields
            seen["filter"] = display_filter
            seen["limit"] = limit
            seen["offset"] = offset
            return success_response('header\n"row"')

        mock_client.extract_fields = spy  # type: ignore[method-assign]
        tool = dict(make_extract_tools(mock_client))[tool_name]

        await tool("demo.pcap", limit=5, offset=5)

        assert seen["offset"] == 5
        assert seen["limit"] == 5
        assert seen["filter"] == display_filter
        assert field in seen["fields"]

    @pytest.mark.asyncio
    async def test_dns_and_http_schemas_accept_offset(self, mock_client: MockTSharkClient) -> None:
        mcp = MCPServer("test")
        ToolRegistry(mcp, mock_client).register()
        tools = {tool.name: tool for tool in await mcp.list_tools()}

        for name in ("wireshark_extract_dns_queries", "wireshark_extract_http_requests"):
            schema = tools[name].input_schema
            assert "offset" in schema["properties"]
            assert "limit" in schema["properties"]

        # The advertised next offset has to be a real argument, not stripped on the way in.
        result = parse_tool_result(
            await call_tool_text(
                mcp, "wireshark_extract_dns_queries", {"pcap_file": "demo.pcap", "limit": 5, "offset": 5}
            )
        )
        assert result["success"] is True
        assert mock_client._last_limit_lines == 5
        assert mock_client._last_offset_lines == 5


@pytest.mark.asyncio
async def test_get_packet_context_bounds_upper_frame_and_header_limit(mock_client: MockTSharkClient) -> None:
    from wireshark_mcp.tools.extract import register_extract_tools

    mcp = MCPServer("test")
    register_extract_tools(mcp, mock_client)
    result = parse_tool_result(
        await call_tool_text(
            mcp, "wireshark_get_packet_context", {"pcap_file": "demo.pcap", "frame_number": 10, "count": 2}
        )
    )
    assert result["success"] is True
    assert "frame.number >= 8 && frame.number <= 12" in mock_client.filters_applied()
    assert mock_client._last_limit_lines == 6

    near_start = parse_tool_result(
        await call_tool_text(
            mcp, "wireshark_get_packet_context", {"pcap_file": "demo.pcap", "frame_number": 2, "count": 5}
        )
    )
    assert near_start["success"] is True
    assert "frame.number >= 1 && frame.number <= 7" in mock_client.filters_applied()
    assert mock_client._last_limit_lines == 8
