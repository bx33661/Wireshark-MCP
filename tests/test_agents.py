"""Tests for Agentic Workflow super tools."""

import json

import pytest
from conftest import MockTSharkClient

from wireshark_mcp.tools.agents import _extract_data, _run_quick_analysis
from wireshark_mcp.tools.envelope import success_response
from wireshark_mcp.tools.protocol import make_protocol_tools


class TestHelpers:
    """Tests for shared helper functions."""

    def test_extract_data_success(self) -> None:
        result = success_response("some meaningful data here")
        assert _extract_data(result) == "some meaningful data here"

    def test_extract_data_failure(self) -> None:
        result = json.dumps({"success": False, "error": {"type": "FileNotFound"}})
        assert _extract_data(result) is None

    def test_extract_data_short(self) -> None:
        result = success_response("tiny")
        assert _extract_data(result) is None


class TestQuickAnalysis:
    """Tests for quick analysis super tool."""

    @pytest.mark.asyncio
    async def test_returns_report(self, mock_client: MockTSharkClient) -> None:
        result = await _run_quick_analysis(mock_client, "test.pcap")
        data = json.loads(result)
        assert data["success"]
        output = data["data"]["report"]
        assert "## Quick Analysis" in output

    @pytest.mark.asyncio
    async def test_contains_all_sections(self, mock_client: MockTSharkClient) -> None:
        result = await _run_quick_analysis(mock_client, "test.pcap")
        data = json.loads(result)
        output = data["data"]["report"]
        assert "File Info" in output
        assert "Protocols" in output
        assert "Top Talkers" in output
        assert "Conversations" in output
        assert "Hostnames" in output
        assert "Anomalies" in output

    @pytest.mark.asyncio
    async def test_returns_valid_json(self, mock_client: MockTSharkClient) -> None:
        result = await _run_quick_analysis(mock_client, "test.pcap")
        data = json.loads(result)
        assert "success" in data
        assert data["success"] is True

    @pytest.mark.asyncio
    async def test_mss_expert_note_is_an_anomaly(self, mock_client: MockTSharkClient) -> None:
        """The exact `-z expert` note from a one-way oversized TCP capture."""
        expert = (
            "\nNotes (378)\n=============\n"
            "   Frequency      Group           Protocol  Summary\n"
            "         378   Protocol                TCP  "
            "This packet's length exceeds MSS (common with TSO or incomplete conversations)\n"
        )
        mock_client.get_expert_info = lambda _pcap: _async_text(success_response(expert))  # type: ignore[method-assign]

        result = json.loads(await _run_quick_analysis(mock_client, "fixed1.pcapng"))

        assert result["success"] is True
        assert "No notable anomalies" not in result["data"]["report"]
        assert "x378:" in result["data"]["report"]
        finding = result["data"]["findings"][0]
        assert finding["observation"] == "tshark expert info reports exceeds MSS events."
        assert finding["details"] == {"count": 378}
        assert finding["evidence"][0]["filter"] == "tcp.options.mss.exceeded"
        assert finding["reproduce"] == ["tshark -n -r fixed1.pcapng -Y 'tcp.len > 536'"]
        assert "matches no frames" in finding["next_steps"][0]
        assert "536" in finding["next_steps"][0]


def _async_text(value: str):
    async def _inner(*_args, **_kwargs):
        return value

    return _inner()


class TestTcpHealthIssuesTable:
    """An empty retransmission extract is a header, not a list of bad conversations."""

    @pytest.mark.asyncio
    async def test_header_only_extract_is_not_an_issues_table(self, mock_client: MockTSharkClient) -> None:
        header = "ip.src\tip.dst\ttcp.srcport\ttcp.dstport"
        mock_client.get_packet_list = lambda *_a, **_k: _async_text(success_response("frame.number\tinfo"))  # type: ignore[method-assign]
        mock_client.extract_fields = lambda *_a, **_k: _async_text(  # type: ignore[method-assign]
            success_response(header + "\n\n[Showing 1/1 lines. Next: offset=1]")
        )
        tool = dict(make_protocol_tools(mock_client))["wireshark_analyze_tcp_health"]

        result = json.loads(await tool("fixed1.pcapng"))

        assert result["success"] is True
        assert "ip.src" not in result["data"]
        assert "(none)" in result["data"]

    @pytest.mark.asyncio
    async def test_retransmission_rows_are_kept(self, mock_client: MockTSharkClient) -> None:
        header = "ip.src\tip.dst\ttcp.srcport\ttcp.dstport"
        row = "172.16.0.1\t172.16.0.50\t39002\t443"
        mock_client.get_packet_list = lambda *_a, **_k: _async_text(success_response('frame.number\tinfo\n"2"'))  # type: ignore[method-assign]
        mock_client.extract_fields = lambda *_a, **_k: _async_text(success_response(f"{header}\n{row}"))  # type: ignore[method-assign]
        tool = dict(make_protocol_tools(mock_client))["wireshark_analyze_tcp_health"]

        result = json.loads(await tool("fixed1.pcapng"))

        assert "172.16.0.1" in result["data"]
        assert "(none)" not in result["data"]
