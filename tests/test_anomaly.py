"""Tests for anomaly detection tools."""

import pytest
from conftest import MockTSharkClient

from wireshark_mcp.tools.anomaly import _compute_jitter
from wireshark_mcp.tools.formatting import parse_tsv_rows


class TestBeaconDetection:
    """Tests for wireshark_detect_beaconing."""

    @pytest.mark.asyncio
    async def test_beacon_extracts_connection_timing(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_fields(
            "test.pcap",
            ["ip.src", "ip.dst", "tcp.dstport", "frame.time_epoch"],
            display_filter="tcp.flags.syn == 1 && tcp.flags.ack == 0",
            limit=10000,
        )
        assert "frame.time_epoch" in result
        assert "tcp.flags.syn == 1" in result

    @pytest.mark.asyncio
    async def test_beacon_uses_correct_fields(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_fields(
            "test.pcap",
            ["ip.src", "ip.dst", "tcp.dstport", "frame.time_epoch"],
            display_filter="tcp.flags.syn == 1 && tcp.flags.ack == 0",
            limit=10000,
        )
        assert "-e ip.src" in result
        assert "-e ip.dst" in result
        assert "-e tcp.dstport" in result
        assert "-e frame.time_epoch" in result


class TestComputeJitter:
    """Tests for _compute_jitter helper."""

    def test_perfectly_periodic(self) -> None:
        intervals = [1.0, 1.0, 1.0, 1.0, 1.0]
        assert _compute_jitter(intervals) == 0.0

    def test_high_jitter(self) -> None:
        intervals = [0.1, 10.0, 0.5, 8.0, 0.2]
        jitter = _compute_jitter(intervals)
        assert jitter > 0.5

    def test_single_interval(self) -> None:
        assert _compute_jitter([1.0]) == 1.0

    def test_empty_intervals(self) -> None:
        assert _compute_jitter([]) == 1.0

    def test_zero_mean(self) -> None:
        assert _compute_jitter([0.0, 0.0, 0.0]) == 1.0


class TestParseTsvRows:
    """Tests for the shared parse_tsv_rows helper."""

    def test_keeps_header_when_not_skipping(self) -> None:
        data = "col1\tcol2\tcol3\nval1\tval2\tval3\nval4\tval5\tval6"
        rows = parse_tsv_rows(data, skip_header=False, strip_quotes=False)
        assert len(rows) == 3
        assert rows[0] == ["col1", "col2", "col3"]
        assert rows[1] == ["val1", "val2", "val3"]

    def test_skips_header_by_default(self) -> None:
        data = "col1\tcol2\nval1\tval2\nval3\tval4"
        rows = parse_tsv_rows(data)
        assert len(rows) == 2
        assert rows[0] == ["val1", "val2"]

    def test_strips_quotes_by_default(self) -> None:
        data = 'col1\tcol2\n"val1"\t"val2"'
        rows = parse_tsv_rows(data)
        assert rows[0] == ["val1", "val2"]

    def test_skips_comments(self) -> None:
        data = "# comment\ncol1\tcol2\nval1\tval2"
        rows = parse_tsv_rows(data, skip_header=False, strip_quotes=False)
        assert len(rows) == 2

    def test_skips_empty_lines(self) -> None:
        data = "col1\tcol2\n\nval1\tval2\n\n"
        rows = parse_tsv_rows(data, skip_header=False, strip_quotes=False)
        assert len(rows) == 2


class TestExfiltrationDetection:
    """Tests for wireshark_detect_exfiltration."""

    @pytest.mark.asyncio
    async def test_exfil_extracts_outbound_volumes(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_fields(
            "test.pcap",
            ["ip.src", "ip.dst", "tcp.dstport", "tcp.len"],
            display_filter="tcp.len > 0",
            limit=10000,
        )
        assert "tcp.len" in result
        assert "tcp.len > 0" in result

    @pytest.mark.asyncio
    async def test_exfil_surfaces_internal_rfc1918_one_way_bulk_transfer_honestly(self) -> None:
        from unittest.mock import AsyncMock

        from wireshark_mcp.tools.anomaly import make_anomaly_tools
        from wireshark_mcp.tools.envelope import parse_tool_result, success_response

        rows = ["ip.src\tip.dst\ttcp.dstport\ttcp.len\tframe.number\tipv6.src\tipv6.dst"]
        for i in range(10):
            rows.append(f"172.16.0.10\t172.16.0.50\t8443\t530000\t{i + 1}\t\t")
        mock_client = AsyncMock()
        mock_client.extract_fields.side_effect = [success_response("\n".join(rows)), success_response("")]
        tools = dict(make_anomaly_tools(mock_client))
        parsed = parse_tool_result(await tools["wireshark_detect_exfiltration"]("internal.pcapng"))
        assert parsed["success"] is True
        assert parsed["coverage"]["scanned"] == 10
        assert parsed["coverage"]["status"] == "complete"
        [finding] = parsed["data"]["findings"]
        assert finding["severity"] == "info"
        assert finding["details"]["top_internal_transfers"][0]["bytes"] == 5_300_000
        assert "internal/RFC1918" in parsed["data"]["summary"]

    @pytest.mark.asyncio
    async def test_exfil_returns_the_error_when_every_check_fails(self) -> None:
        from unittest.mock import AsyncMock

        from wireshark_mcp.tools.anomaly import make_anomaly_tools
        from wireshark_mcp.tools.envelope import error_response, parse_tool_result, success_response

        missing = error_response("File not found: x.pcap", error_type="FileNotFound")
        mock_client = AsyncMock()
        mock_client.extract_fields.side_effect = [missing, missing]
        tools = dict(make_anomaly_tools(mock_client))
        parsed = parse_tool_result(await tools["wireshark_detect_exfiltration"]("x.pcap"))
        assert parsed["success"] is False
        assert parsed["error"]["type"] == "FileNotFound"

        mock_client.extract_fields.side_effect = [error_response("timed out"), success_response("")]
        parsed = parse_tool_result(await tools["wireshark_detect_exfiltration"]("x.pcap"))
        assert parsed["success"] is True
        assert parsed["coverage"]["failed_checks"] == ["TCP payload volume"]

    @pytest.mark.asyncio
    async def test_exfil_checks_dns_length(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_fields(
            "test.pcap",
            ["ip.src", "dns.qry.name", "dns.qry.name.len"],
            display_filter="dns.qry.name.len > 50",
            limit=1000,
        )
        assert "dns.qry.name.len > 50" in result


class TestAnomalyToolSurface:
    @pytest.mark.asyncio
    async def test_detectors_are_registered(self, mock_client: MockTSharkClient) -> None:
        from wireshark_mcp.tools.anomaly import make_anomaly_tools

        tools = make_anomaly_tools(mock_client)
        tool_names = [name for name, _ in tools]
        assert "wireshark_detect_beaconing" in tool_names
        assert "wireshark_detect_exfiltration" in tool_names
        assert "wireshark_detect_protocol_anomalies" in tool_names
        # The former wireshark_detect_anomalies aggregate re-scanned the pcap through
        # its own detectors and embedded their envelopes as text, so a finding could
        # not be traced to the tshark call that produced it. Callers invoke the
        # detectors directly instead.
        assert "wireshark_detect_anomalies" not in tool_names


class TestProtocolAnomaly:
    """Tests for wireshark_detect_protocol_anomalies."""

    @pytest.mark.asyncio
    async def test_detects_known_protocols_on_nonstandard_ports(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_fields(
            "test.pcap",
            ["ip.src", "ip.dst", "tcp.dstport", "_ws.col.Protocol"],
            display_filter="tcp && !tcp.dstport in {80 443 8080 8443}",
            limit=5000,
        )
        assert "_ws.col.Protocol" in result
        assert "!tcp.dstport in {80 443 8080 8443}" in result

    @pytest.mark.asyncio
    async def test_detects_tls_version_labels_and_ipv6_filters(self) -> None:
        from unittest.mock import AsyncMock

        from wireshark_mcp.tools.anomaly import make_anomaly_tools
        from wireshark_mcp.tools.envelope import parse_tool_result, success_response

        mock_client = AsyncMock()
        mock_client.extract_fields.return_value = success_response(
            "ip.src\tip.dst\ttcp.dstport\t_ws.col.Protocol\tframe.number\tipv6.src\tipv6.dst\n"
            "\t\t9443\tTLSv1.3\t7\t2001:db8::1\t2001:db8::2\n"
        )
        tools = dict(make_anomaly_tools(mock_client))
        parsed = parse_tool_result(await tools["wireshark_detect_protocol_anomalies"]("test.pcap"))
        assert parsed["success"] is True
        [finding] = parsed["data"]["findings"]
        assert finding["evidence"][0]["filter"] == "ipv6.dst == 2001:db8::2 && tcp.dstport == 9443 && tls"
