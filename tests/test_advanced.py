"""Tests for advanced analysis tools (decode-as, decryption, stats, forensics)."""

import pytest
from conftest import MockTSharkClient

from wireshark_mcp.tools.envelope import parse_tool_result


class TestDecodeAs:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_with_decode_as(
            "/tmp/test.pcap",
            decode_rules=["tcp.port==8080,http"],
            fields=["frame.number", "ip.src"],
            display_filter="http",
            limit=50,
        )
        assert "-d" in result
        assert "tcp.port==8080,http" in result
        assert "-e" in result
        assert "frame.number" in result

    @pytest.mark.asyncio
    async def test_rejects_empty_rules(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_with_decode_as("/tmp/test.pcap", decode_rules=[], fields=[])
        assert "InvalidParameter" in result


class TestProtocolPrefs:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_with_prefs(
            "/tmp/test.pcap",
            prefs=["tcp.desegment_tcp_streams:TRUE"],
            fields=["frame.number", "ip.src"],
        )
        assert "-o" in result
        assert "tcp.desegment_tcp_streams:TRUE" in result

    @pytest.mark.asyncio
    async def test_rejects_empty_prefs(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_with_prefs("/tmp/test.pcap", prefs=[], fields=[])
        assert "InvalidParameter" in result


class TestDecryptTls:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.decrypt_tls_traffic("/tmp/test.pcap", "/tmp/keylog.txt")
        assert "tls.keylog_file:/tmp/keylog.txt" in result
        assert "http.request.method" in result


class TestDecryptWpa:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.decrypt_wpa_traffic("/tmp/test.pcap", wpa_keys=["mypassword:MySSID"])
        command = parse_tool_result(result)["data"]
        assert "wlan.enable_decryption:TRUE" in command
        # 80211_keys is a two-column UAT: field-key and field-value are separate
        # quoted arguments. Keeping "<pass>:<ssid>" inside the first field makes
        # tshark reject the flag with "80211_keys:1: invalid value".
        assert 'uat:80211_keys:"wpa-pwd","mypassword:MySSID"' in command
        assert 'uat:80211_keys:"wpa-pwd:mypassword:MySSID"' not in command

    @pytest.mark.asyncio
    async def test_escapes_quotes_and_backslashes_in_wpa_key(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.decrypt_wpa_traffic(
            "/tmp/test.pcap",
            wpa_keys=[r'pa"ss\word:My"SSID'],
        )
        command = parse_tool_result(result)["data"]
        assert r'uat:80211_keys:"wpa-pwd","pa\"ss\\word:My\"SSID"' in command

    @pytest.mark.asyncio
    async def test_rejects_empty_keys(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.decrypt_wpa_traffic("/tmp/test.pcap", wpa_keys=[])
        assert "InvalidParameter" in result


class TestExtractFrames:
    @pytest.mark.asyncio
    async def test_rejects_empty_ranges(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.editcap_extract_frames("/tmp/test.pcap", "/tmp/out.pcap", "")
        assert "InvalidParameter" in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "ranges",
        ["-F pcap", "1-", "0", "1;touch /tmp/pwned", "10-2", "1000000001", "9" * 10000],
    )
    async def test_rejects_option_injection(self, mock_client: MockTSharkClient, ranges: str) -> None:
        result = await mock_client.editcap_extract_frames("/tmp/test.pcap", "/tmp/out.pcap", ranges)
        assert "InvalidParameter" in result

    @pytest.mark.asyncio
    async def test_accepts_positive_frames_and_ranges(self, mock_client: MockTSharkClient) -> None:
        await mock_client.editcap_extract_frames("/tmp/test.pcap", "/tmp/out.pcap", "1-10 15 20-30")
        assert mock_client._last_cmd[-3:] == ["1-10", "15", "20-30"]


class TestFlowGraph:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_flow_graph("/tmp/test.pcap", "tcp")
        assert "flow,tcp,network" in result

    @pytest.mark.asyncio
    async def test_rejects_invalid_type(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_flow_graph("/tmp/test.pcap", "invalid")
        assert "Invalid" in result or "error" in result.lower()


class TestIoStatFiltered:
    @pytest.mark.asyncio
    async def test_with_filters(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_io_stat_filtered("/tmp/test.pcap", interval=1, filters=["tcp", "udp"])
        data = parse_tool_result(result)["data"]
        assert "io,stat,1,tcp,udp" in data

    @pytest.mark.asyncio
    async def test_rejects_comma_in_filter(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_io_stat_filtered("/tmp/test.pcap", interval=1, filters=["tcp,udp"])
        parsed = parse_tool_result(result)
        assert not parsed["success"]
        assert parsed["error"]["type"] == "InvalidParameter"

    @pytest.mark.asyncio
    async def test_no_filters(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_io_stat_filtered("/tmp/test.pcap", interval=5)
        assert "io,stat,5" in result


class TestRtpStreams:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_rtp_streams("/tmp/test.pcap")
        assert "rtp,streams" in result


class TestSmbStats:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_smb_stats("/tmp/test.pcap")
        assert "smb,srt" in result


class TestKerberos:
    @pytest.mark.asyncio
    async def test_builds_correct_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.extract_kerberos("/tmp/test.pcap")
        assert "kerberos.msg_type" in result
        assert "kerberos.CNameString" in result
        assert "kerberos.realm" in result


class TestWave1AdvancedSecurityAndCommands:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_pref",
        [
            "tls.debug_file:/tmp/pwn.log",
            "dtls.debug_file:/tmp/pwn.log",
            "tls.keylog_file:/etc/passwd",
            "ssh.keylog_file:/etc/passwd",
            "kerberos.file:/etc/krb5.keytab",
            'uat:rsa_keys:"127.0.0.1","443","http","","/etc/key.pem"',
            "snort.binary:/bin/sh",
            "gui.tlskeylog_command:id",
        ],
    )
    async def test_extract_with_prefs_blocks_dangerous_preferences(
        self, mock_client: MockTSharkClient, bad_pref: str
    ) -> None:
        result = await mock_client.extract_with_prefs("/tmp/test.pcap", [bad_pref], [])
        parsed = parse_tool_result(result)
        assert not parsed["success"]
        assert parsed["error"]["type"] in ("PermissionDenied", "InvalidParameter")
        assert mock_client._commands == []

    @pytest.mark.asyncio
    async def test_decrypt_wpa_tool_percent_encodes_colon_and_percent(self, mock_client: MockTSharkClient) -> None:
        from mcp.server import MCPServer

        from wireshark_mcp.tools.advanced import register_advanced_tools

        mcp = MCPServer("test")
        register_advanced_tools(mcp, mock_client)
        res = await mcp.call_tool(
            "wireshark_decrypt_wpa",
            {
                "pcap_file": "/tmp/test.pcap",
                "wpa_passphrase": "pa:ss%word",
                "ssid": "My:Net%5G",
                "limit": 25,
            },
        )
        content = getattr(res, "content", res)
        text = "".join(getattr(b, "text", "") for b in content)
        assert "pa%3ass%25word:My%3aNet%255G" in text
        assert mock_client._last_limit_lines == 26
        assert mock_client._last_stream_limit is True

    @pytest.mark.asyncio
    async def test_service_response_time_maps_smb_srt_and_rejects_unknown(self, mock_client: MockTSharkClient) -> None:
        ok_res = parse_tool_result(await mock_client.get_service_response_time("/tmp/test.pcap", "smb"))
        assert ok_res["success"]
        assert "-z smb,srt" in ok_res["data"]

        bad_res = parse_tool_result(await mock_client.get_service_response_time("/tmp/test.pcap", "notaproto"))
        assert not bad_res["success"]
        assert bad_res["error"]["type"] == "InvalidParameter"
