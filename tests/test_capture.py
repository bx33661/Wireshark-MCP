"""Tests for capture tools."""

import json

import pytest
from conftest import MockTSharkClient


class TestListInterfaces:
    """Tests for wireshark_list_interfaces."""

    @pytest.mark.asyncio
    async def test_calls_tshark_d(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.list_interfaces()
        assert "-D" in result
        assert mock_client._last_accept_interface_listing is True

    @pytest.mark.asyncio
    async def test_dumpcap_npcap_failure_falls_back_to_tshark_listing(self) -> None:
        dumpcap_error = json.dumps(
            {
                "success": False,
                "error": {
                    "type": "ExecutionError",
                    "message": "Command failed with exit code 2",
                    "details": "wpcap.dll",
                },
            }
        )
        tshark_listing = json.dumps(
            {
                "success": True,
                "data": "1. ciscodump (Cisco remote capture)\n",
                "stderr": "tshark: Unable to load Npcap (wpcap.dll)",
            }
        )

        class Scripted(MockTSharkClient):
            def __init__(self) -> None:
                super().__init__()
                self._scripted = [dumpcap_error, tshark_listing]

            async def _run_command(self, cmd: list[str], *_args: object, **_kwargs: object) -> str:
                self._commands.append(list(cmd))
                self._last_cmd = cmd
                return self._scripted.pop(0)

        client = Scripted()
        payload = json.loads(await client.list_interfaces())

        assert payload["success"] is True
        assert "ciscodump" in payload["data"]
        assert [cmd[0] for cmd in client._commands] == ["dumpcap", "tshark"]
        assert all(cmd[-1] == "-D" for cmd in client._commands)

    @pytest.mark.asyncio
    async def test_interface_listing_keeps_the_error_when_neither_backend_prints_rows(self) -> None:
        failure = json.dumps(
            {"success": False, "error": {"type": "ExecutionError", "message": "Command failed with exit code 2"}}
        )

        class Scripted(MockTSharkClient):
            async def _run_command(self, cmd: list[str], *_args: object, **_kwargs: object) -> str:
                self._commands.append(list(cmd))
                return failure

        client = Scripted()
        payload = json.loads(await client.list_interfaces())

        assert payload["success"] is False
        assert [cmd[0] for cmd in client._commands] == ["dumpcap", "tshark"]


class TestCapturePackets:
    """Tests for capture_packets command construction."""

    @pytest.mark.asyncio
    async def test_basic_capture(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", duration=10)
        assert "-i eth0" in result
        assert "-w /tmp/out.pcap" in result
        assert "duration:10" in result
        assert "filesize:102400" in result

    @pytest.mark.asyncio
    async def test_capture_with_filter(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", capture_filter="port 80")
        assert "-f port 80" in result

    @pytest.mark.asyncio
    async def test_capture_with_packet_count(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", packet_count=100)
        assert "-c 100" in result

    @pytest.mark.asyncio
    async def test_capture_with_ring_buffer(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", ring_buffer="filesize:1024,files:5")
        assert "-b filesize:1024" in result
        assert "-b files:5" in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "ring_buffer",
        [
            "filesize:1024",
            "files:5",
            "filesize:1024,-a:duration:999",
            "filesize:0,files:2",
            "filesize:60000,files:2",
            f"filesize:{'9' * 10000},files:1",
        ],
    )
    async def test_rejects_unsafe_ring_buffer(self, mock_client: MockTSharkClient, ring_buffer: str) -> None:
        result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", ring_buffer=ring_buffer)
        assert "InvalidParameter" in result

    @pytest.mark.asyncio
    async def test_rejects_excessive_capture_limits(self, mock_client: MockTSharkClient) -> None:
        duration_result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", duration=301)
        packet_result = await mock_client.capture_packets("eth0", "/tmp/out.pcap", packet_count=1_000_001)
        assert "InvalidParameter" in duration_result
        assert "InvalidParameter" in packet_result


class TestFilterAndSave:
    """Tests for filter_and_save command construction."""

    @pytest.mark.asyncio
    async def test_basic_filter(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.filter_and_save("input.pcap", "output.pcap", "http")
        assert "-r input.pcap" in result
        assert "-Y http" in result
        assert "-w .partial-" in result


class TestWiresharkCaptureTool:
    @pytest.mark.asyncio
    async def test_capture_tool_rejects_unbounded_and_finds_ring_files(self, tmp_path, mock_client) -> None:
        import json

        from mcp.server import MCPServer

        from wireshark_mcp.tools.utility import register_utility_tools

        mcp = MCPServer("test")
        register_utility_tools(mcp, mock_client)

        bad_res = await mcp.call_tool(
            "wireshark_capture",
            {
                "interface": "eth0",
                "output_file": str(tmp_path / "ring.pcapng"),
                "duration_seconds": 0,
                "packet_count": 0,
                "ring_buffer": "filesize:1024,files:2",
            },
        )
        bad_text = "".join(getattr(b, "text", "") for b in getattr(bad_res, "content", bad_res))
        assert json.loads(bad_text)["error"]["type"] == "InvalidParameter"

        ring_file = tmp_path / "ring_00001_20261201120000.pcapng"
        ring_file.write_bytes(b"pcap")
        ok_res = await mcp.call_tool(
            "wireshark_capture",
            {
                "interface": "eth0",
                "output_file": str(tmp_path / "ring.pcapng"),
                "duration_seconds": 5,
                "ring_buffer": "filesize:1024,files:2",
            },
        )
        ok_text = "".join(getattr(b, "text", "") for b in getattr(ok_res, "content", ok_res))
        parsed = json.loads(ok_text)
        assert parsed["success"] is True
        assert str(ring_file) in parsed["data"]
