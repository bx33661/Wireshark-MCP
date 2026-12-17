"""End-to-end regression tests running against real tshark with deterministic pcap fixtures."""

import json
import shlex
import shutil
from pathlib import Path

import pytest
from conftest import call_tool_text
from mcp.server import MCPServer

from wireshark_mcp.tools.agents import _run_quick_analysis
from wireshark_mcp.tools.bluetooth import make_ble_protocol_handlers
from wireshark_mcp.tools.envelope import parse_tool_result
from wireshark_mcp.tools.extract import make_extract_tools
from wireshark_mcp.tools.protocol import make_protocol_tools
from wireshark_mcp.tools.security import make_security_tools
from wireshark_mcp.tools.stats import register_stats_tools
from wireshark_mcp.tools.threat import make_threat_tools
from wireshark_mcp.tshark.client import TSharkClient

pytestmark = [
    pytest.mark.real_wireshark,
    pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed"),
]

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "pcaps"


@pytest.fixture(scope="module")
def pcap_fixtures() -> dict[str, str]:
    from fixtures.generate_pcaps import build_all_fixtures

    paths = build_all_fixtures(FIXTURES_DIR)
    return {k: str(v) for k, v in paths.items()}


@pytest.mark.asyncio
async def test_real_pcap_credential_extraction(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    tools = dict(make_security_tools(client))
    pcap = pcap_fixtures["credentials"]

    raw = await tools["wireshark_extract_credentials"](pcap)
    parsed = parse_tool_result(raw)

    assert parsed["success"] is True
    data = parsed["data"]
    assert len(data["findings"]) == 1

    finding = data["findings"][0]
    assert finding["severity"] == "high"
    assert finding["confidence"] == "confirmed"

    evidence = finding["evidence"]
    protocols = {e.get("protocol") for e in evidence}
    assert "HTTP" in protocols
    assert "FTP" in protocols

    # Ensure passwords under 20 chars (admin:secret and 123456) were NOT dropped
    http_ev = next(e for e in evidence if e.get("protocol") == "HTTP")
    assert "admin:" in http_ev["value"]
    assert "secret" not in http_ev["value"]  # masked!

    ftp_ev = next(e for e in evidence if e.get("protocol") == "FTP")
    assert ftp_ev["value"] == "1*****"  # 123456 masked!


@pytest.mark.asyncio
async def test_real_pcap_dns_tunnel_candidate(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    tools = dict(make_threat_tools(client))
    pcap = pcap_fixtures["dns_tunnel"]

    raw = await tools["wireshark_detect_dns_tunnel"](pcap)
    parsed = parse_tool_result(raw)

    assert parsed["success"] is True
    data = parsed["data"]
    assert len(data["findings"]) == 1

    finding = data["findings"][0]
    assert finding["severity"] == "high"
    assert finding["confidence"] == "candidate"
    assert "Candidate DNS tunneling" in finding["observation"]
    assert finding["constraints"]["scanned"] == 27  # 2 normal + 25 exfil
    assert finding["constraints"]["limit"] == 5000


@pytest.mark.asyncio
async def test_real_pcap_port_scan_detection(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    tools = dict(make_threat_tools(client))
    pcap = pcap_fixtures["syn_scan"]

    # Threshold 15: should flag scanner with 25 ports
    raw_hit = await tools["wireshark_detect_port_scan"](pcap, threshold=15)
    parsed_hit = parse_tool_result(raw_hit)
    assert parsed_hit["success"] is True
    finding_hit = parsed_hit["data"]["findings"][0]
    assert finding_hit["severity"] == "high"
    assert "192.168.1.50" in finding_hit["evidence"][0]["value"]

    # Threshold 30: should report clean (only 25 scanned)
    raw_clean = await tools["wireshark_detect_port_scan"](pcap, threshold=30)
    parsed_clean = parse_tool_result(raw_clean)
    assert parsed_clean["success"] is True
    finding_clean = parsed_clean["data"]["findings"][0]
    assert finding_clean["severity"] == "info"
    assert finding_clean["confidence"] == "confirmed"


@pytest.mark.asyncio
async def test_real_pcap_aggregation_and_multivalue(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    mcp = MCPServer("test")
    register_stats_tools(mcp, client)
    pcap = pcap_fixtures["multivalue"]

    raw = await call_tool_text(
        mcp,
        "wireshark_aggregate",
        {
            "pcap_file": pcap,
            "group_by": "ip.src,tcp.dstport",
            "distinct": "http.user_agent",
        },
    )
    parsed = parse_tool_result(raw)
    assert parsed["success"] is True
    data = parsed["data"]
    assert data["matched_packets"] == 1
    assert data["groups_total"] == 1
    group = data["groups"][0]
    assert group["key"]["ip.src"] == "10.1.1.5"
    assert group["key"]["tcp.dstport"] == "80"


@pytest.mark.asyncio
async def test_real_pcap_numeric_aggregation(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    mcp = MCPServer("test")
    register_stats_tools(mcp, client)

    raw = await call_tool_text(
        mcp,
        "wireshark_aggregate",
        {
            "pcap_file": pcap_fixtures["credentials"],
            "group_by": "ip.src",
            "sum_fields": "frame.len",
            "avg_fields": "frame.len",
            "sort_by": "numeric_desc",
            "sort_numeric": "frame.len",
        },
    )
    parsed = parse_tool_result(raw)

    assert parsed["success"] is True
    group = parsed["data"]["groups"][0]
    assert group["key"] == {"ip.src": "192.168.1.10"}
    assert group["numeric"]["frame.len"] == {
        "valid_values": 3,
        "missing_values": 0,
        "invalid_values": 0,
        "sum": 304.0,
        "avg": pytest.approx(304 / 3),
    }


@pytest.mark.asyncio
async def test_real_pcap_empty_capture_handling(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    tools_sec = dict(make_security_tools(client))
    tools_thr = dict(make_threat_tools(client))
    pcap = pcap_fixtures["empty"]

    raw_sec = await tools_sec["wireshark_extract_credentials"](pcap)
    parsed_sec = parse_tool_result(raw_sec)
    assert parsed_sec["success"] is True
    assert parsed_sec["data"]["findings"] == []

    raw_dns = await tools_thr["wireshark_detect_dns_tunnel"](pcap)
    parsed_dns = parse_tool_result(raw_dns)
    assert parsed_dns["success"] is True
    assert parsed_dns["data"]["findings"] == []


@pytest.mark.asyncio
async def test_real_pcap_ble_device_inventory(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    pcap = pcap_fixtures["ble_adv"]

    parsed = parse_tool_result(await handlers["ble_devices"](pcap, limit=50))

    assert parsed["success"] is True
    data = parsed["data"]
    assert parsed["coverage"]["devices"] == 3

    by_addr = {d["address"]: d for d in data["devices"]}
    assert by_addr["a2:d8:30:1e:9f:66"]["frame_count"] == 3
    assert by_addr["a2:d8:30:1e:9f:66"]["address_type"] == "random"
    assert by_addr["a2:d8:30:1e:9f:66"]["pdu_types"] == {"ADV_IND": 2, "SCAN_RSP": 1}
    assert by_addr["a2:d8:30:1e:9f:66"]["names"] == ["TwinLight"]
    assert by_addr["66:55:44:33:22:11"]["address_type"] == "public"
    assert by_addr["66:55:44:33:22:11"]["company_ids"] == ["0x0059"]
    assert by_addr["aa:bb:cc:dd:ee:ff"]["frame_count"] == 2

    assert len(data["shared_name_groups"]) == 1
    group = data["shared_name_groups"][0]
    assert group["device_name"] == "TwinLight"
    assert set(group["addresses"]) == {"a2:d8:30:1e:9f:66", "aa:bb:cc:dd:ee:ff"}


@pytest.mark.asyncio
async def test_real_pcap_ble_scan_activity(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    pcap = pcap_fixtures["ble_adv"]

    parsed = parse_tool_result(await handlers["ble_scan_activity"](pcap, limit=50))

    assert parsed["success"] is True
    scanners = parsed["data"]["scanners"]
    assert len(scanners) == 1
    assert scanners[0]["address"] == "ee:00:11:22:33:44"
    assert scanners[0]["scan_requests"] == 3
    assert scanners[0]["distinct_targets"] == 2
    assert scanners[0]["top_targets"][0]["address"] == "a2:d8:30:1e:9f:66"

    finding = parsed["data"]["findings"][0]
    assert finding["severity"] == "info"
    assert "btle.scanning_address == ee:00:11:22:33:44" in finding["evidence"][0]["filter"]


@pytest.mark.asyncio
async def test_real_pcap_gatt_timeline(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    pcap = pcap_fixtures["ble_gatt"]

    parsed = parse_tool_result(await handlers["ble_gatt_timeline"](pcap, limit=50))

    assert parsed["success"] is True
    data = parsed["data"]
    timeline = data["timeline"]
    assert len(timeline) == 15

    by_frame = {e["frame"]: e for e in timeline}
    # Exchange MTU Request carries neither handle nor value.
    assert by_frame[2]["operation"] == "Exchange MTU Request"
    assert by_frame[2]["handle"] is None
    # Read By Group Type Response: multi-value handles + service table.
    assert by_frame[5]["operation"] == "Read By Group Type Response"
    assert by_frame[5]["handle"] == "0x0001,0x0006"
    # The service UUIDs render into btatt.value on tshark 4.6.x and into
    # btatt.uuid16 on older releases; the service table below is the
    # version-independent assertion of the same fact.
    assert by_frame[5]["value"] in ("0018,0118", None)
    assert [svc["label"] for svc in data["services"]] == [
        "Generic Access (0x1800)",
        "Generic Attribute (0x1801)",
    ]
    # Read By Type Response: handle linked via btatt.handle. The payload renders
    # into btatt.value on tshark 4.6.x and into named/type-aware fields on older
    # releases, so the presence of the response event is what is asserted here.
    assert by_frame[9]["operation"] == "Read By Type Response"
    assert by_frame[9]["handle"] == "0x000b"
    assert by_frame[9]["value"] in ("424c452d464958", None)
    # Characteristic Declaration (0x2803) resolves the Battery Level value handle.
    assert data["handle_map"]["0x000e"] == "Battery Level (0x2a19)"
    assert data["handle_map"]["0x000b"] == "Client Characteristic Configuration (0x2902)"
    # Write Request / Response and Notification.
    assert by_frame[14]["operation"] == "Write Request"
    assert by_frame[14]["handle"] == "0x000c"
    assert by_frame[14]["value"] in ("010203", None)  # rendering is version-sensitive
    # Write Response carries no handle of its own; tshark 4.6 leaves it None
    # while 4.2 request-correlates it to the request's handle (0x000c).
    assert by_frame[15]["handle"] in (None, "0x000c")
    assert by_frame[16]["operation"] == "Handle Value Notification"
    assert by_frame[16]["handle"] == "0x000e"
    assert by_frame[16]["attribute"] == "Battery Level (0x2a19)"
    assert by_frame[16]["service"] == "Generic Attribute (0x1801)"

    summary = data["operation_summary"]
    assert summary["Read By Group Type Request"] == 1
    assert summary["Exchange MTU Request"] == 1


@pytest.mark.asyncio
async def test_real_pcap_ble_connections(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    pcap = pcap_fixtures["ble_gatt"]

    parsed = parse_tool_result(await handlers["ble_connections"](pcap, limit=50))

    assert parsed["success"] is True
    connections = parsed["data"]["connections"]
    assert len(connections) == 1
    session = connections[0]
    assert session["handle"] == "0x000c"
    assert session["connect"]["peer_address"] == "80:a9:97:23:9b:44"
    assert session["connect"]["interval_ms"] == 30.0
    assert session["connect"]["supervision_timeout_ms"] == 720
    assert len(session["parameter_updates"]) == 1
    assert session["parameter_updates"][0]["interval_ms"] == 52.5
    assert session["disconnect"]["reason"] == "Remote User Terminated Connection (0x13)"
    assert session["session_duration_s"] == pytest.approx(0.17)
    assert parsed["data"]["reason_summary"] == {"Remote User Terminated Connection (0x13)": 1}
    # An HCI H4 capture carries no over-the-air CONNECT_IND frames.
    assert parsed["data"]["over_air_connects"] == []
    assert "Remote User Terminated Connection" in parsed["data"]["summary"]


@pytest.mark.asyncio
async def test_real_pcap_ble_tools_on_empty_capture(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    pcap = pcap_fixtures["empty"]

    parsed_devices = parse_tool_result(await handlers["ble_devices"](pcap))
    assert parsed_devices["success"] is True
    assert parsed_devices["data"]["devices"] == []

    parsed_scanners = parse_tool_result(await handlers["ble_scan_activity"](pcap))
    assert parsed_scanners["success"] is True
    assert parsed_scanners["data"]["scanners"] == []

    parsed_gatt = parse_tool_result(await handlers["ble_gatt_timeline"](pcap))
    assert parsed_gatt["success"] is True
    assert parsed_gatt["data"]["timeline"] == []


@pytest.mark.asyncio
async def test_real_pcap_truncated_capture_returns_partial_rows_with_warning(pcap_fixtures: dict[str, str]) -> None:
    """A capture killed mid-packet (tshark exit 14) must yield its dissected
    rows plus the stderr warning instead of an ExecutionError. Real sniffer
    captures get exactly this shape when the capture tool is killed (pkill)."""
    client = TSharkClient()
    pcap = pcap_fixtures["truncated"]

    raw = await client.extract_fields(
        pcap,
        ["frame.number", "dns.qry.name"],
        display_filter="dns",
        limit=10,
    )
    parsed = parse_tool_result(raw)

    assert parsed["success"] is True
    assert "first.example.com" in parsed["data"]
    assert "second.example.com" not in parsed["data"]  # the truncated packet never dissected
    # The warning text is stable across tshark releases (3.x -> 4.6), but the
    # important contract is that the note arrives on stderr at all.
    assert "cut short" in parsed["stderr"]

    # The full tool pipeline must work on a truncated capture end to end.
    tools = dict(make_threat_tools(client))
    tool_result = parse_tool_result(await tools["wireshark_detect_dns_tunnel"](pcap))
    assert tool_result["success"] is True
    finding = tool_result["data"]["findings"][0]
    assert finding["severity"] == "info"  # one clean query is no tunneling signal


@pytest.mark.asyncio
async def test_real_pcap_failed_merge_keeps_the_existing_output(tmp_path: Path) -> None:
    if shutil.which("mergecap") is None:
        pytest.skip("mergecap not installed")
    from fixtures.generate_pcaps import make_ethernet_frame, make_pcap_header, make_pcap_packet, make_udp_packet

    frames = [
        make_ethernet_frame(make_udp_packet("10.0.0.5", "10.0.0.9", 5000, 514, b"syslog %d" % n)) for n in range(5)
    ]
    records = [make_pcap_packet(frame, sec=n) for n, frame in enumerate(frames)]
    # A record claiming 10 MB makes mergecap stop with an error after writing part of the merge.
    damaged_record = records[2][:8] + (10_000_000).to_bytes(4, "little") * 2 + records[2][16:]
    complete, damaged = tmp_path / "complete.pcap", tmp_path / "damaged.pcap"
    complete.write_bytes(make_pcap_header() + b"".join(records))
    damaged.write_bytes(make_pcap_header() + b"".join(records[:2] + [damaged_record] + records[3:]))
    output = tmp_path / "merged.pcap"
    client = TSharkClient(allowed_dirs=[str(tmp_path)])

    merged = json.loads(await client.merge_pcap_files(str(output), [str(complete), str(complete)]))
    saved = output.read_bytes()
    failed = json.loads(await client.merge_pcap_files(str(output), [str(complete), str(damaged)]))

    assert merged["success"] is True
    assert failed["success"] is False
    assert failed["error"]["message"].endswith(f"nothing was saved to {output}")
    assert output.read_bytes() == saved
    assert sorted(path.name for path in tmp_path.iterdir()) == ["complete.pcap", "damaged.pcap", "merged.pcap"]


@pytest.mark.asyncio
async def test_real_pcap_ble_pairing(pcap_fixtures: dict[str, str]) -> None:
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    parsed = parse_tool_result(await handlers["ble_pairing"](pcap_fixtures["ble_pairing"], limit=50))

    assert parsed["success"] is True
    data = parsed["data"]
    assert [e["operation"] for e in data["timeline"]] == [
        "Pairing Request",
        "Pairing Response",
        "Pairing Confirm",
        "Pairing Random",
        "Encryption Information",
        "Master Identification",
        "Identity Information",
        "Identity Address Information",
        "Signing Information",
    ]
    assert data["pairing_method"]["method"] == "Just Works"
    assert data["pairing_method"]["note"] == "no MITM protection requested"
    key_material = data["key_material"]
    assert key_material["ltk"] == "2b7d1c4e9f0a3d685e214a7c0fd8b649"
    assert key_material["ediv"] == "0x3412"  # fixture bytes 12 34 rendered little-endian
    assert "irk" in key_material
    finding = data["findings"][0]
    assert finding["severity"] == "low"
    assert finding["confidence"] == "likely"
    assert "Just Works" in data["summary"]


@pytest.mark.asyncio
async def test_real_pcap_ble_interleaved_connections_and_handle_reuse(tmp_path: Path) -> None:
    """Real dissection must preserve H4 directions, connection epochs and ATT peers."""
    import struct

    from fixtures.generate_pcaps import make_h4_event_packet, make_pcap_header, make_pcap_packet

    def connect(handle: int, peer: str) -> bytes:
        params = bytes.fromhex("0100") + struct.pack("<H", handle) + bytes.fromhex("0000")
        params += bytes.fromhex(peer.replace(":", ""))[::-1] + struct.pack("<HHH", 24, 0, 72) + b"\x05"
        return make_h4_event_packet(1, 0x3E, params)

    def att(handle: int, direction: int, pdu: str) -> bytes:
        payload = bytes.fromhex(pdu)
        l2cap = struct.pack("<HH", len(payload), 4) + payload
        return struct.pack(">IB", direction, 2) + struct.pack("<HH", 0x2000 | handle, len(l2cap)) + l2cap

    frames = [
        connect(12, "11:22:33:44:55:66"),
        connect(13, "aa:bb:cc:dd:ee:ff"),
        att(12, 0, "080100ffff002a"),  # Device Name query
        att(13, 0, "080100ffff192a"),  # Battery Level query, interleaved
        att(12, 1, "0903020041"),
        att(13, 1, "0903020064"),
        att(12, 1, "1b020042"),
        att(13, 1, "1b020063"),
        make_h4_event_packet(1, 5, bytes.fromhex("000c0013")),
        connect(12, "22:33:44:55:66:77"),  # same controller handle, different session
        att(12, 1, "1b02002a"),  # no discovery for this peer: never inherit old labels
    ]
    pcap = tmp_path / "interleaved-h4.pcap"
    pcap.write_bytes(
        make_pcap_header(linktype=201)
        + b"".join(make_pcap_packet(frame, sec=9000, usec=i * 10000) for i, frame in enumerate(frames))
    )
    client = TSharkClient()
    handlers = make_ble_protocol_handlers(client)
    gatt = parse_tool_result(await handlers["ble_gatt_timeline"](str(pcap), 50))
    assert gatt["success"] is True
    events = {e["frame"]: e for e in gatt["data"]["timeline"]}
    assert events[7]["attribute"] == "Device Name (0x2a00)"
    assert events[8]["attribute"] == "Battery Level (0x2a19)"
    assert events[11]["attribute"] is None
    assert events[7]["connection"] != events[8]["connection"]
    assert events[7]["connection"] != events[11]["connection"]

    connections = parse_tool_result(await handlers["ble_connections"](str(pcap), 50))
    assert connections["success"] is True
    sessions = connections["data"]["connections"]
    assert [s["connect"]["frame"] for s in sessions] == [1, 2, 10]
    assert sessions[0]["session_duration_s"] == pytest.approx(0.08)
    assert sessions[1]["disconnect"] is None
    assert sessions[2]["disconnect"] is None
    assert sessions[2]["parameter_updates"] == []


def _page_lines(payload: dict) -> list[str]:
    text = payload["data"]
    assert isinstance(text, str)
    return text.split("\n\n[", 1)[0].splitlines()


@pytest.mark.asyncio
async def test_dns_query_pages_follow_the_advertised_offset(pcap_fixtures: dict[str, str]) -> None:
    """A page footer's `Next: offset` must select the following lines, not the first page again."""
    tool = dict(make_extract_tools(TSharkClient()))["wireshark_extract_dns_queries"]
    full = parse_tool_result(await tool(pcap_fixtures["dns_tunnel"], limit=1000))
    lines = _page_lines(full)
    assert len(lines) > 8

    first = parse_tool_result(await tool(pcap_fixtures["dns_tunnel"], limit=4, offset=0))
    second = parse_tool_result(await tool(pcap_fixtures["dns_tunnel"], limit=4, offset=4))

    assert "Next: offset=4" in first["data"]
    assert _page_lines(first) == lines[0:4]
    assert _page_lines(second) == lines[4:8]
    assert _page_lines(first) != _page_lines(second)


def _one_tcp_segment(path: Path, payload_len: int) -> None:
    from fixtures.generate_pcaps import make_ethernet_frame, make_pcap_header, make_pcap_packet, make_tcp_packet

    frame = make_ethernet_frame(
        make_tcp_packet(
            "172.16.0.1",
            "172.16.0.50",
            39002,
            443,
            0x18,
            payload=b"A" * payload_len,
            seq=1,
            ack=1,
        )
    )
    path.write_bytes(make_pcap_header() + make_pcap_packet(frame, sec=1))


@pytest.mark.asyncio
async def test_oversized_tcp_segment_is_visible_to_quick_analysis(tmp_path: Path) -> None:
    """600 bytes exceeds IPv4's no-SYN MSS of 536; 100 bytes does not. Both are real tshark reads."""
    oversized = tmp_path / "over-mss.pcap"
    small = tmp_path / "under-mss.pcap"
    _one_tcp_segment(oversized, 600)
    _one_tcp_segment(small, 100)
    client = TSharkClient()

    over = json.loads(await _run_quick_analysis(client, str(oversized)))
    under = json.loads(await _run_quick_analysis(client, str(small)))

    assert over["success"] is True
    assert "No notable anomalies" not in over["data"]["report"]
    assert over["data"]["findings"][0]["evidence"][0]["filter"] == "tcp.options.mss.exceeded"
    assert "536" in over["data"]["findings"][0]["next_steps"][0]
    assert "exceeds MSS" not in under["data"]["report"]

    health = json.loads(await dict(make_protocol_tools(client))["wireshark_analyze_tcp_health"](str(oversized)))
    assert health["success"] is True
    assert "(none)" in health["data"]
    assert "ip.src" not in health["data"]
    assert "Mid-stream / No-SYN Streams: 1/1" in health["data"]
    assert "Unidirectional Streams" in health["data"]
    assert "Segments Exceeding Flow MSS: 1 packets" in health["data"]
    assert "max tcp.len=600B" in health["data"]
    assert over["data"]["findings"][0]["reproduce"] == [
        f"tshark -n -r {shlex.quote(str(oversized))} -Y 'tcp.len > 536'"
    ]
    assert over["data"]["findings"][0]["details"]["count"] == 1


@pytest.mark.asyncio
async def test_real_pcap_export_objects_lists_saved_files(tmp_path: Path) -> None:
    from fixtures.generate_pcaps import make_ethernet_frame, make_pcap_header, make_pcap_packet, make_tcp_packet

    client_ip, server_ip = "10.0.0.5", "203.0.113.10"
    request = b"GET /setup.exe HTTP/1.1\r\nHost: files.example\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 12\r\n\r\nhello object"
    packets = [
        make_tcp_packet(client_ip, server_ip, 40000, 80, 0x18, request, seq=1, ack=1),
        make_tcp_packet(server_ip, client_ip, 80, 40000, 0x18, response, seq=1, ack=1 + len(request)),
        make_tcp_packet(client_ip, server_ip, 40000, 80, 0x10, seq=1 + len(request), ack=1 + len(response)),
    ]
    capture = make_pcap_header() + b"".join(make_pcap_packet(make_ethernet_frame(p), sec=1) for p in packets)
    complete, cut_short = tmp_path / "complete.pcap", tmp_path / "cut-short.pcap"
    complete.write_bytes(capture)
    cut_short.write_bytes(capture[:-10])
    cut_in_first_packet = tmp_path / "cut-in-first-packet.pcap"
    cut_in_first_packet.write_bytes(capture[: 24 + 16 + 10])
    dest = tmp_path / "exports"
    client = TSharkClient(allowed_dirs=[str(tmp_path)])

    first = json.loads(await client.export_objects(str(complete), "http", str(dest)))
    second = json.loads(await client.export_objects(str(cut_short), "http", str(dest)))
    third = json.loads(await client.export_objects(str(cut_in_first_packet), "http", str(dest)))

    assert first["data"] == f"Exported 1 http object(s) to {dest}\nsetup.exe (12 bytes)"
    assert second["data"] == f"Exported 1 http object(s) to {dest}\nsetup(1).exe (12 bytes)"
    assert second["truncated"] is True
    assert third["error"]["message"] == "The capture is cut short and no http objects were exported"
    assert sorted(path.name for path in dest.iterdir()) == ["setup(1).exe", "setup.exe"]
    assert (dest / "setup.exe").read_bytes() == (dest / "setup(1).exe").read_bytes() == b"hello object"
