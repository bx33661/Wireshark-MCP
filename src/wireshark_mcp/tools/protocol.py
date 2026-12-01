"""Deep protocol analysis tools for Wireshark MCP.

Two shapes live here. `make_protocol_tools` returns tools that stay on the MCP
surface in their own right: they run several tshark passes and score the results,
so they answer a question ("is this TCP session healthy?") rather than "show me
protocol X". `make_protocol_handlers` returns per-protocol extractors that
`analyze.py` exposes through the single `wireshark_analyze_protocol` tool — the
field lists here are the reason that tool exists rather than making the caller
guess field names.
"""

import logging
from typing import Any

from ..tshark.client import TSharkClient
from .bluetooth import make_ble_protocol_handlers
from .envelope import ProtocolHandler, envelope_response, normalize_tool_result, parse_tool_result, success_response
from .findings import Finding, FindingConstraints, FindingEvidence, finalize_findings
from .formatting import CRIT, INFO, OK, WARN, has_tsv_data_rows, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")


def make_protocol_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build the standalone protocol tools (multi-pass diagnostics, not extractors)."""

    async def wireshark_analyze_tcp_health(pcap_file: str) -> str:
        """[TCP] Analyze TCP connection health (retransmissions, dup ACKs, zero window, resets)."""
        limit = 50000
        fields = [
            "ip.src",
            "ip.dst",
            "tcp.srcport",
            "tcp.dstport",
            "tcp.stream",
            "tcp.flags.syn",
            "tcp.flags.reset",
            "tcp.len",
            "tcp.options.mss_val",
            "tcp.analysis.retransmission",
            "tcp.analysis.fast_retransmission",
            "tcp.analysis.duplicate_ack",
            "tcp.analysis.zero_window",
            "tcp.analysis.window_full",
            "tcp.analysis.out_of_order",
            "tcp.analysis.keep_alive",
            "ipv6.src",
            "ipv6.dst",
        ]
        raw = await client.extract_fields(pcap_file, fields, display_filter="tcp", limit=limit)
        wrapped = parse_tool_result(raw)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        is_trunc = wrapped.get("truncated") is True
        text = wrapped.get("data", "")
        counts = {
            "Retransmissions": 0,
            "Fast Retransmissions": 0,
            "Duplicate ACKs": 0,
            "Zero Window": 0,
            "Window Full": 0,
            "TCP Resets": 0,
            "Out-of-Order": 0,
            "Keep-Alive": 0,
        }
        flag_columns = (
            ("Retransmissions", 9),
            ("Fast Retransmissions", 10),
            ("Duplicate ACKs", 11),
            ("Zero Window", 12),
            ("Window Full", 13),
            ("TCP Resets", 6),
            ("Out-of-Order", 14),
            ("Keep-Alive", 15),
        )

        def _flag_set(value: str) -> bool:
            return bool(value and value not in {"0", "False", "false"})

        issue_convs: dict[tuple[str, str, str, str], int] = {}
        legacy_rows: list[str] = []
        streams: dict[str, dict[str, Any]] = {}
        raw_segments: list[tuple[str, int, bool]] = []

        if isinstance(text, str) and text.strip():
            _, rows = tsv_body_and_rows(text, header_hints=("ip.src", "tcp.stream", "tcp.srcport"))
            for parts in rows:
                if not parts or parts[0].startswith("CMD:"):
                    continue
                if len(parts) <= 4:
                    # Preserve 4-column legacy mock rows (src, dst, sport, dport).
                    if len(parts) == 4 and any(parts):
                        legacy_rows.append("\t".join(parts))
                    continue
                if len(parts) < 16:
                    continue
                src = (parts[0] or (parts[16] if len(parts) > 16 else "")).strip()
                dst = (parts[1] or (parts[17] if len(parts) > 17 else "")).strip()
                sport = parts[2].strip()
                dport = parts[3].strip()
                stream_id = parts[4].strip()
                is_v6 = ":" in src or ":" in dst

                has_retrans = _flag_set(parts[9])
                has_issue = has_retrans or _flag_set(parts[12]) or _flag_set(parts[14]) or _flag_set(parts[6])
                for metric_name, idx in flag_columns:
                    if _flag_set(parts[idx]):
                        counts[metric_name] += 1
                if has_retrans or has_issue:
                    conv_key = (src, dst, sport, dport)
                    issue_convs[conv_key] = issue_convs.get(conv_key, 0) + 1

                if stream_id:
                    st = streams.setdefault(
                        stream_id,
                        {"has_syn": False, "directions": set(), "mss": None, "is_v6": is_v6},
                    )
                    if _flag_set(parts[5]):
                        st["has_syn"] = True
                    if src and dst:
                        st["directions"].add((src, sport, dst, dport))
                    mss_raw = parts[8].strip()
                    if mss_raw.isdigit() and st["mss"] is None:
                        st["mss"] = int(mss_raw)
                    try:
                        seg_len = int(parts[7].strip())
                    except ValueError:
                        seg_len = 0
                    if seg_len > 0:
                        raw_segments.append((stream_id, seg_len, is_v6))

        exceeds_mss = 0
        max_tcp_len = 0
        for stream_id, seg_len, is_v6 in raw_segments:
            st = streams[stream_id]
            eff_mss = st["mss"] if st["mss"] is not None else (1220 if is_v6 else 536)
            if seg_len > eff_mss:
                exceeds_mss += 1
            if seg_len > max_tcp_len:
                max_tcp_len = seg_len

        no_syn_streams = sum(1 for st in streams.values() if not st["has_syn"])
        unidir_streams = sum(1 for st in streams.values() if len(st["directions"]) <= 1)

        results: list[str] = []
        suffix = "+" if is_trunc else ""
        for name, count in counts.items():
            severity = OK
            if count > 0:
                severity = INFO
            if count > 50:
                severity = WARN
            if count > 200:
                severity = CRIT
            results.append(f"  {severity} {name}: {count}{suffix} packets")

        if streams:
            total_streams = len(streams)
            no_syn_marker = WARN if no_syn_streams > 0 else OK
            unidir_marker = WARN if unidir_streams > 0 else OK
            mss_marker = WARN if exceeds_mss > 0 else OK
            results.append(f"  {no_syn_marker} Mid-stream / No-SYN Streams: {no_syn_streams}/{total_streams}")
            results.append(
                f"  {unidir_marker} Unidirectional Streams (single-sided, no peer packets): {unidir_streams}/{total_streams}"
            )
            mss_note = f" (max tcp.len={max_tcp_len}B; TSO/GRO offload or unnegotiated MSS)" if exceeds_mss > 0 else ""
            results.append(f"  {mss_marker} Segments Exceeding Flow MSS: {exceeds_mss} packets{mss_note}")

        results.append("\n--- Top Conversations with Issues ---")
        if legacy_rows:
            results.extend(legacy_rows[:20])
        elif issue_convs:
            for (src, dst, sport, dport), n in sorted(issue_convs.items(), key=lambda x: x[1], reverse=True)[:20]:
                results.append(f"  {src}:{sport} -> {dst}:{dport} ({n} issue packet(s))")
        else:
            results.append("  (none)")

        if is_trunc:
            return envelope_response(
                "\n".join(results),
                coverage={"status": "partial", "limit": limit},
                truncated=True,
                warnings=[f"TCP health single-pass scan reached the {limit}-packet ceiling."],
            )
        return success_response("\n".join(results))

    async def wireshark_detect_arp_spoofing(pcap_file: str) -> str:
        """[ARP] Detect potential ARP spoofing (duplicate IP-MAC, gratuitous floods, reply storms)."""
        limit = 5000
        arp_result = await client.extract_fields(
            pcap_file,
            ["arp.src.hw_mac", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.opcode", "frame.number"],
            display_filter="arp",
            limit=limit,
        )
        wrapped = parse_tool_result(arp_result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)
        truncated = wrapped.get("truncated") is True

        ip_to_macs: dict[str, set[str]] = {}
        mac_to_ips: dict[str, set[str]] = {}
        first_frame: dict[tuple[str, str], int] = {}
        arp_reply_count = 0
        gratuitous_count = 0
        total = 0

        data = wrapped.get("data", "")
        _, rows = (
            tsv_body_and_rows(data, header_hints=("arp.src.hw_mac", "frame.number"))
            if isinstance(data, str)
            else ("", [])
        )
        for parts in rows:
            if len(parts) < 4:
                continue
            total += 1
            mac, src_ip, dst_ip, opcode = parts[:4]
            frame = parts[4] if len(parts) > 4 else ""
            # Ignore RFC 5227 ARP probes (0.0.0.0) so DHCP/DAD conflicts do not trigger false spoofing alerts.
            valid_src_ip = bool(src_ip and src_ip != "0.0.0.0")  # nosec B104
            if mac and valid_src_ip:
                ip_to_macs.setdefault(src_ip, set()).add(mac)
                mac_to_ips.setdefault(mac, set()).add(src_ip)
                if frame.isdigit():
                    first_frame.setdefault((src_ip, mac), int(frame))
            if opcode == "2":
                arp_reply_count += 1
            if valid_src_ip and src_ip == dst_ip:
                gratuitous_count += 1

        constraints = FindingConstraints(scanned=total, limit=limit, truncated=truncated)
        findings: list[Finding] = []
        suspicious_ips = {ip: macs for ip, macs in ip_to_macs.items() if len(macs) > 1}
        for ip, macs in sorted(suspicious_ips.items()):
            findings.append(
                Finding(
                    observation=f"IP {ip} was claimed by {len(macs)} MAC addresses: {', '.join(sorted(macs))}.",
                    severity="high",
                    # Failover pairs (VRRP/HSRP) and DHCP reassignment produce the same pattern.
                    confidence="candidate",
                    category="arp_spoofing",
                    evidence=[
                        FindingEvidence(
                            frame=first_frame.get((ip, mac)),
                            protocol="ARP",
                            filter=f"arp.src.proto_ipv4 == {ip} && arp.src.hw_mac == {mac}",
                            description=f"{mac} claims {ip}",
                        )
                        for mac in sorted(macs)
                    ],
                    constraints=constraints,
                    next_steps=[
                        "Check whether the MACs belong to a known failover pair or a DHCP lease change.",
                        "Compare timing: a spoofer usually answers right after the legitimate host.",
                    ],
                )
            )
        if arp_reply_count > 100:
            findings.append(
                Finding(
                    observation=f"High ARP reply count ({arp_reply_count}); possible ARP storm or poisoning attempt.",
                    severity="medium",
                    confidence="candidate",
                    category="arp_spoofing",
                    evidence=[FindingEvidence(protocol="ARP", filter="arp.opcode == 2", value=str(arp_reply_count))],
                    constraints=constraints,
                    next_steps=["Group replies by arp.src.hw_mac with wireshark_aggregate to find the sender."],
                )
            )
        finalize_findings("wireshark_detect_arp_spoofing", pcap_file, findings)

        results: list[str] = [
            f"Total ARP packets: {total}",
            f"ARP replies: {arp_reply_count}",
            f"Gratuitous ARP: {gratuitous_count}",
        ]
        if not total:
            results.insert(0, "No ARP traffic found in this capture.")
        if suspicious_ips:
            results.append(f"{CRIT} {len(suspicious_ips)} IP(s) have multiple MAC addresses!")
        elif total:
            results.append(f"{OK} No IP-to-MAC conflicts detected.")
        multi_ip_macs = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 3}
        for mac, ips in multi_ip_macs.items():
            results.append(f"{INFO} MAC {mac} claims {len(ips)} IPs (possible router or scanner)")
        if arp_reply_count > 100:
            results.append(f"{WARN} High ARP reply count ({arp_reply_count}), possible ARP storm.")
        if gratuitous_count > 10:
            results.append(f"{INFO} Gratuitous ARP count is elevated ({gratuitous_count}).")

        return envelope_response(
            data={"findings": findings, "summary": "\n".join(results)},
            scope={"pcap_file": pcap_file, "filter": "arp"},
            coverage={"status": "partial" if truncated else "complete", "scanned": total, "limit": limit},
            truncated=truncated or None,
            warnings=[f"ARP rows hit the limit of {limit}; conflicts later in the capture may be missing."]
            if truncated
            else None,
        )

    return [
        ("wireshark_analyze_tcp_health", wireshark_analyze_tcp_health),
        ("wireshark_detect_arp_spoofing", wireshark_detect_arp_spoofing),
    ]


def make_protocol_handlers(client: TSharkClient) -> dict[str, ProtocolHandler]:
    """Build per-protocol extractors for `wireshark_analyze_protocol`."""

    def _reply(text: str, *, truncated: bool = False) -> str:
        if truncated:
            return envelope_response(text, coverage={"status": "partial"}, truncated=True)
        return success_response(text)

    async def _tls_handshakes(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "tls.handshake.version",
            "tls.handshake.ciphersuite",
            "tls.handshake.extensions_server_name",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="tls.handshake.type == 1",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        # Also try to get Server Hello info for cipher suite negotiated
        server_fields = [
            "ip.src",
            "ip.dst",
            "tls.handshake.version",
            "tls.handshake.ciphersuite",
        ]
        server_result = await client.extract_fields(
            pcap_file,
            server_fields,
            display_filter="tls.handshake.type == 2",
            limit=limit,
        )
        server_wrapped = parse_tool_result(server_result)

        has_client = has_tsv_data_rows(wrapped.get("data", ""))
        has_server = bool(server_wrapped["success"]) and has_tsv_data_rows(server_wrapped.get("data", ""))
        if not has_client and not has_server:
            return success_response("No TLS handshake traffic found in this capture.")

        output_parts = ["Client Hello (TLS Handshakes)"]
        output_parts.append(wrapped.get("data", "No data") if has_client else "No Client Hello rows")

        if has_server:
            output_parts.append("\nServer Hello (Negotiated Parameters)")
            output_parts.append(server_wrapped.get("data", "No data"))

        any_trunc = (wrapped.get("truncated") is True) or (
            bool(server_wrapped["success"]) and server_wrapped.get("truncated") is True
        )
        return _reply("\n".join(output_parts), truncated=any_trunc)

    async def _smtp(pcap_file: str, limit: int) -> str:
        smtp_result = await client.extract_fields(
            pcap_file,
            ["ip.src", "ip.dst", "smtp.req.parameter", "smtp.rsp.parameter"],
            display_filter="smtp",
            limit=limit,
        )
        wrapped = parse_tool_result(smtp_result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No SMTP traffic found in this capture.")

        output_parts = [data]
        any_trunc = wrapped.get("truncated") is True

        mail_from = await client.extract_fields(
            pcap_file,
            ["smtp.req.parameter"],
            display_filter='smtp.req.command == "MAIL"',
            limit=limit,
        )
        from_wrapped = parse_tool_result(mail_from)
        if from_wrapped["success"]:
            from_data = from_wrapped.get("data", "")
            if isinstance(from_data, str) and has_tsv_data_rows(from_data):
                output_parts.append("\n--- Senders (MAIL FROM) ---")
                output_parts.append(from_data)
                any_trunc = any_trunc or (from_wrapped.get("truncated") is True)

        rcpt_to = await client.extract_fields(
            pcap_file,
            ["smtp.req.parameter"],
            display_filter='smtp.req.command == "RCPT"',
            limit=limit,
        )
        to_wrapped = parse_tool_result(rcpt_to)
        if to_wrapped["success"]:
            to_data = to_wrapped.get("data", "")
            if isinstance(to_data, str) and has_tsv_data_rows(to_data):
                output_parts.append("\n--- Recipients (RCPT TO) ---")
                output_parts.append(to_data)
                any_trunc = any_trunc or (to_wrapped.get("truncated") is True)

        return _reply("\n".join(output_parts), truncated=any_trunc)

    async def _dhcp(pcap_file: str, limit: int) -> str:
        # Wireshark renamed the BOOTP dissector to DHCP in 3.0, so `dhcp.*` is the
        # current spelling and `bootp.*` is rejected outright by any tshark since then.
        # Current name first: the legacy pass is kept only for pre-3.0 tshark, and
        # trying it first cost every modern caller a failed subprocess.
        dhcp_result = await client.extract_fields(
            pcap_file,
            [
                "dhcp.type",
                "dhcp.hw.mac_addr",
                "dhcp.ip.your",
                "dhcp.ip.server",
                "dhcp.option.hostname",
                "dhcp.option.dhcp",
                "dhcp.option.requested_ip_address",
                "dhcp.option.domain_name_server",
            ],
            display_filter="dhcp",
            limit=limit,
        )
        wrapped = parse_tool_result(dhcp_result)
        if not wrapped["success"]:
            dhcp_result = await client.extract_fields(
                pcap_file,
                [
                    "bootp.type",
                    "bootp.hw.mac_addr",
                    "bootp.ip.your",
                    "bootp.ip.server",
                    "bootp.option.hostname",
                    "bootp.option.dhcp",
                    "bootp.option.requested_ip_address",
                    "bootp.option.domain_name_server",
                ],
                display_filter="bootp",
                limit=limit,
            )
            wrapped = parse_tool_result(dhcp_result)

        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No DHCP traffic found in this capture.")

        return _reply(data, truncated=wrapped.get("truncated") is True)

    async def _quic(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "udp.dstport",
            "quic.version",
            "quic.connection.number",
            "tls.handshake.extensions_server_name",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="quic",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No QUIC traffic found in this capture.")

        output_parts = [f"QUIC connections (up to {limit}):"]
        output_parts.append(data)
        any_trunc = wrapped.get("truncated") is True

        h3_result = await client.extract_fields(
            pcap_file,
            ["ip.src", "ip.dst", "http3.frame_type"],
            display_filter="http3",
            limit=50,
        )
        h3_wrapped = parse_tool_result(h3_result)
        if h3_wrapped["success"]:
            h3_data = h3_wrapped.get("data", "")
            if isinstance(h3_data, str) and has_tsv_data_rows(h3_data):
                output_parts.append("\nHTTP/3 frames:")
                output_parts.append(h3_data)
                any_trunc = any_trunc or (h3_wrapped.get("truncated") is True)

        return _reply("\n".join(output_parts), truncated=any_trunc)

    async def _websocket(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "websocket.opcode",
            "websocket.payload_length",
            "websocket.mask",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="websocket",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No WebSocket traffic found in this capture.")

        _, rows = tsv_body_and_rows(data, header_hints=("websocket.opcode", "ip.src"))
        text_frames = 0
        binary_frames = 0
        close_frames = 0
        for parts in rows:
            opcode = parts[3] if len(parts) > 3 else ""
            if opcode in {"1", "0x1", "0x01"}:
                text_frames += 1
            elif opcode in {"2", "0x2", "0x02"}:
                binary_frames += 1
            elif opcode in {"8", "0x8", "0x08"}:
                close_frames += 1

        output_parts = [
            f"Total WebSocket frames: {len(rows)}",
            f"  Text: {text_frames}, Binary: {binary_frames}, Close: {close_frames}",
            "",
            data,
        ]
        return _reply("\n".join(output_parts), truncated=wrapped.get("truncated") is True)

    async def _mqtt(pcap_file: str, limit: int) -> str:
        # Field union of the former wireshark_analyze_mqtt and wireshark_analyze_mqtt_deep,
        # which filtered on the same `mqtt` protocol and differed only in columns.
        fields = [
            "ip.src",
            "ip.dst",
            "mqtt.msgtype",
            "mqtt.topic",
            "mqtt.qos",
            "mqtt.clientid",
            "mqtt.ver",
            "mqtt.prop_key",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="mqtt",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No MQTT traffic found in this capture.")

        _, rows = tsv_body_and_rows(data, header_hints=("mqtt.msgtype", "ip.src"))
        msg_types: dict[str, int] = {}
        topics: dict[str, int] = {}
        client_ids: set[str] = set()
        versions: set[str] = set()

        for parts in rows:
            if len(parts) >= 3:
                msgtype = parts[2]
                topic = parts[3] if len(parts) > 3 else ""
                clientid = parts[5] if len(parts) > 5 else ""
                ver = parts[6] if len(parts) > 6 else ""

                if msgtype:
                    msg_types[msgtype] = msg_types.get(msgtype, 0) + 1
                if topic:
                    topics[topic] = topics.get(topic, 0) + 1
                if clientid:
                    client_ids.add(clientid)
                if ver:
                    versions.add(ver)

        output_parts = [f"Total MQTT messages: {len(rows)}"]

        if msg_types:
            output_parts.append("\nMessage type distribution:")
            for mtype, count in sorted(msg_types.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  Type {mtype}: {count}")

        if topics:
            output_parts.append(f"\nUnique topics: {len(topics)}")
            output_parts.append("Top topics:")
            for topic, count in sorted(topics.items(), key=lambda x: x[1], reverse=True)[:10]:
                output_parts.append(f"  {topic} ({count})")

        if client_ids:
            output_parts.append(f"\n{INFO} Client IDs: {', '.join(sorted(client_ids))}")

        if versions:
            output_parts.append(f"{INFO} Protocol versions: {', '.join(sorted(versions))}")

        output_parts.append("")
        output_parts.append(data)
        any_trunc = wrapped.get("truncated") is True

        sub_result = await client.extract_fields(
            pcap_file,
            ["ip.src", "mqtt.topic", "mqtt.sub.qos"],
            display_filter="mqtt.msgtype == 8",
            limit=limit,
        )
        sub_wrapped = parse_tool_result(sub_result)
        if sub_wrapped["success"]:
            sub_data = sub_wrapped.get("data", "")
            if isinstance(sub_data, str) and has_tsv_data_rows(sub_data):
                output_parts.append(f"\n{INFO} SUBSCRIBE Requests (msgtype 8):")
                output_parts.append(sub_data)
                any_trunc = any_trunc or (sub_wrapped.get("truncated") is True)

        return _reply("\n".join(output_parts), truncated=any_trunc)

    async def _grpc(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "http2.header.value",
            "grpc.message_length",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="grpc",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            h2_result = await client.extract_fields(
                pcap_file,
                ["ip.src", "ip.dst", "http2.headers.path", "http2.headers.content_type"],
                display_filter='http2 and http2.headers.content_type contains "grpc"',
                limit=limit,
            )
            h2_wrapped = parse_tool_result(h2_result)
            if not h2_wrapped["success"]:
                return normalize_tool_result(wrapped)
            data = h2_wrapped.get("data", "")
            if not isinstance(data, str) or not has_tsv_data_rows(data):
                return success_response("No gRPC traffic found in this capture.")
            return _reply(f"gRPC over HTTP/2:\n{data}", truncated=h2_wrapped.get("truncated") is True)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No gRPC traffic found in this capture.")

        return _reply(f"gRPC messages (up to {limit}):\n{data}", truncated=wrapped.get("truncated") is True)

    def _make_simple_extractor(
        fields: list[str],
        display_filter: str,
        empty_msg: str,
        header_tmpl: str,
    ) -> ProtocolHandler:
        async def _extractor(pcap_file: str, limit: int) -> str:
            result = await client.extract_fields(
                pcap_file,
                fields,
                display_filter=display_filter,
                limit=limit,
            )
            wrapped = parse_tool_result(result)
            if not wrapped["success"]:
                return normalize_tool_result(wrapped)

            data = wrapped.get("data", "")
            if not isinstance(data, str) or not has_tsv_data_rows(data):
                return success_response(empty_msg)

            return _reply(header_tmpl.format(limit=limit, data=data), truncated=wrapped.get("truncated") is True)

        return _extractor

    handlers: dict[str, ProtocolHandler] = {
        "tls_handshakes": _tls_handshakes,
        "smtp": _smtp,
        "dhcp": _dhcp,
        "quic": _quic,
        "websocket": _websocket,
        "mqtt": _mqtt,
        "grpc": _grpc,
        "ble": _make_simple_extractor(
            [
                "btle.advertising_address",
                "btle.data_header.llid",
                "btle.length",
                "btatt.opcode",
                "btatt.handle",
                "btl2cap.cid",
            ],
            "btle",
            "No Bluetooth LE traffic found in this capture.",
            "Bluetooth LE packets (up to {limit}):\n{data}",
        ),
        "wifi": _make_simple_extractor(
            [
                "wlan.sa",
                "wlan.da",
                "wlan.bssid",
                "wlan.fc.type_subtype",
                "wlan.ssid",
                "wlan.rsn.akms.type",
            ],
            "wlan.fc.type == 0",
            "No 802.11 management frames found in this capture.",
            "802.11 management frames (up to {limit}):\n{data}",
        ),
        "wireguard": _make_simple_extractor(
            [
                "ip.src",
                "ip.dst",
                "udp.dstport",
                "wg.type",
                "wg.sender",
                "wg.receiver",
            ],
            "wg",
            "No WireGuard traffic found in this capture.",
            "WireGuard sessions (up to {limit}):\n{data}",
        ),
        "doh": _make_simple_extractor(
            [
                "ip.src",
                "ip.dst",
                "http2.header.value",
            ],
            'http2.header.name == "content-type" && http2.header.value contains "dns"',
            "No DNS-over-HTTPS traffic found in this capture.",
            f"{WARN} DNS-over-HTTPS detected (up to {{limit}}):\n{{data}}",
        ),
        "icmp_tunnel": _make_simple_extractor(
            [
                "ip.src",
                "ip.dst",
                "icmp.type",
                "data.len",
            ],
            "icmp && data.len > 48",
            "No large ICMP payloads found in this capture.",
            f"{WARN} ICMP tunneling indicators (up to {{limit}}):\n{{data}}",
        ),
    }

    # BLE protocol recipes: deep aggregations (device grouping, scanner fan-out,
    # service-table resolution, per-handle session accounting) live in the
    # bluetooth module but register through this dispatcher like any protocol.
    handlers.update(make_ble_protocol_handlers(client))

    return handlers
