"""Anomaly detection tools for Wireshark MCP — statistical and heuristic analysis."""

import asyncio
import ipaddress
import logging
import statistics
from typing import Any

from ..tshark.client import TSharkClient
from .envelope import envelope_response, normalize_tool_result, parse_tool_result
from .findings import Finding, FindingConstraints, FindingEvidence, finalize_findings
from .formatting import CRIT, OK, WARN, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")


def _compute_jitter(intervals: list[float]) -> float:
    """Compute jitter coefficient (stddev / mean). Lower = more periodic."""
    if len(intervals) < 2:
        return 1.0
    mean = statistics.mean(intervals)
    if mean == 0:
        return 1.0
    return statistics.stdev(intervals) / mean


def _rows(data: str, *header_hints: str) -> list[list[str]]:
    """Strip any pagination footer and return unquoted data rows."""
    _, rows = tsv_body_and_rows(data, header_hints=header_hints)
    return rows


def _cell(row: list[str], index: int) -> str:
    return row[index] if len(row) > index else ""


def _ip_cell(row: list[str], primary_idx: int, v6_idx: int) -> str:
    """Return innermost IPv4/IPv6 value, falling back to trailing ipv6 column."""
    raw = _cell(row, primary_idx) or _cell(row, v6_idx)
    if "," in raw:
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        return parts[-1] if parts else ""
    return raw


def _escape_dfilter_str(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _ip_expr(field_base: str, ip: str) -> str:
    field = f"ipv6.{field_base}" if ":" in ip else f"ip.{field_base}"
    return f"{field} == {ip}"


def _anomaly_protocol_filter(protocol: str) -> tuple[str, str] | None:
    upper = protocol.upper()
    if upper == "HTTP":
        return "HTTP", "http"
    if upper in {"HTTP2", "HTTP/2"}:
        return "HTTP/2", "http2"
    if upper.startswith(("TLS", "SSL")):
        return "TLS", "tls"
    return None


def _frame(value: str) -> int | None:
    return int(value) if value.isdigit() else None


_PRIVATE_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_private_or_local(ip_str: str) -> bool:
    """Return True when ip_str falls inside RFC1918, loopback, link-local, or ULA ranges."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_OR_LOCAL_NETS)


BEACON_FILTER = "tcp.flags.syn == 1 && tcp.flags.ack == 0"
BEACON_LIMIT = 10000
TCP_PAYLOAD_FILTER = "tcp.len > 0"
EXTERNAL_TCP_FILTER = (
    "tcp && !ip.dst == 10.0.0.0/8 && !ip.dst == 172.16.0.0/12 && !ip.dst == 192.168.0.0/16 "
    "&& !ip.dst == 127.0.0.0/8 && !ipv6.dst == fc00::/7 && !ipv6.dst == fe80::/10 && !ipv6.dst == ::1/128"
)
LONG_DNS_FILTER = "dns.flags.response == 0 && dns.qry.name.len > 50"
LONG_DNS_LIMIT = 1000
NONSTANDARD_PORT_FILTER = (
    "tcp && !(tcp.dstport == 80 || tcp.dstport == 443 || tcp.dstport == 8080 || tcp.dstport == 8443)"
)


def make_anomaly_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build anomaly detection tools."""

    async def wireshark_detect_beaconing(pcap_file: str, min_connections: int = 10, max_jitter: float = 0.2) -> str:
        """[Anomaly] Detect periodic communication patterns (C2 beacons) by analyzing connection timing intervals and jitter."""
        fields = ["ip.src", "ip.dst", "tcp.dstport", "frame.time_epoch", "frame.number", "ipv6.src", "ipv6.dst"]
        result = await client.extract_fields(pcap_file, fields, display_filter=BEACON_FILTER, limit=BEACON_LIMIT)
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)
        truncated = wrapped.get("truncated") is True
        scope = {"pcap_file": pcap_file, "filter": BEACON_FILTER, "min_connections": min_connections}

        data = wrapped.get("data", "")
        data_rows = _rows(data, "ip.src", "frame.time_epoch") if isinstance(data, str) else []

        # Group connection attempts by (src, dst, port), keeping the first frame as an anchor.
        groups: dict[tuple[str, str, str], list[float]] = {}
        first_frames: dict[tuple[str, str, str], int | None] = {}
        for row in data_rows:
            if len(row) < 4:
                continue
            try:
                epoch = float(_cell(row, 3))
            except ValueError:
                continue
            src = _ip_cell(row, 0, 5)
            dst = _ip_cell(row, 1, 6)
            port = _cell(row, 2)
            if not src or not dst or not port:
                continue
            key = (src, dst, port)
            groups.setdefault(key, []).append(epoch)
            first_frames.setdefault(key, _frame(_cell(row, 4)))

        findings: list[Finding] = []
        for (src, dst, port), timestamps in groups.items():
            if len(timestamps) < min_connections:
                continue
            timestamps.sort()
            intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            jitter = _compute_jitter(intervals)
            if jitter > max_jitter:
                continue
            mean_interval = statistics.mean(intervals)
            findings.append(
                Finding(
                    observation=(
                        f"Periodic connections from {src} to {dst}:{port}: {len(timestamps)} SYNs, "
                        f"mean interval {mean_interval:.3f}s, jitter {jitter:.4f}."
                    ),
                    severity="medium",
                    # Regular timing alone is consistent with benign polling; very tight
                    # timing over many attempts is stronger but still not proof of C2.
                    confidence="likely" if jitter <= 0.05 and len(timestamps) >= 2 * min_connections else "candidate",
                    evidence=[
                        FindingEvidence(
                            frame=first_frames.get((src, dst, port)),
                            protocol="TCP",
                            filter=(
                                f"{_ip_expr('src', src)} && {_ip_expr('dst', dst)} && "
                                f"tcp.dstport == {port} && {BEACON_FILTER}"
                            ),
                            description=f"{len(timestamps)} connection attempts at ~{mean_interval:.3f}s intervals",
                        )
                    ],
                    constraints={"scanned": len(data_rows), "limit": BEACON_LIMIT, "truncated": truncated},
                    next_steps=[
                        "Check whether the destination and interval match known software update or telemetry services.",
                        "Inspect one session with wireshark_follow_stream before treating it as command and control.",
                    ],
                    details={
                        "src": src,
                        "dst": dst,
                        "port": port,
                        "connections": len(timestamps),
                        "mean_interval_sec": round(mean_interval, 3),
                        "jitter": round(jitter, 4),
                        "periodicity_score": round(1.0 - jitter, 4),
                    },
                )
            )
        findings.sort(key=lambda item: item["details"]["periodicity_score"], reverse=True)
        finalize_findings("wireshark_detect_beaconing", pcap_file, findings, "beaconing")

        eligible = sum(1 for ts in groups.values() if len(ts) >= min_connections)
        summary = [
            "Beacon Detection Analysis",
            f"Total connection groups analyzed: {len(groups)}",
            f"Groups meeting threshold (>= {min_connections} connections): {eligible}",
        ]
        if findings:
            summary.append(f"{CRIT} {len(findings)} potential beacon(s) detected (jitter <= {max_jitter}).")
        elif not data_rows:
            summary.append(f"{OK} No SYN-only packets found for beacon analysis.")
        else:
            summary.append(f"{OK} No beaconing patterns detected (jitter threshold: {max_jitter})")
        return envelope_response(
            data={"findings": findings, "summary": "\n".join(summary)},
            scope=scope,
            coverage={
                "status": "partial" if truncated else "complete",
                "scanned": len(data_rows),
                "limit": BEACON_LIMIT,
            },
            truncated=truncated or None,
            warnings=[f"SYN rows hit the limit of {BEACON_LIMIT}; intervals may be incomplete."] if truncated else None,
        )

    async def wireshark_detect_exfiltration(pcap_file: str, limit: int = 10000) -> str:
        """[Anomaly] Detect data exfiltration (large outbound transfers, DNS length anomalies, non-standard ports)."""
        tcp_task = client.extract_fields(
            pcap_file,
            ["ip.src", "ip.dst", "tcp.dstport", "tcp.len", "frame.number", "ipv6.src", "ipv6.dst"],
            display_filter=TCP_PAYLOAD_FILTER,
            limit=limit,
        )
        dns_task = client.extract_fields(
            pcap_file,
            ["ip.src", "dns.qry.name", "dns.qry.name.len", "frame.number", "ipv6.src"],
            display_filter=LONG_DNS_FILTER,
            limit=LONG_DNS_LIMIT,
        )
        tcp_wrapped, dns_wrapped = (parse_tool_result(item) for item in await asyncio.gather(tcp_task, dns_task))
        if not tcp_wrapped["success"] and not dns_wrapped["success"]:
            return normalize_tool_result(tcp_wrapped)

        warnings: list[str] = []
        failed_checks: list[str] = []
        tcp_volumes: dict[tuple[str, str, str], int] = {}
        private_volumes: dict[tuple[str, str, str], int] = {}
        tcp_frames: dict[tuple[str, str, str], int | None] = {}
        pair_bytes: dict[tuple[str, str], int] = {}
        tcp_rows = 0
        if tcp_wrapped["success"]:
            for row in _rows(str(tcp_wrapped.get("data", "")), "ip.src", "tcp.len"):
                try:
                    length = int(_cell(row, 3))
                except ValueError:
                    continue
                src = _ip_cell(row, 0, 5)
                dst = _ip_cell(row, 1, 6)
                port = _cell(row, 2)
                if not src or not dst or not port:
                    continue
                tcp_rows += 1
                key = (src, dst, port)
                pair_bytes[(src, dst)] = pair_bytes.get((src, dst), 0) + length
                if _is_private_or_local(dst):
                    private_volumes[key] = private_volumes.get(key, 0) + length
                else:
                    tcp_volumes[key] = tcp_volumes.get(key, 0) + length
                tcp_frames.setdefault(key, _frame(_cell(row, 4)))
            if tcp_wrapped.get("truncated") is True:
                warnings.append(f"TCP payload rows hit the limit of {limit}; volumes are lower bounds.")
        else:
            failed_checks.append("TCP payload volume")

        long_dns: list[dict[str, Any]] = []
        if dns_wrapped["success"]:
            for row in _rows(str(dns_wrapped.get("data", "")), "dns.qry.name", "ip.src"):
                if len(row) < 3:
                    continue
                qname = _cell(row, 1)
                if qname.rstrip(".").lower().endswith((".in-addr.arpa", ".ip6.arpa")):
                    continue
                long_dns.append(
                    {
                        "src": _ip_cell(row, 0, 4),
                        "query": qname,
                        "length": _cell(row, 2),
                        "frame": _frame(_cell(row, 3)),
                    }
                )
            if dns_wrapped.get("truncated") is True:
                warnings.append(f"Long DNS query rows hit the limit of {LONG_DNS_LIMIT}.")
        else:
            failed_checks.append("long DNS queries")
        truncated = (
            bool(warnings)
            or (bool(tcp_wrapped["success"]) and tcp_wrapped.get("truncated") is True)
            or (bool(dns_wrapped["success"]) and dns_wrapped.get("truncated") is True)
        )
        constraints = FindingConstraints(scanned=tcp_rows + len(long_dns), limit=limit, truncated=truncated)

        top_transfers = sorted(tcp_volumes.items(), key=lambda item: item[1], reverse=True)[:10]
        top_private = sorted(private_volumes.items(), key=lambda item: item[1], reverse=True)[:10]
        asymmetric_private = [
            (key, total)
            for key, total in top_private
            if total >= 100_000 and pair_bytes.get((key[1], key[0]), 0) <= total * 0.05
        ]
        findings: list[Finding] = []
        if top_transfers:
            findings.append(
                Finding(
                    # Volume ranking is context, not a detection: backups and uploads look the same.
                    observation=f"Largest outbound TCP payload volumes to non-RFC1918 destinations ({len(tcp_volumes)} flows).",
                    severity="info",
                    confidence="confirmed",
                    evidence=[
                        FindingEvidence(
                            frame=tcp_frames.get(key),
                            protocol="TCP",
                            filter=f"{_ip_expr('src', key[0])} && {_ip_expr('dst', key[1])} && tcp.dstport == {key[2]}",
                            value=f"{total} bytes",
                            description=f"{key[0]} -> {key[1]}:{key[2]}",
                        )
                        for key, total in top_transfers
                    ],
                    constraints=constraints,
                    next_steps=["Compare the largest transfers with expected backup, sync and upload destinations."],
                    details={
                        "top_outbound_transfers": [
                            {"src": src, "dst": dst, "port": port, "bytes": total}
                            for (src, dst, port), total in top_transfers
                        ]
                    },
                )
            )
        if top_private and (top_private[0][1] >= 1_000_000 or (not top_transfers and asymmetric_private)):
            selected_private = asymmetric_private or top_private[:5]
            findings.append(
                Finding(
                    observation=(
                        f"Large TCP payload volume to internal/RFC1918 destinations ({len(private_volumes)} flows, "
                        f"top {selected_private[0][1]} bytes; excluded from public outbound ranking)."
                    ),
                    severity="info",
                    confidence="confirmed",
                    evidence=[
                        FindingEvidence(
                            frame=tcp_frames.get(key),
                            protocol="TCP",
                            filter=f"{_ip_expr('src', key[0])} && {_ip_expr('dst', key[1])} && tcp.dstport == {key[2]}",
                            value=f"{total} bytes",
                            description=f"{key[0]} -> {key[1]}:{key[2]} (internal/RFC1918)",
                        )
                        for key, total in selected_private[:5]
                    ],
                    constraints=constraints,
                    next_steps=[
                        "Verify whether this internal/unidirectional bulk transfer reflects staging, lateral exfiltration, or lab traffic."
                    ],
                    details={
                        "top_internal_transfers": [
                            {"src": src, "dst": dst, "port": port, "bytes": total}
                            for (src, dst, port), total in selected_private[:5]
                        ]
                    },
                )
            )
        if long_dns:
            findings.append(
                Finding(
                    observation=f"{len(long_dns)} DNS query name(s) longer than 50 characters.",
                    severity="medium",
                    confidence="candidate",
                    category="exfiltration",
                    evidence=[
                        FindingEvidence(
                            frame=entry["frame"],
                            protocol="DNS",
                            filter=f'dns.qry.name == "{_escape_dfilter_str(entry["query"])}"',
                            value=entry["query"],
                            description=f"{entry['src']} queried a {entry['length']}-character name",
                        )
                        for entry in long_dns[:10]
                    ],
                    constraints=constraints,
                    next_steps=["Run wireshark_detect_dns_tunnel to check entropy, TXT usage and subdomain fan-out."],
                    details={"long_dns_queries": long_dns[:10]},
                )
            )
        finalize_findings("wireshark_detect_exfiltration", pcap_file, findings)

        summary = [
            "Data Exfiltration Detection Analysis",
            f"Total public/external TCP flows: {len(tcp_volumes)} (internal/RFC1918 flows scanned: {len(private_volumes)})",
        ]
        if top_transfers:
            summary.append(
                f"{WARN} Top outbound transfer: {top_transfers[0][0][0]} -> {top_transfers[0][0][1]}:{top_transfers[0][0][2]} ({top_transfers[0][1]} bytes)"
            )
        elif top_private:
            summary.append(
                f"{OK} No public external TCP transfers; top internal/RFC1918 transfer: "
                f"{top_private[0][0][0]} -> {top_private[0][0][1]}:{top_private[0][0][2]} ({top_private[0][1]} bytes)"
            )
        else:
            summary.append(f"{OK} No significant outbound TCP transfers to external IPs.")
        summary.append(f"Long DNS queries (>50 chars): {len(long_dns)}")
        if failed_checks:
            summary.append(f"{WARN} Checks that failed: {', '.join(failed_checks)}")
        coverage: dict[str, Any] = {
            "status": "partial" if truncated or failed_checks else "complete",
            "scanned": tcp_rows + len(long_dns),
            "limit": limit,
        }
        if failed_checks:
            coverage["failed_checks"] = failed_checks
        return envelope_response(
            data={"findings": findings, "summary": "\n".join(summary)},
            scope={"pcap_file": pcap_file, "filters": [TCP_PAYLOAD_FILTER, LONG_DNS_FILTER]},
            coverage=coverage,
            truncated=truncated or None,
            warnings=warnings or None,
        )

    async def wireshark_detect_protocol_anomalies(pcap_file: str, limit: int = 5000) -> str:
        """[Anomaly] Detect protocol anomalies (known protocols on non-standard ports, unusual protocol distributions)."""
        fields = ["ip.src", "ip.dst", "tcp.dstport", "_ws.col.Protocol", "frame.number", "ipv6.src", "ipv6.dst"]
        result = await client.extract_fields(pcap_file, fields, display_filter=NONSTANDARD_PORT_FILTER, limit=limit)
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)
        truncated = wrapped.get("truncated") is True
        data_rows = _rows(str(wrapped.get("data", "")), "_ws.col.Protocol", "ip.src")

        # Known protocols that are suspicious on non-standard ports
        seen: set[tuple[str, str, str]] = set()
        anomalies: list[dict[str, Any]] = []
        for row in data_rows:
            if len(row) < 4:
                continue
            protocol = _cell(row, 3)
            matched = _anomaly_protocol_filter(protocol)
            if matched is None:
                continue
            proto_label, dfilter_proto = matched
            src = _ip_cell(row, 0, 5)
            dst = _ip_cell(row, 1, 6)
            port = _cell(row, 2)
            dedup_key = (dst, port, proto_label)
            if not dst or not port or dedup_key in seen:
                continue
            seen.add(dedup_key)
            anomalies.append(
                {
                    "src": src,
                    "dst": dst,
                    "port": port,
                    "protocol": protocol,
                    "dfilter_proto": dfilter_proto,
                    "frame": _frame(_cell(row, 4)),
                }
            )

        findings: list[Finding] = []
        if anomalies:
            findings.append(
                Finding(
                    observation=f"{len(anomalies)} HTTP/TLS service(s) observed on non-standard TCP ports.",
                    severity="low",
                    confidence="confirmed",
                    evidence=[
                        FindingEvidence(
                            frame=entry["frame"],
                            protocol=entry["protocol"],
                            filter=f"{_ip_expr('dst', entry['dst'])} && tcp.dstport == {entry['port']} && {entry['dfilter_proto']}",
                            description=f"{entry['src']} -> {entry['dst']}:{entry['port']} speaks {entry['protocol']}",
                        )
                        for entry in anomalies[:20]
                    ],
                    constraints={"scanned": len(data_rows), "limit": limit, "truncated": truncated},
                    next_steps=[
                        "Confirm whether each service is an approved alternate port before treating it as evasion."
                    ],
                    details={"anomalies": anomalies[:20], "total": len(anomalies)},
                )
            )
        finalize_findings("wireshark_detect_protocol_anomalies", pcap_file, findings, "non_standard_port")

        summary = ["Protocol Anomaly Detection Analysis", f"Rows analyzed: {len(data_rows)}"]
        if anomalies:
            summary.append(f"{WARN} {len(anomalies)} protocol anomalie(s) found.")
        else:
            summary.append(f"{OK} No known protocols detected on non-standard ports.")
        return envelope_response(
            data={"findings": findings, "summary": "\n".join(summary)},
            scope={"pcap_file": pcap_file, "filter": NONSTANDARD_PORT_FILTER},
            coverage={"status": "partial" if truncated else "complete", "scanned": len(data_rows), "limit": limit},
            truncated=truncated or None,
            warnings=[f"Rows hit the limit of {limit}; later services may be missing."] if truncated else None,
        )

    return [
        ("wireshark_detect_beaconing", wireshark_detect_beaconing),
        ("wireshark_detect_exfiltration", wireshark_detect_exfiltration),
        ("wireshark_detect_protocol_anomalies", wireshark_detect_protocol_anomalies),
    ]
