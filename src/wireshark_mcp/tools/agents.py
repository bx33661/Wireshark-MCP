"""Agentic Workflow — server-side orchestrated analysis tools."""

import asyncio
import logging
import re
import shlex
from typing import Any

from mcp.server import MCPServer

from ..tshark.client import TSharkClient
from .envelope import envelope_response, parse_tool_result
from .findings import Finding, FindingEvidence, Severity, finalize_findings, render_findings_markdown
from .formatting import OK, WARN, section, smart_truncate, split_paginated_body, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")

MAX_SECTION_LINES = 15
MAX_TOTAL_CHARS = 4000

# Expert-info keyword -> (severity, display filter that locates the packets).
EXPERT_SIGNALS: dict[str, tuple[Severity, str]] = {
    "Malformed": ("medium", "_ws.malformed"),
    "Out-of-Order": ("low", "tcp.analysis.out_of_order"),
    "Reassembly error": ("low", '_ws.expert.message contains "reassembl"'),
    "Retransmission": ("info", "tcp.analysis.retransmission"),
    "Duplicate ACK": ("info", "tcp.analysis.duplicate_ack"),
    "Zero window": ("info", "tcp.analysis.zero_window"),
    # Wireshark adds this note with a null tree item, so the display filter
    # `tcp.options.mss.exceeded` counts in `-z expert` and matches no frames.
    "exceeds MSS": ("info", "tcp.options.mss.exceeded"),
}

# Follow-up text for signals whose display filter does not select the frames.
EXPERT_FOLLOWUP: dict[str, str] = {
    "exceeds MSS": (
        "Wireshark attaches this note with a null tree item, so "
        "tcp.options.mss.exceeded matches no frames. Compare tcp.len with the "
        "flow MSS; with no SYN, that default is 536 for IPv4 and 1220 for IPv6."
    ),
}

_EXPERT_SECTION_SEVERITY: dict[str, tuple[str, Severity]] = {
    "Errors": ("Error", "medium"),
    "Warnings": ("Warning", "low"),
    "Notes": ("Note", "info"),
    "Chats": ("Chat", "info"),
}


def _parse_expert_entries(expert_text: str) -> list[dict[str, Any]]:
    """Parse ``tshark -z expert`` tables into structured entries preserving frequency."""
    entries: list[dict[str, Any]] = []
    current_label = "Note"
    current_severity: Severity = "info"
    for raw in expert_text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(("=", "Frequency ")):
            continue
        sec_match = re.match(r"^(Errors|Warnings|Notes|Chats)\s*\(\d+\)", stripped)
        if sec_match:
            current_label, current_severity = _EXPERT_SECTION_SEVERITY[sec_match.group(1)]
            continue
        row_match = re.match(r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s*$", raw)
        if row_match:
            entries.append(
                {
                    "count": int(row_match.group(1)),
                    "group": row_match.group(2),
                    "protocol": row_match.group(3),
                    "summary": row_match.group(4),
                    "level": current_label,
                    "severity": current_severity,
                }
            )
    return entries


def _extract_data(result: str) -> str | None:
    wrapped = parse_tool_result(result)
    if wrapped["success"]:
        data = wrapped.get("data", "")
        if isinstance(data, str) and len(data.strip()) > 10:
            body, _, _ = split_paginated_body(data)
            return body
    return None


def _is_truncated(result: str) -> bool:
    if not result:
        return False
    return parse_tool_result(result).get("truncated") is True


async def _safe_run(coro: Any, default: str | None = None) -> str | None:
    try:
        return await coro  # type: ignore[no-any-return]
    except Exception as e:
        logger.debug("Safe run caught exception: %s", e)
        return default


def _cap_lines(text: str, max_lines: int = MAX_SECTION_LINES) -> str:
    lines = text.strip().splitlines()
    if len(lines) <= max_lines:
        return text.strip()
    return "\n".join(lines[:max_lines]) + f"\n[... {len(lines) - max_lines} more lines]"


# ── Security Audit (concurrent) ──


async def _run_quick_analysis(client: TSharkClient, pcap_file: str) -> str:
    """Execute quick traffic analysis pipeline with concurrent data gathering."""
    report: list[str] = []
    report.append("## Quick Analysis\n")

    # All phases are independent — run concurrently
    (
        file_info_raw,
        phs_raw,
        endpoints_raw,
        conv_raw,
        http_hosts_raw,
        dns_raw,
        expert_raw,
    ) = await asyncio.gather(
        _safe_run(client.get_file_info(pcap_file), ""),
        _safe_run(client.get_protocol_stats(pcap_file), ""),
        _safe_run(client.get_endpoints(pcap_file, "ip"), ""),
        _safe_run(client.get_conversations(pcap_file, "tcp"), ""),
        _safe_run(client.extract_fields(pcap_file, ["http.host"], "http.request", limit=500), ""),
        _safe_run(client.extract_fields(pcap_file, ["dns.qry.name"], "dns.flags.response == 0", limit=500), ""),
        _safe_run(client.get_expert_info(pcap_file), ""),
    )

    # Phase 1: File Info
    file_info = _extract_data(file_info_raw) if file_info_raw else None
    report.append(section("1. File Info"))
    if file_info:
        report.append(_cap_lines(file_info, 10))
    else:
        report.append(f"{WARN} Could not read file info")

    # Phase 2: Protocol Distribution
    phs_data = _extract_data(phs_raw) if phs_raw else None
    report.append(f"\n{section('2. Protocols')}")
    if phs_data:
        report.append(_cap_lines(phs_data, MAX_SECTION_LINES))
    else:
        report.append("No protocol data available")

    # Phase 3: Top Talkers
    endpoints_data = _extract_data(endpoints_raw) if endpoints_raw else None
    report.append(f"\n{section('3. Top Talkers')}")
    if endpoints_data:
        report.append(_cap_lines(endpoints_data, 12))
    else:
        report.append("No endpoint data available")

    # Phase 4: Top Conversations
    conv_data = _extract_data(conv_raw) if conv_raw else None
    report.append(f"\n{section('4. Conversations (TCP)')}")
    if conv_data:
        report.append(_cap_lines(conv_data, 12))
    else:
        report.append("No conversation data available")

    # Phase 5: Key Hostnames
    report.append(f"\n{section('5. Hostnames')}")
    http_hosts_data = _extract_data(http_hosts_raw) if http_hosts_raw else None
    http_hosts: dict[str, int] = {}
    if http_hosts_data:
        _, rows = tsv_body_and_rows(http_hosts_data, header_hints=("http.host",))
        for cells in rows:
            host = cells[0] if cells else ""
            if host:
                http_hosts[host] = http_hosts.get(host, 0) + 1

    dns_data = _extract_data(dns_raw) if dns_raw else None
    dns_domains: dict[str, int] = {}
    if dns_data:
        _, rows = tsv_body_and_rows(dns_data, header_hints=("dns.qry.name",))
        for cells in rows:
            domain = cells[0] if cells else ""
            if domain:
                dns_domains[domain] = dns_domains.get(domain, 0) + 1

    if http_hosts:
        report.append("HTTP:")
        for host, count in sorted(http_hosts.items(), key=lambda x: x[1], reverse=True)[:8]:
            report.append(f"  {host} ({count})")
    if dns_domains:
        report.append("DNS:")
        for domain, count in sorted(dns_domains.items(), key=lambda x: x[1], reverse=True)[:8]:
            report.append(f"  {domain} ({count})")
    if not http_hosts and not dns_domains:
        report.append("No HTTP/DNS hostname data found")

    # Phase 6: Anomaly Summary — expert-info signals become findings, and the
    # Markdown section is rendered from the same list.
    expert_data = _extract_data(expert_raw) if expert_raw else None
    report.append(f"\n{section('6. Anomalies')}")
    findings: list[Finding] = []
    if expert_data:
        expert_entries = _parse_expert_entries(expert_data)
        matched_entries: set[int] = set()
        for keyword, (severity, display_filter) in EXPERT_SIGNALS.items():
            if keyword in expert_data:
                matched_count = 0
                for idx, entry in enumerate(expert_entries):
                    if keyword in entry["summary"]:
                        matched_count += entry["count"]
                        matched_entries.add(idx)
                follow = EXPERT_FOLLOWUP.get(
                    keyword,
                    f"Count and locate them with wireshark_aggregate(display_filter='{display_filter}').",
                )
                item: Finding = {
                    "observation": f"tshark expert info reports {keyword} events.",
                    "severity": severity,
                    "confidence": "confirmed",
                    "category": "expert_info",
                    "evidence": [FindingEvidence(filter=display_filter, description=f"Expert info: {keyword}")],
                    "next_steps": [follow],
                }
                if matched_count > 0:
                    item["details"] = {"count": matched_count}
                if keyword == "exceeds MSS":
                    item["reproduce"] = [f"tshark -n -r {shlex.quote(pcap_file)} -Y 'tcp.len > 536'"]
                findings.append(item)

        for idx, entry in enumerate(expert_entries):
            if idx in matched_entries or entry["level"] not in {"Error", "Warning"}:
                continue
            findings.append(
                Finding(
                    observation=f"tshark expert {entry['level'].lower()} ({entry['protocol']}): {entry['summary']} ({entry['count']}x).",
                    severity=entry["severity"],
                    confidence="confirmed",
                    category="expert_info",
                    evidence=[
                        FindingEvidence(
                            protocol=entry["protocol"],
                            description=f"Expert {entry['level']} ({entry['group']}): {entry['summary']}",
                            value=str(entry["count"]),
                        )
                    ],
                    details={"count": entry["count"], "group": entry["group"]},
                    reproduce=[],
                )
            )

        finalize_findings("wireshark_quick_analysis", pcap_file, findings)
        if expert_entries:
            report.append("Expert Info (-z expert, already collected):")
            for entry in sorted(expert_entries, key=lambda e: e["count"], reverse=True)[:8]:
                report.append(
                    f"  - [{entry['level']}] {entry['protocol']}/{entry['group']} x{entry['count']}: {entry['summary']}"
                )
        report.append(render_findings_markdown(findings) if findings else f"{OK} No notable anomalies")
    else:
        report.append("No expert info available")

    output = "\n".join(report)
    any_truncated = (
        len(output) > MAX_TOTAL_CHARS
        or _is_truncated(phs_raw or "")
        or _is_truncated(endpoints_raw or "")
        or _is_truncated(conv_raw or "")
        or _is_truncated(http_hosts_raw or "")
        or _is_truncated(dns_raw or "")
        or _is_truncated(expert_raw or "")
    )
    return envelope_response(
        data={"report": smart_truncate(output, MAX_TOTAL_CHARS), "findings": findings},
        scope={"pcap_file": pcap_file},
        coverage={"status": "partial" if any_truncated else "complete"},
        truncated=any_truncated or None,
    )


# ── Registration ──


def register_agent_tools(mcp: MCPServer, client: TSharkClient) -> None:
    """Register agentic workflow tools."""

    @mcp.tool()
    async def wireshark_quick_analysis(pcap_file: str) -> str:
        """[Agent] One-call traffic overview: file info, protocols, top talkers, conversations, hostnames, anomalies."""
        return await _run_quick_analysis(client, pcap_file)
