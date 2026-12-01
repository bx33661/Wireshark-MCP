"""Security analysis tools for Wireshark MCP."""

from typing import Any

from ..tshark.client import TSharkClient
from .envelope import envelope_response, normalize_tool_result, parse_tool_result
from .findings import Finding, FindingEvidence, finalize_findings, mask_secret
from .formatting import CRIT, OK, split_paginated_body, tsv_body_and_rows

_TELNET_LOGIN_FILTER = (
    'telnet && (telnet.data contains "login" || telnet.data contains "Login" '
    '|| telnet.data contains "password" || telnet.data contains "Password")'
)


def make_security_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build security tools."""

    async def wireshark_extract_credentials(pcap_file: str) -> str:
        """[Security] Scan for plaintext credentials (HTTP Basic Auth, FTP passwords, Telnet)."""
        evidence_list: list[FindingEvidence] = []
        warnings: list[str] = []
        limit = 50
        has_definite_cred = False

        # 1. HTTP Basic Auth (ipv6.src appended at index 5 to keep 5-column test mocks intact)
        http_auth = await client.extract_fields(
            pcap_file,
            ["frame.number", "tcp.stream", "ip.src", "ip.dst", "http.authbasic", "ipv6.src"],
            display_filter="http.authbasic",
            limit=limit,
        )
        http_auth_wrapped = parse_tool_result(http_auth)
        if not http_auth_wrapped["success"]:
            return normalize_tool_result(http_auth_wrapped)

        http_auth_data = http_auth_wrapped.get("data")
        if http_auth_wrapped.get("truncated") is True:
            warnings.append(f"HTTP Basic Auth scan reached ceiling of {limit} entries.")

        if isinstance(http_auth_data, str) and http_auth_data.strip():
            _, rows = tsv_body_and_rows(http_auth_data, header_hints=("http.authbasic", "frame.number"))
            for parts in rows:
                if len(parts) < 5:
                    continue
                cred = parts[4]
                if cred:
                    frame = int(parts[0]) if parts[0].isdigit() else None
                    stream = int(parts[1]) if parts[1].isdigit() else None
                    src_ip = parts[2] or (parts[5] if len(parts) > 5 and parts[5] else "unknown")
                    has_definite_cred = True
                    evidence_list.append(
                        FindingEvidence(
                            frame=frame,
                            stream=stream,
                            protocol="HTTP",
                            field="http.authbasic",
                            value=mask_secret(cred, user_pass=True),
                            filter="http.authbasic",
                            description=f"HTTP Basic Auth credential from {src_ip}",
                        )
                    )

        # 2. FTP Passwords
        ftp_pass = await client.extract_fields(
            pcap_file,
            ["frame.number", "tcp.stream", "ip.src", "ip.dst", "ftp.request.arg", "ipv6.src"],
            display_filter="ftp.request.command == PASS",
            limit=limit,
        )
        ftp_pass_wrapped = parse_tool_result(ftp_pass)
        if not ftp_pass_wrapped["success"]:
            return normalize_tool_result(ftp_pass_wrapped)

        ftp_pass_data = ftp_pass_wrapped.get("data")
        if ftp_pass_wrapped.get("truncated") is True:
            warnings.append(f"FTP PASS scan reached ceiling of {limit} entries.")

        if isinstance(ftp_pass_data, str) and ftp_pass_data.strip():
            _, rows = tsv_body_and_rows(ftp_pass_data, header_hints=("ftp.request.arg", "frame.number"))
            for parts in rows:
                if len(parts) < 5:
                    continue
                pwd = parts[4]
                if pwd:
                    frame = int(parts[0]) if parts[0].isdigit() else None
                    stream = int(parts[1]) if parts[1].isdigit() else None
                    src_ip = parts[2] or (parts[5] if len(parts) > 5 and parts[5] else "unknown")
                    has_definite_cred = True
                    evidence_list.append(
                        FindingEvidence(
                            frame=frame,
                            stream=stream,
                            protocol="FTP",
                            field="ftp.request.arg",
                            value=mask_secret(pwd, user_pass=False),
                            filter="ftp.request.command == PASS",
                            description=f"FTP PASS command from {src_ip}",
                        )
                    )

        # 3. Telnet cleartext login/password search scoped strictly to telnet dissector
        telnet_data = await client.search_packet_contents(
            pcap_file, _TELNET_LOGIN_FILTER, "string", limit=10, scope="filter"
        )
        telnet_wrapped = parse_tool_result(telnet_data)
        if not telnet_wrapped["success"]:
            return normalize_tool_result(telnet_wrapped)
        if telnet_wrapped.get("truncated") is True:
            warnings.append("Telnet login scan reached ceiling of 10 packets.")
        telnet_payload = telnet_wrapped.get("data")
        if isinstance(telnet_payload, str) and telnet_payload.strip():
            body, _, _ = split_paginated_body(telnet_payload)
            lines = [ln for ln in body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            # Skip packet-list header if present
            data_lines = (
                lines[1:] if lines and ("No." in lines[0] or "frame" in lines[0].lower() or "\t" in lines[0]) else lines
            )
            if data_lines:
                first_tok = data_lines[0].split(None, 1)[0].strip().strip('"')
                telnet_frame = int(first_tok) if first_tok.isdigit() else None
                evidence_list.append(
                    FindingEvidence(
                        frame=telnet_frame,
                        protocol="Telnet",
                        filter=_TELNET_LOGIN_FILTER,
                        value="Cleartext login/password prompt pattern observed in Telnet session",
                        description="Telnet session with login/password prompt (follow stream to analyze)",
                    )
                )

        any_truncated = bool(warnings)
        if not evidence_list:
            return envelope_response(
                data={
                    "findings": [],
                    "summary": f"{OK} No plaintext credentials (HTTP Basic Auth, FTP PASS, Telnet) observed in scanned packets.",
                },
                scope={"pcap_file": pcap_file},
                coverage={"status": "complete" if not warnings else "partial", "scanned": 0, "limit": limit},
                truncated=any_truncated or None,
                warnings=warnings if warnings else None,
            )

        finding: Finding = {
            "observation": f"Discovered {len(evidence_list)} cleartext credential transmission(s) or login prompt(s).",
            "severity": "high",
            "confidence": "confirmed" if has_definite_cred else "candidate",
            "evidence": evidence_list,
            "constraints": {
                "scanned": len(evidence_list),
                "limit": limit,
                "truncated": any_truncated,
            },
            "next_steps": [
                f"Inspect associated TCP stream {evidence_list[0].get('stream')} using wireshark_follow_stream."
                if evidence_list[0].get("stream") is not None
                else "Inspect matching frames using wireshark_get_packet_details.",
                "Enforce encrypted transport (HTTPS, SFTP, SSH) to prevent plaintext exposure.",
            ],
        }

        summary_lines = [
            f"{CRIT} Cleartext credentials / authentication signals discovered ({len(evidence_list)} total):"
        ]
        for ev in evidence_list[:10]:
            frame_str = f"Frame {ev['frame']}" if ev.get("frame") else "Frame ?"
            stream_str = f", Stream {ev['stream']}" if ev.get("stream") is not None else ""
            summary_lines.append(f"  - [{ev.get('protocol', 'Unknown')}] {frame_str}{stream_str}: {ev.get('value')}")
        if len(evidence_list) > 10:
            summary_lines.append(f"  ... +{len(evidence_list) - 10} more (see findings list)")

        return envelope_response(
            data={
                "findings": finalize_findings(
                    "wireshark_extract_credentials", pcap_file, [finding], "cleartext_credentials"
                ),
                "summary": "\n".join(summary_lines),
            },
            scope={"pcap_file": pcap_file},
            coverage={"status": "partial" if warnings else "complete", "scanned": len(evidence_list), "limit": limit},
            truncated=any_truncated or None,
            warnings=warnings if warnings else None,
        )

    return [
        ("wireshark_extract_credentials", wireshark_extract_credentials),
    ]
