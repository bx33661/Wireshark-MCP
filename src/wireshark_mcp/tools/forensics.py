"""Forensics tools for Wireshark MCP — TLS fingerprinting and file-signature scanning."""

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from ..tshark.client import TSharkClient
from .envelope import envelope_response, normalize_tool_result, parse_tool_result
from .formatting import CRIT, INFO, OK, WARN, split_paginated_body, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")

_FINGERPRINT_DB: list[dict[str, str]] | None = None


def _load_fingerprint_db() -> list[dict[str, str]]:
    """Load user-supplied JA3 fingerprints from ~/.wireshark-mcp/fingerprints/*.json.

    No list ships with the package. A JA3 hash is a digest of Client Hello parameters
    (cipher suites, extensions, curves), so every client built on the same TLS stack
    with the same configuration produces the same hash — the value identifies a
    configuration, not a program. Labelling one `CobaltStrike` therefore reports a
    confident attribution for traffic that may be any application sharing that stack,
    and a five-entry snapshot pinned in a released package cannot be kept current.

    Matching against a list the operator maintains is a different proposition: they
    own both the intel and its freshness, and they know what the labels mean.
    Expected shape: {"fingerprints": [{"ja3": "<md5>", "label": "...", "category": "..."}]}
    """
    global _FINGERPRINT_DB
    if _FINGERPRINT_DB is not None:
        return _FINGERPRINT_DB

    fingerprints: list[dict[str, str]] = []

    user_dir = Path.home() / ".wireshark-mcp" / "fingerprints"
    if user_dir.exists():
        for f in sorted(user_dir.glob("*.json")):
            try:
                db = json.loads(f.read_text(encoding="utf-8"))
                fingerprints.extend(db.get("fingerprints", []))
            except Exception:
                logger.warning("Could not load user fingerprint file: %s", f)

    _FINGERPRINT_DB = fingerprints
    return _FINGERPRINT_DB


def make_forensics_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build forensics tools."""

    async def wireshark_extract_fingerprints(pcap_file: str, limit: int = 100) -> str:
        """[Forensics] Extract JA3/JA3S TLS fingerprints and match local user lists (treat matches as leads)."""
        # JA3 is computed from the Client Hello and JA3S from the Server Hello, so the
        # two need separate passes: filtering to type == 1 leaves the ja3s column empty
        # in every row, which is what this tool used to do while advertising both.
        client_fields = [
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "tls.handshake.ja3",
            "tls.handshake.extensions_server_name",
        ]
        result = await client.extract_fields(
            pcap_file, client_fields, display_filter="tls.handshake.type == 1", limit=limit
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        output_parts = [f"{INFO} JA3 client fingerprints"]
        output_parts.append(wrapped.get("data", "No data"))

        server_result = await client.extract_fields(
            pcap_file,
            ["ip.src", "ip.dst", "tcp.srcport", "tls.handshake.ja3s"],
            display_filter="tls.handshake.type == 2",
            limit=limit,
        )
        server_wrapped = parse_tool_result(server_result)
        if server_wrapped["success"]:
            server_data = server_wrapped.get("data", "")
            if isinstance(server_data, str) and server_data.strip():
                output_parts.append(f"\n{INFO} JA3S server fingerprints")
                output_parts.append(server_data)

        db = _load_fingerprint_db()
        if db:
            matches = []
            raw_data = wrapped.get("data", "")
            if isinstance(raw_data, str) and raw_data.strip():
                _, rows = tsv_body_and_rows(raw_data, header_hints=("ip.src", "tls.handshake.ja3"))
                for columns in rows:
                    if len(columns) < 4:
                        continue
                    # Compare specifically the JA3 column (index 3), not the whole row or header.
                    ja3_value = columns[3].lower()
                    if not ja3_value:
                        continue
                    for fp in db:
                        target_ja3 = (fp.get("ja3") or "").strip().lower()
                        if target_ja3 and target_ja3 == ja3_value:
                            matches.append(
                                f"{CRIT} MATCH: {fp['ja3']} -> "
                                f"{fp.get('label', 'unlabelled')} ({fp.get('category', 'uncategorised')})"
                            )
            if matches:
                output_parts.append(f"\n{CRIT} Matches against your fingerprint list")
                output_parts.extend(matches)
            else:
                output_parts.append(f"\n{OK} No matches in your fingerprint list ({len(db)} entries)")

        truncated = wrapped.get("truncated") is True or (
            bool(server_wrapped.get("success")) and server_wrapped.get("truncated") is True
        )
        return envelope_response("\n".join(output_parts), truncated=truncated or None)

    async def wireshark_scan_file_signatures(pcap_file: str) -> str:
        """[Forensics] Count packets with common file magic bytes (verify hits via object export)."""
        MAGIC_BYTES = {
            "PE/EXE": "4d5a",
            "ELF": "7f454c46",
            "PDF": "255044462d",
            "ZIP/Office": "504b0304",
            "RAR": "526172211a07",
            "GZIP": "1f8b08",
            "PNG": "89504e470d0a1a0a",
            "JPEG": "ffd8ff",
        }

        async def _search(file_type: str, magic_hex: str) -> tuple[str, int, dict[str, Any] | None, bool]:
            result = await client.search_packet_contents(pcap_file, magic_hex, search_type="hex", limit=50)
            wrapped = parse_tool_result(result)
            if not wrapped["success"]:
                return file_type, 0, wrapped, False
            data = wrapped.get("data", "")
            is_trunc = wrapped.get("truncated") is True
            if not isinstance(data, str):
                return file_type, 0, None, is_trunc
            body, _, _ = split_paginated_body(data)
            rows = [ln for ln in body.splitlines() if ln.strip()]
            return file_type, max(0, len(rows) - 1), None, is_trunc

        tasks = [_search(ft, mh) for ft, mh in MAGIC_BYTES.items()]
        results = await asyncio.gather(*tasks)
        errors = [error for _, _, error, _ in results if error]
        if len(errors) == len(results):
            return normalize_tool_result(errors[0])

        found = [(ft, hits, is_trunc) for ft, hits, _, is_trunc in results if hits > 0]
        failed = [ft for ft, _, error, _ in results if error]
        any_truncated = any(is_trunc for _, _, _, is_trunc in results)
        warnings: list[str] = []
        if failed:
            warnings.append(f"Signature search failed for: {', '.join(failed)}")
        if any_truncated:
            warnings.append("One or more file signature searches hit the 50-packet limit.")

        if found:
            output_parts = [f"{WARN} Embedded files detected in traffic:"]
            for ft, hits, is_trunc in found:
                suffix = "+" if is_trunc else ""
                output_parts.append(f"  {WARN} {ft}: {hits}{suffix} packet(s)")
            return envelope_response(
                "\n".join(output_parts),
                coverage={"status": "partial" if (failed or any_truncated) else "complete"},
                truncated=any_truncated or None,
                warnings=warnings or None,
            )

        return envelope_response(
            f"{OK} No embedded files detected via magic byte scan",
            coverage={"status": "partial" if (failed or any_truncated) else "complete"},
            truncated=any_truncated or None,
            warnings=warnings or None,
        )

    return [
        ("wireshark_extract_fingerprints", wireshark_extract_fingerprints),
        ("wireshark_scan_file_signatures", wireshark_scan_file_signatures),
    ]
