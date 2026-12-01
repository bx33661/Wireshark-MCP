"""ICS/SCADA protocol extractors for `wireshark_analyze_protocol`."""

import logging

from ..tshark.client import TSharkClient
from .envelope import ProtocolHandler, envelope_response, normalize_tool_result, parse_tool_result, success_response
from .formatting import INFO, WARN, has_tsv_data_rows, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")


def make_ics_handlers(client: TSharkClient) -> dict[str, ProtocolHandler]:
    """Build ICS/SCADA protocol extractors."""

    async def _modbus(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "tcp.srcport",
            "tcp.dstport",
            "mbtcp.trans_id",
            "mbtcp.unit_id",
            "modbus.func_code",
            "modbus.exception_code",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="modbus",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No Modbus TCP traffic found in this capture.")

        output_parts = ["Modbus TCP Traffic Summary"]

        # Parse function codes for statistics
        _, rows = tsv_body_and_rows(data, header_hints=("modbus.func_code", "ip.src"))
        func_codes: dict[str, int] = {}
        exception_count = 0
        unit_ids: set[str] = set()

        for parts in rows:
            if len(parts) >= 8:
                unit_id = parts[5]
                func_code = parts[6]
                exception_code = parts[7]

                if unit_id:
                    unit_ids.add(unit_id)
                if func_code:
                    func_codes[func_code] = func_codes.get(func_code, 0) + 1
                if exception_code and exception_code != "":
                    exception_count += 1

        output_parts.append(f"Total Modbus packets: {len(rows)}")
        output_parts.append(f"Unique unit IDs: {len(unit_ids)}")

        if func_codes:
            output_parts.append("\nFunction code distribution:")
            for code, count in sorted(func_codes.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  FC {code}: {count}")

        if exception_count > 0:
            output_parts.append(f"\n{WARN} Exception responses: {exception_count}")

        output_parts.append("\n" + data)
        any_trunc = wrapped.get("truncated") is True

        # Extract write operations separately
        write_fields = [
            "ip.src",
            "ip.dst",
            "modbus.func_code",
            "modbus.reference_num",
            "modbus.data",
        ]
        write_result = await client.extract_fields(
            pcap_file,
            write_fields,
            display_filter="modbus.func_code in {5, 6, 15, 16}",
            limit=limit,
        )
        write_wrapped = parse_tool_result(write_result)
        if write_wrapped["success"]:
            write_data = write_wrapped.get("data", "")
            if isinstance(write_data, str) and has_tsv_data_rows(write_data):
                output_parts.append(f"\n{INFO} Write Operations (FC 5/6/15/16):")
                output_parts.append(write_data)
                any_trunc = any_trunc or (write_wrapped.get("truncated") is True)

        if any_trunc:
            return envelope_response("\n".join(output_parts), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(output_parts))

    async def _s7comm(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "s7comm.param.func",
            "s7comm.param.item.area",
            "s7comm.param.item.db",
            "s7comm.resp.data",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="s7comm",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No S7comm traffic found in this capture.")

        output_parts = ["S7comm Traffic Summary"]

        _, rows = tsv_body_and_rows(data, header_hints=("s7comm.param.func", "ip.src"))
        func_codes: dict[str, int] = {}
        areas: set[str] = set()
        db_numbers: set[str] = set()

        for parts in rows:
            if len(parts) >= 6:
                func_code = parts[2]
                area = parts[3]
                dbnum = parts[4]

                if func_code:
                    func_codes[func_code] = func_codes.get(func_code, 0) + 1
                if area:
                    areas.add(area)
                if dbnum:
                    db_numbers.add(dbnum)

        output_parts.append(f"Total S7comm packets: {len(rows)}")

        if func_codes:
            output_parts.append("\nFunction code distribution:")
            for code, count in sorted(func_codes.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  FC {code}: {count}")

        if areas:
            output_parts.append(f"\n{INFO} Data areas accessed: {', '.join(sorted(areas))}")

        if db_numbers:
            output_parts.append(f"{INFO} DB numbers accessed: {', '.join(sorted(db_numbers))}")

        output_parts.append("\n" + data)

        if wrapped.get("truncated") is True:
            return envelope_response("\n".join(output_parts), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(output_parts))

    async def _dnp3(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "dnp3.al.func",
            "dnp3.al.obj",
            "dnp3.al.iin",
            "dnp3.src",
            "dnp3.dst",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="dnp3",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No DNP3 traffic found in this capture.")

        output_parts = ["DNP3 Traffic Summary"]

        _, rows = tsv_body_and_rows(data, header_hints=("dnp3.al.func", "ip.src"))
        func_codes: dict[str, int] = {}
        iin_flags: set[str] = set()
        stations: set[str] = set()

        for parts in rows:
            if len(parts) >= 7:
                func_code = parts[2]
                iin = parts[4]
                src_addr = parts[5]
                dst_addr = parts[6]

                if func_code:
                    func_codes[func_code] = func_codes.get(func_code, 0) + 1
                if iin:
                    iin_flags.add(iin)
                if src_addr:
                    stations.add(src_addr)
                if dst_addr:
                    stations.add(dst_addr)

        output_parts.append(f"Total DNP3 packets: {len(rows)}")

        if func_codes:
            output_parts.append("\nFunction code distribution:")
            for code, count in sorted(func_codes.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  FC {code}: {count}")

        if stations:
            output_parts.append(f"\n{INFO} DNP3 stations: {', '.join(sorted(stations))}")

        if iin_flags:
            output_parts.append(f"{INFO} IIN flags observed: {', '.join(sorted(iin_flags))}")

        output_parts.append("\n" + data)

        if wrapped.get("truncated") is True:
            return envelope_response("\n".join(output_parts), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(output_parts))

    return {
        "modbus": _modbus,
        "s7comm": _s7comm,
        "dnp3": _dnp3,
    }
