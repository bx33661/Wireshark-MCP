"""IoT protocol extractors for `wireshark_analyze_protocol`."""

import logging

from ..tshark.client import TSharkClient
from .envelope import ProtocolHandler, envelope_response, normalize_tool_result, parse_tool_result, success_response
from .formatting import INFO, has_tsv_data_rows, tsv_body_and_rows

logger = logging.getLogger("wireshark_mcp")


def make_iot_handlers(client: TSharkClient) -> dict[str, ProtocolHandler]:
    """Build IoT protocol extractors."""

    async def _coap(pcap_file: str, limit: int) -> str:
        fields = [
            "ip.src",
            "ip.dst",
            "udp.srcport",
            "udp.dstport",
            "coap.type",
            "coap.code",
            "coap.opt.uri_path",
            "coap.token",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="coap",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No CoAP traffic found in this capture.")

        output_parts = ["CoAP Traffic Summary"]

        _, rows = tsv_body_and_rows(data, header_hints=("coap.code", "ip.src"))
        methods: dict[str, int] = {}
        uri_paths: set[str] = set()
        tokens: set[str] = set()

        for parts in rows:
            if len(parts) >= 8:
                code = parts[5]
                uri_path = parts[6]
                token = parts[7]

                if code:
                    methods[code] = methods.get(code, 0) + 1
                if uri_path:
                    uri_paths.add(uri_path)
                if token:
                    tokens.add(token)

        output_parts.append(f"Total CoAP packets: {len(rows)}")
        output_parts.append(f"Unique tokens: {len(tokens)}")

        if methods:
            output_parts.append("\nMethod/response code distribution:")
            for code, count in sorted(methods.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  {code}: {count}")

        if uri_paths:
            output_parts.append(f"\n{INFO} URI paths observed: {', '.join(sorted(uri_paths))}")

        output_parts.append("\n" + data)

        if wrapped.get("truncated") is True:
            return envelope_response("\n".join(output_parts), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(output_parts))

    async def _zigbee(pcap_file: str, limit: int) -> str:
        fields = [
            "zbee_nwk.src",
            "zbee_nwk.dst",
            "zbee_nwk.frame_type",
            "zbee_aps.profile",
            "zbee_aps.cluster",
            "zbee_zcl.cmd.id",
        ]
        result = await client.extract_fields(
            pcap_file,
            fields,
            display_filter="zbee_nwk",
            limit=limit,
        )
        wrapped = parse_tool_result(result)
        if not wrapped["success"]:
            return normalize_tool_result(wrapped)

        data = wrapped.get("data", "")
        if not isinstance(data, str) or not has_tsv_data_rows(data):
            return success_response("No Zigbee traffic found in this capture.")

        output_parts = ["Zigbee Traffic Summary"]

        _, rows = tsv_body_and_rows(data, header_hints=("zbee_nwk.src",))
        frame_types: dict[str, int] = {}
        profiles: set[str] = set()
        clusters: set[str] = set()

        for parts in rows:
            if len(parts) >= 6:
                frame_type = parts[2]
                profile = parts[3]
                cluster = parts[4]

                if frame_type:
                    frame_types[frame_type] = frame_types.get(frame_type, 0) + 1
                if profile:
                    profiles.add(profile)
                if cluster:
                    clusters.add(cluster)

        output_parts.append(f"Total Zigbee packets: {len(rows)}")

        if frame_types:
            output_parts.append("\nFrame type distribution:")
            for ftype, count in sorted(frame_types.items(), key=lambda x: x[1], reverse=True):
                output_parts.append(f"  {ftype}: {count}")

        if profiles:
            output_parts.append(f"\n{INFO} APS profiles: {', '.join(sorted(profiles))}")

        if clusters:
            output_parts.append(f"{INFO} ZCL clusters: {', '.join(sorted(clusters))}")

        output_parts.append("\n" + data)

        if wrapped.get("truncated") is True:
            return envelope_response("\n".join(output_parts), coverage={"status": "partial"}, truncated=True)
        return success_response("\n".join(output_parts))

    return {
        "coap": _coap,
        "zigbee": _zigbee,
    }
