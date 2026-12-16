"""Extraction and search mixin."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from ._typing import FieldRowConsumer, FieldStreamResult, _ClientProtocol
from ._validation import claim_unused_path

_PREF_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")
_BLOCKED_PREF_MODULES = frozenset({"uat", "gui", "capture", "console", "extcap", "nameres", "statistics"})
_BLOCKED_PREF_SUFFIXES = (
    ".file",
    "_file",
    "logfile",
    "filename",
    ".dir",
    "_dir",
    ".dirs",
    "_dirs",
    ".path",
    "_path",
    ".paths",
    "_paths",
    "networkpath",
    "configpath",
    ".folder",
    "_folder",
    "dirname",
    "pathname",
    ".binary",
    "_binary",
    ".config",
    "_config",
    ".profile",
    "_profile",
    ".script",
    "_script",
    "command",
    "_cmd",
    ".cmd",
    "database",
    "_db",
    ".db",
    "plugin",
    "keylog",
    "exec",
    "executable",
)


def _validate_protocol_pref(pref: str) -> dict[str, Any]:
    """Validate a Wireshark ``-o`` dissector preference override against file/exec prefs."""
    if not pref or any(ch in pref for ch in ("\x00", "\r", "\n")):
        return {
            "success": False,
            "error": {"type": "InvalidParameter", "message": "Invalid protocol preference string"},
        }

    key, sep, _value = pref.partition(":")
    if not sep or not key:
        return {
            "success": False,
            "error": {
                "type": "InvalidParameter",
                "message": "Invalid protocol preference format. Expected 'protocol.setting:VALUE'.",
            },
        }

    key_lower = key.lower()
    if key != key.strip() or key_lower == "uat" or key_lower.startswith("uat."):
        return {
            "success": False,
            "error": {"type": "InvalidParameter", "message": f"Disallowed protocol preference: {key}"},
        }

    if not _PREF_KEY_RE.fullmatch(key):
        return {
            "success": False,
            "error": {"type": "InvalidParameter", "message": f"Invalid protocol preference key: {key}"},
        }

    module = key_lower.split(".", 1)[0]
    if module in _BLOCKED_PREF_MODULES or key_lower.endswith(_BLOCKED_PREF_SUFFIXES):
        return {
            "success": False,
            "error": {
                "type": "PermissionDenied",
                "message": (
                    f"Preference '{key}' is disallowed via wireshark_set_protocol_prefs; "
                    "use dedicated tools for keylogs or file paths."
                ),
            },
        }

    return {"success": True}


class ExtractionMixin(_ClientProtocol):
    """Field extraction, object export, packet search, stream follow, SSL decrypt."""

    async def extract_fields(
        self,
        pcap_file: str,
        fields: list[str],
        display_filter: str = "",
        separator: str = "\t",
        limit: int = 100,
        offset: int = 0,
        aggregator: str = ",",
        stream_limit: bool = False,
    ) -> str:
        """Extract fields (-T fields -e ...)."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        cmd = [self.tshark_path, "-r", self._safe_cli_path(pcap_file), "-T", "fields"]
        for f in fields:
            cmd.extend(["-e", f])
        if display_filter:
            cmd.extend(["-Y", display_filter])

        cmd.extend(
            [
                "-E",
                "header=y",
                "-E",
                f"separator={separator}",
                "-E",
                f"aggregator={aggregator}",
                "-E",
                "quote=d",
            ]
        )

        if stream_limit:
            return await self._run_command(
                cmd,
                limit_lines=limit,
                offset_lines=offset,
                stream_limit=True,
            )
        return await self._run_command(cmd, limit_lines=limit, offset_lines=offset)

    async def stream_fields(
        self,
        pcap_file: str,
        fields: list[str],
        consumer: FieldRowConsumer,
        display_filter: str = "",
        max_rows: int = 1_000_000,
        timeout: int = 30,
    ) -> FieldStreamResult:
        """Consume tshark field rows without materializing its complete stdout."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            error = validation.get("error")
            return {"success": False, "error": error if isinstance(error, dict) else {"message": str(error)}}

        cmd = [self.tshark_path, "-n", "-r", self._safe_cli_path(pcap_file), "-T", "fields"]
        for field in fields:
            cmd.extend(["-e", field])
        if display_filter:
            cmd.extend(["-Y", display_filter])
        cmd.extend(["-E", "header=y", "-E", "separator=/t", "-E", "aggregator=,", "-E", "quote=d"])
        return await self._stream_field_rows(cmd, consumer, max_rows=max_rows, timeout=timeout)

    async def export_fields_to_file(
        self,
        pcap_file: str,
        fields: list[str],
        dest: Path,
        *,
        timeout: int,
        max_bytes: int,
    ) -> dict[str, Any]:
        """Write RFC-4180 double-quoted tab-separated field rows for every packet to ``dest``.

        The capture index loads this file in bulk with ``quote=d`` so present-empty
        fields (``""``), absent fields (unquoted empty), and embedded quotes
        (``""``) remain distinguishable.
        """
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return validation

        cmd = [self.tshark_path, "-n", "-r", self._safe_cli_path(pcap_file), "-T", "fields"]
        for field in fields:
            cmd.extend(["-e", field])
        cmd.extend(["-E", "header=y", "-E", "separator=/t", "-E", "aggregator=,", "-E", "quote=d"])
        return await self._run_to_file(cmd, dest, timeout=timeout, max_bytes=max_bytes, min_lines=2)

    async def export_objects(self, pcap_file: str, protocol: str, dest_dir: str) -> str:
        """Export Objects (--export-objects protocol,dest_dir)."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        proto_validation = self._validate_protocol(protocol, self.VALID_EXPORT_PROTOCOLS)
        if not proto_validation["success"]:
            return json.dumps(proto_validation)

        output_validation = self._validate_output_dir(dest_dir)
        if not output_validation["success"]:
            return json.dumps(output_validation)

        safe_dest = self._safe_cli_path(dest_dir)
        try:
            os.makedirs(safe_dest, exist_ok=True)
            staging = tempfile.mkdtemp(prefix=".export-", dir=safe_dest)
        except OSError as exc:
            error = {
                "type": "ExecutionError",
                "message": f"Could not create {dest_dir} or a temporary folder in it: {exc}",
            }
            return json.dumps({"success": False, "error": error})
        try:
            cmd = [
                self.tshark_path,
                "-r",
                self._safe_cli_path(pcap_file),
                "-q",
                "--export-objects",
                f"{protocol},{staging}",
            ]
            result = json.loads(await self._run_command(cmd))
            if not result["success"]:
                return json.dumps(result)
            saved: list[str] = []
            try:
                for name in sorted(os.listdir(staging)):
                    source = os.path.join(staging, name)
                    size = os.path.getsize(source)
                    target = claim_unused_path(Path(safe_dest), name)
                    try:
                        os.replace(source, target)
                    except OSError:
                        with contextlib.suppress(OSError):
                            os.unlink(target)
                        raise
                    saved.append(f"{target.name} ({size} bytes)")
            except OSError as exc:
                error = {"type": "ExecutionError", "message": f"Could not save exported objects to {dest_dir}: {exc}"}
                error["details"] = "Saved before the failure: " + (", ".join(saved) or "none")
                return json.dumps({"success": False, "error": error})
            if result.get("truncated") and not saved:
                message = f"The capture is cut short and no {protocol} objects were exported"
                error = {"type": "ExecutionError", "message": message, "details": result.get("stderr", "")}
                return json.dumps({"success": False, "error": error})
            result["data"] = "\n".join([f"Exported {len(saved)} {protocol} object(s) to {dest_dir}", *saved])
            return json.dumps(result)
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    async def search_packet_contents(
        self,
        pcap_file: str,
        match_pattern: str,
        search_type: str = "string",
        limit: int = 50,
        scope: str = "bytes",
    ) -> str:
        """Search for packets by content."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        if search_type not in {"string", "regex", "hex"}:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": f"Invalid search_type: {search_type}. Use 'string', 'regex', or 'hex'.",
                    },
                }
            )

        display_filter = ""

        if search_type == "hex" and scope in ("bytes", "details"):
            cleaned_hex = match_pattern.strip()
            if not re.fullmatch(r"^[0-9A-Fa-f]{2}(?:[:\s-]?[0-9A-Fa-f]{2})*$", cleaned_hex):
                return json.dumps(
                    {
                        "success": False,
                        "error": {
                            "type": "InvalidParameter",
                            "message": f"Invalid hex pattern: {match_pattern}",
                        },
                    }
                )
            norm_hex = re.sub(r"[\s-]+", ":", cleaned_hex)
            display_filter = f"frame contains {norm_hex}"

        elif scope == "bytes":
            if search_type == "regex":
                escaped_regex = match_pattern.replace("\\", "\\\\").replace('"', '\\"')
                display_filter = f'frame matches "{escaped_regex}"'
            else:
                safe_pattern = match_pattern.replace("\\", "\\\\").replace('"', '\\"')
                display_filter = f'frame contains "{safe_pattern}"'

        elif scope == "details":
            raw_pattern = match_pattern if search_type == "regex" else re.escape(match_pattern)
            escaped_pattern = raw_pattern.replace("\\", "\\\\").replace('"', '\\"')
            display_filter = f'frame matches "{escaped_pattern}"'

        elif scope == "filter":
            display_filter = match_pattern

        else:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": f"Invalid scope: {scope}. Use 'bytes', 'details', or 'filter'.",
                    },
                }
            )

        return await self.get_packet_list(pcap_file, limit=limit, display_filter=display_filter)

    async def follow_stream(
        self,
        pcap_file: str,
        stream_index: int,
        protocol: str = "tcp",
        mode: str = "ascii",
        limit_lines: int = 500,
        offset_lines: int = 0,
        search_content: str = "",
    ) -> str:
        """Follow Stream (-z follow) with pagination and search."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        proto_validation = self._validate_protocol(protocol, self.VALID_STREAM_PROTOCOLS)
        if not proto_validation["success"]:
            return json.dumps(proto_validation)

        mode_norm = mode.lower()
        valid_modes = {"ascii", "ebcdic", "hex", "raw", "utf-8", "yaml"}
        if mode_norm not in valid_modes:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": f"Invalid follow stream mode: {mode}",
                        "details": f"Valid options: {', '.join(sorted(valid_modes))}",
                    },
                }
            )

        proto_norm = protocol.lower()
        follow_spec = (
            f"follow,{proto_norm},{mode_norm},{stream_index},0"
            if proto_norm == "http2"
            else f"follow,{proto_norm},{mode_norm},{stream_index}"
        )

        raw = await self._run_command(
            [
                self.tshark_path,
                "-r",
                self._safe_cli_path(pcap_file),
                "-q",
                "-z",
                follow_spec,
            ],
            limit_lines=0,
            offset_lines=0,
        )

        ok, output = self._unwrap(raw)
        if not ok:
            return raw

        lines = output.splitlines()

        if search_content:
            lines = [line for line in lines if search_content in line]
            if not lines:
                return self._ok(f"No occurrences of '{search_content}' found in stream {stream_index}.")

        total_lines = len(lines)

        if offset_lines > 0:
            lines = lines[offset_lines:]

        truncated = False
        if limit_lines > 0 and len(lines) > limit_lines:
            lines = lines[:limit_lines]
            truncated = True

        final_output = "\n".join(lines)

        if truncated:
            remaining = total_lines - (offset_lines + limit_lines)
            final_output += (
                f"\n\n[Displaying {limit_lines} lines. {remaining} more lines available. "
                f"Use offset_lines={offset_lines + limit_lines} to see more.]"
            )

        return self._ok(final_output, truncated=truncated)

    async def decrypt_ssl(self, pcap_file: str, keylog_file: str) -> str:
        """Decrypt SSL/TLS using a Keylog file."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        keylog_validation = self._validate_file(keylog_file)
        if not keylog_validation["success"]:
            return json.dumps(keylog_validation)

        cmd = [
            self.tshark_path,
            "-r",
            self._safe_cli_path(pcap_file),
            "-o",
            f"tls.keylog_file:{self._safe_cli_path(keylog_file)}",
            "-q",
            "-z",
            "expert",
        ]
        return await self._run_command(cmd)

    async def decrypt_tls_traffic(
        self, pcap_file: str, keylog_file: str, display_filter: str = "", limit: int = 100
    ) -> str:
        """Decrypt TLS and extract decrypted HTTP/application data."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        keylog_validation = self._validate_file(keylog_file)
        if not keylog_validation["success"]:
            return json.dumps(keylog_validation)

        cmd = [
            self.tshark_path,
            "-r",
            self._safe_cli_path(pcap_file),
            "-o",
            f"tls.keylog_file:{self._safe_cli_path(keylog_file)}",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "http.request.method",
            "-e",
            "http.request.uri",
            "-e",
            "http.host",
            "-e",
            "http.response.code",
            "-e",
            "http.content_type",
            "-E",
            "header=y",
            "-E",
            "separator=\t",
        ]
        if display_filter:
            cmd.extend(["-Y", display_filter])
        else:
            cmd.extend(["-Y", "http"])
        limit_lines = limit + 1 if limit > 0 else 0
        return await self._run_command(cmd, limit_lines=limit_lines, stream_limit=bool(limit_lines))

    async def decrypt_wpa_traffic(
        self, pcap_file: str, wpa_keys: list[str], display_filter: str = "", limit: int = 100
    ) -> str:
        """Decrypt WPA/WPA2 traffic using passphrase keys."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        if not wpa_keys:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "At least one WPA key required. Format: 'passphrase:SSID' or just 'passphrase'",
                    },
                }
            )

        cmd = [self.tshark_path, "-r", self._safe_cli_path(pcap_file), "-o", "wlan.enable_decryption:TRUE"]
        for key in wpa_keys:
            # The 80211_keys UAT has two columns, so a key must be given as a
            # field-key/field-value pair. Putting everything inside the quoted
            # part ("wpa-pwd:<pass>:<ssid>") makes tshark read only one column
            # and reject the whole flag. Escape UAT backslashes and quotes too.
            escaped_key = key.replace("\\", "\\\\").replace('"', '\\"')
            cmd.extend(["-o", f'uat:80211_keys:"wpa-pwd","{escaped_key}"'])

        cmd.extend(
            [
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "wlan.sa",
                "-e",
                "wlan.da",
                "-e",
                "ip.src",
                "-e",
                "ip.dst",
                "-e",
                "_ws.col.Protocol",
                "-e",
                "_ws.col.Info",
                "-E",
                "header=y",
                "-E",
                "separator=\t",
            ]
        )
        if display_filter:
            cmd.extend(["-Y", display_filter])
        limit_lines = limit + 1 if limit > 0 else 0
        return await self._run_command(cmd, limit_lines=limit_lines, stream_limit=bool(limit_lines))

    async def extract_with_decode_as(
        self, pcap_file: str, decode_rules: list[str], fields: list[str], display_filter: str = "", limit: int = 100
    ) -> str:
        """Extract fields with decode-as rules applied."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        if not decode_rules:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "At least one decode rule required. Format: 'tcp.port==8080,http'",
                    },
                }
            )

        cmd = [self.tshark_path, "-r", self._safe_cli_path(pcap_file)]
        for rule in decode_rules:
            cmd.extend(["-d", rule])

        if not fields:
            fields = ["frame.number", "ip.src", "ip.dst", "_ws.col.Protocol", "_ws.col.Info"]

        cmd.extend(["-T", "fields"])
        for field in fields:
            cmd.extend(["-e", field])
        cmd.extend(["-E", "header=y", "-E", "separator=\t"])
        if display_filter:
            cmd.extend(["-Y", display_filter])
        limit_lines = limit + 1 if limit > 0 else 0
        return await self._run_command(cmd, limit_lines=limit_lines, stream_limit=bool(limit_lines))

    async def extract_with_prefs(
        self, pcap_file: str, prefs: list[str], fields: list[str], display_filter: str = "", limit: int = 100
    ) -> str:
        """Extract fields with protocol preference overrides."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        if not prefs:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "At least one preference required. Format: 'tcp.desegment_tcp_streams:TRUE'",
                    },
                }
            )

        for pref in prefs:
            pref_check = _validate_protocol_pref(pref)
            if not pref_check["success"]:
                return json.dumps(pref_check)

        cmd = [self.tshark_path, "-r", self._safe_cli_path(pcap_file)]
        for pref in prefs:
            cmd.extend(["-o", pref])

        if not fields:
            fields = ["frame.number", "ip.src", "ip.dst", "_ws.col.Protocol", "_ws.col.Info"]

        cmd.extend(["-T", "fields"])
        for field in fields:
            cmd.extend(["-e", field])
        cmd.extend(["-E", "header=y", "-E", "separator=\t"])
        if display_filter:
            cmd.extend(["-Y", display_filter])
        limit_lines = limit + 1 if limit > 0 else 0
        return await self._run_command(cmd, limit_lines=limit_lines, stream_limit=bool(limit_lines))

    async def extract_kerberos(self, pcap_file: str, limit: int = 100) -> str:
        """Extract Kerberos authentication data."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        cmd = [
            self.tshark_path,
            "-r",
            self._safe_cli_path(pcap_file),
            "-Y",
            "kerberos",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "kerberos.msg_type",
            "-e",
            "kerberos.CNameString",
            "-e",
            "kerberos.realm",
            "-e",
            "kerberos.SNameString",
            "-e",
            "kerberos.cipher",
            "-E",
            "header=y",
            "-E",
            "separator=\t",
        ]
        limit_lines = limit + 1 if limit > 0 else 0
        return await self._run_command(cmd, limit_lines=limit_lines, stream_limit=bool(limit_lines))
