"""Suite file operations mixin (capinfos, mergecap, editcap, text2pcap)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ._typing import _ClientProtocol

if TYPE_CHECKING:
    from collections.abc import Sequence


class SuiteOpsMixin(_ClientProtocol):
    """File info, merge, editcap operations, text2pcap import, filter-and-save."""

    _FRAME_RANGE = re.compile(r"^([1-9]\d{0,9})(?:-([1-9]\d{0,9}))?$")
    MAX_FRAME_RANGE_TOKENS = 1000
    MAX_FRAME_NUMBER = 1_000_000_000

    def _validate_capture_output(self, output_file: str, input_files: Sequence[str]) -> dict[str, Any]:
        validation = self._validate_output_path(output_file)
        if not validation["success"]:
            return validation

        output_path = Path(self._safe_cli_path(output_file))
        if output_path.is_symlink():
            return {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": "Output path is a symbolic link. Choose a regular file path.",
                },
            }
        if output_path.exists() and not os.access(output_path, os.W_OK):
            return {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": "Output file exists and is not writable. Choose a different output file.",
                },
            }
        try:
            if output_path.exists() and any(
                output_path.samefile(self._safe_cli_path(input_file)) for input_file in input_files
            ):
                return {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "Output path refers to an input file. Choose a different output file.",
                    },
                }
        except OSError:
            return {
                "success": False,
                "error": {"type": "InvalidParameter", "message": "Could not compare output and input files"},
            }
        return validation

    def _partial_path(self, output_file: str) -> str:
        """Return a short hidden path next to output_file, keeping the suffixes that select compression."""
        out = Path(self._safe_cli_path(output_file))
        suffix = "".join(s for s in out.suffixes[-2:] if len(s) <= 8)
        return str(out.with_name(f".partial-{uuid.uuid4().hex[:12]}{suffix}"))

    async def _run_and_publish(self, cmd: list[str], partial: str, output_file: str) -> str:
        """Run cmd and move its output from partial to output_file only if it succeeded."""
        try:
            result = await self._run_command(cmd)
            parsed = json.loads(result)
            if not parsed.get("success"):
                parsed["error"]["message"] += f"; nothing was saved to {output_file}"
                return json.dumps(parsed)
            if not os.path.exists(partial):
                return json.dumps(
                    {
                        "success": False,
                        "error": {"type": "ExecutionError", "message": f"No output was written to {output_file}"},
                    }
                )
            safe_out = self._safe_cli_path(output_file)
            await self._replace_output(partial, safe_out)
            self._cache.invalidate_file(safe_out)
            return result
        except OSError as exc:
            return json.dumps(
                {
                    "success": False,
                    "error": {"type": "ExecutionError", "message": f"Could not save {output_file}: {exc}"},
                }
            )
        finally:
            with contextlib.suppress(OSError):
                os.unlink(partial)

    @staticmethod
    async def _replace_output(partial: str, safe_out: str, attempts: int = 5) -> None:
        """Move partial onto safe_out, keeping an existing output's mode and waiting out brief Windows locks."""
        if os.name != "nt" and os.path.exists(safe_out):
            shutil.copymode(safe_out, partial)
        for attempt in range(attempts):
            try:
                os.replace(partial, safe_out)
                return
            except PermissionError:
                if attempt + 1 >= attempts:
                    raise
                await asyncio.sleep(0.05 * (attempt + 1))

    async def get_file_info(self, pcap_file: str) -> str:
        """Capinfos: Get file metadata."""
        validation = self._validate_file(pcap_file)
        if not validation["success"]:
            return json.dumps(validation)

        required = self._require_tool("capinfos")
        if not required["success"]:
            return json.dumps(required)

        capinfos_path = self._get_checked_tool_path("capinfos")
        return await self._run_command([capinfos_path, self._safe_cli_path(pcap_file)])

    async def merge_pcap_files(self, output_file: str, input_files: list[str]) -> str:
        """Mergecap: Merge multiple pcaps."""
        required = self._require_tool("mergecap")
        if not required["success"]:
            return json.dumps(required)

        for f in input_files:
            validation = self._validate_file(f)
            if not validation["success"]:
                return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, input_files)
        if not output_validation["success"]:
            return json.dumps(output_validation)

        mergecap_path = self._get_checked_tool_path("mergecap")
        partial = self._partial_path(output_file)
        cmd = [mergecap_path, "-w", partial] + [self._safe_cli_path(f) for f in input_files]
        return await self._run_and_publish(cmd, partial, output_file)

    async def editcap_trim(
        self,
        input_file: str,
        output_file: str,
        start_time: str = "",
        stop_time: str = "",
    ) -> str:
        """Editcap: Trim packets by timestamp window."""
        required = self._require_tool("editcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        editcap_path = self._get_checked_tool_path("editcap")
        cmd = [editcap_path]
        if start_time:
            cmd.extend(["-A", start_time])
        if stop_time:
            cmd.extend(["-B", stop_time])
        partial = self._partial_path(output_file)
        cmd.extend([self._safe_cli_path(input_file), partial])
        return await self._run_and_publish(cmd, partial, output_file)

    async def editcap_split(
        self,
        input_file: str,
        output_prefix: str,
        packets_per_file: int = 0,
        seconds_per_file: int = 0,
    ) -> str:
        """Editcap: Split a capture by packet count or interval."""
        required = self._require_tool("editcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_output_path(output_prefix)
        if not output_validation["success"]:
            return json.dumps(output_validation)

        if packets_per_file <= 0 and seconds_per_file <= 0:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "Provide packets_per_file or seconds_per_file for editcap split",
                    },
                }
            )

        editcap_path = self._get_checked_tool_path("editcap")
        cmd = [editcap_path]
        if packets_per_file > 0:
            cmd.extend(["-c", str(packets_per_file)])
        if seconds_per_file > 0:
            cmd.extend(["-i", str(seconds_per_file)])
        cmd.extend([self._safe_cli_path(input_file), self._safe_cli_path(output_prefix)])
        return await self._run_command(cmd)

    async def editcap_time_shift(self, input_file: str, output_file: str, seconds: float) -> str:
        """Editcap: Shift packet timestamps by a relative amount."""
        required = self._require_tool("editcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        editcap_path = self._get_checked_tool_path("editcap")
        partial = self._partial_path(output_file)
        cmd = [editcap_path, "-t", str(seconds), self._safe_cli_path(input_file), partial]
        return await self._run_and_publish(cmd, partial, output_file)

    async def editcap_deduplicate(self, input_file: str, output_file: str, duplicate_window: int = 5) -> str:
        """Editcap: Remove duplicate packets using a configurable packet window."""
        required = self._require_tool("editcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        editcap_path = self._get_checked_tool_path("editcap")
        partial = self._partial_path(output_file)
        cmd = [
            editcap_path,
            "-D",
            str(duplicate_window),
            self._safe_cli_path(input_file),
            partial,
        ]
        return await self._run_and_publish(cmd, partial, output_file)

    async def editcap_extract_frames(self, input_file: str, output_file: str, frame_ranges: str) -> str:
        """Editcap: Extract specific frame ranges to a new pcap (-r)."""
        required = self._require_tool("editcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        frame_tokens = frame_ranges.strip().split()
        valid_ranges = bool(frame_tokens) and len(frame_tokens) <= self.MAX_FRAME_RANGE_TOKENS
        for token in frame_tokens:
            match = self._FRAME_RANGE.fullmatch(token)
            if match is None:
                valid_ranges = False
                break
            start = int(match.group(1))
            end = int(match.group(2) or match.group(1))
            if start > self.MAX_FRAME_NUMBER or end > self.MAX_FRAME_NUMBER or end < start:
                valid_ranges = False
                break
        if not valid_ranges:
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "InvalidParameter",
                        "message": "frame_ranges must contain only positive frames or ranges, e.g. '1-10 15 20-30'",
                    },
                }
            )

        safe_out = self._safe_cli_path(output_file)
        editcap_path = self._get_checked_tool_path("editcap")
        partial = self._partial_path(output_file)
        cmd = [editcap_path, "-r", self._safe_cli_path(input_file), partial] + frame_tokens
        result = await self._run_and_publish(cmd, partial, output_file)

        ok, text = self._unwrap(result)
        if ok and os.path.exists(safe_out):
            return self._ok(f"Extracted frames {frame_ranges} to {output_file}\n{text}")
        return result

    async def text2pcap_import(
        self,
        input_text_file: str,
        output_file: str,
        encapsulation: str = "ether",
        timestamp_format: str = "",
        ascii_mode: bool = False,
    ) -> str:
        """Text2pcap: Convert an ASCII or hex dump into a capture file."""
        required = self._require_tool("text2pcap")
        if not required["success"]:
            return json.dumps(required)

        validation = self._validate_file(input_text_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_text_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        text2pcap_path = self._get_checked_tool_path("text2pcap")
        cmd = [text2pcap_path]
        if timestamp_format:
            cmd.extend(["-t", timestamp_format])
        if ascii_mode:
            cmd.append("-a")
        if encapsulation:
            cmd.extend(["-E", encapsulation])
        cmd.extend([self._safe_cli_path(input_text_file), self._safe_cli_path(output_file)])
        return await self._run_command(cmd)

    async def filter_and_save(self, input_file: str, output_file: str, display_filter: str) -> str:
        """Filter packets and save to new file."""
        validation = self._validate_file(input_file)
        if not validation["success"]:
            return json.dumps(validation)

        output_validation = self._validate_capture_output(output_file, (input_file,))
        if not output_validation["success"]:
            return json.dumps(output_validation)

        safe_out = self._safe_cli_path(output_file)
        partial = self._partial_path(output_file)
        cmd = [self.tshark_path, "-r", self._safe_cli_path(input_file), "-Y", display_filter, "-w", partial]
        result = await self._run_and_publish(cmd, partial, output_file)

        ok, text = self._unwrap(result)
        if ok and os.path.exists(safe_out):
            return self._ok(f"Filtered packets saved to {output_file}\n{text}")
        return result
