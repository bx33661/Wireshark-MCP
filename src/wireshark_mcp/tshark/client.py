"""Wireshark suite client — composed from focused mixins."""

import asyncio
import contextlib
import json
import logging
import os
import re

# Subprocess execution is restricted to allowlisted Wireshark binaries and never uses a shell.
import subprocess  # nosec B404
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from ..toolchain import (
    WIRESHARK_TOOL_ENV_VARS,
    WIRESHARK_TOOL_ORDER,
)
from ._capability import CapabilityMixin
from ._capture import CaptureMixin
from ._extraction import ExtractionMixin
from ._packets import PacketsMixin
from ._stats import StatsMixin
from ._suite_ops import SuiteOpsMixin
from ._typing import FieldRowConsumer, FieldStreamResult
from ._validation import ValidationMixin
from .cache import ResultCache

logger = logging.getLogger("wireshark_mcp")

_BASELINE_STDERR_CACHE: dict[str, frozenset[str]] = {}
_INTERFACE_LINE = re.compile(r"^\d+\.\s+\S+", re.MULTILINE)


def _get_baseline_stderr_lines(binary_path: str) -> frozenset[str]:
    """Return cached benign startup stderr lines emitted by ``binary_path -v``."""
    if not binary_path or not os.path.isfile(binary_path):
        return frozenset()
    if Path(binary_path).name.lower() not in {"tshark", "tshark.exe"}:
        return frozenset()
    try:
        cache_key = str(Path(binary_path).resolve())
    except OSError:
        cache_key = binary_path
    cached = _BASELINE_STDERR_CACHE.get(cache_key)
    if cached is not None:
        return cached
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        # tshark writes UTF-8. Locale decoding (GBK on Chinese Windows) drops stderr.
        "encoding": "utf-8",
        "errors": "replace",
        "stdin": subprocess.DEVNULL,
        "timeout": 3,
    }
    if sys.platform == "win32":
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window:
            kwargs["creationflags"] = create_no_window
    try:
        proc = subprocess.run([binary_path, "-v"], **kwargs)  # nosec B603
        lines = frozenset(line.strip() for line in (proc.stderr or "").splitlines() if line.strip())
    except Exception:
        lines = frozenset()
    _BASELINE_STDERR_CACHE[cache_key] = lines
    return lines


_WINDOWS_MAX_PATH = 259


def _windows_long_path_mismatch(cmd: list[str], diagnostics: str) -> str | None:
    """Explain tshark reporting a visible file as missing on Windows.

    Wireshark 4.6 still stops at the legacy MAX_PATH limit. Prefixing ``\\\\?\\``
    does not help: tshark collapses that form and reports the file missing.
    """
    if sys.platform != "win32":
        return None
    lowered = diagnostics.lower()
    if "doesn't exist" not in lowered and "does not exist" not in lowered:
        return None
    for arg in cmd[1:]:
        if not arg or arg.startswith("-"):
            continue
        try:
            path = Path(arg)
            if len(str(path)) <= _WINDOWS_MAX_PATH or not path.is_file():
                continue
        except (OSError, ValueError):
            continue
        return (
            f"The file exists, but tshark could not open it. The path is {len(str(path))} characters, "
            "past the legacy Windows MAX_PATH limit of 259. Current tshark builds do not open these "
            "paths, including paths prefixed with \\\\?\\."
        )
    return None


class _StreamByteLimitError(Exception):
    """Internal signal raised when bounded streaming exceeds its byte ceiling."""


class WiresharkSuiteClient(
    ValidationMixin,
    CapabilityMixin,
    StatsMixin,
    PacketsMixin,
    ExtractionMixin,
    SuiteOpsMixin,
    CaptureMixin,
):
    """Production-grade Wireshark CLI suite wrapper with validation and error handling."""

    VALID_ENDPOINT_TYPES = {"eth", "ip", "ipv6", "tcp", "udp", "sctp", "wlan"}
    VALID_EXPORT_PROTOCOLS = {"http", "smb", "tftp", "imf", "dicom"}
    VALID_STREAM_PROTOCOLS = {"tcp", "udp", "tls", "http", "http2"}

    _ALLOWED_BINARIES = {name for tool in WIRESHARK_TOOL_ORDER for name in (tool, f"{tool}.exe")}
    _TOOL_ENV_VARS = WIRESHARK_TOOL_ENV_VARS
    MAX_STDOUT_BYTES = 16 * 1024 * 1024
    MAX_STREAM_STDOUT_BYTES = 50 * 1024 * 1024
    MAX_STDERR_BYTES = 1024 * 1024

    @classmethod
    def _filter_benign_stderr(cls, binary_path: str, stderr: str) -> str:
        """Strip host-global baseline startup stderr lines unrelated to the capture."""
        if not stderr:
            return ""
        baseline = _get_baseline_stderr_lines(binary_path)
        if not baseline:
            return stderr
        kept = [line for line in stderr.splitlines() if line.strip() not in baseline]
        if not kept:
            return ""
        joined = "\n".join(kept)
        return joined + ("\n" if stderr.endswith("\n") else "")

    @staticmethod
    def _is_capture_short_read(binary: str, returncode: int | None, stderr: str) -> bool:
        """Exit 2 is generic on older tshark: only a short-read diagnostic qualifies."""
        return binary in {"tshark", "tshark.exe"} and (
            returncode == 14 or (returncode == 2 and "cut short" in stderr.lower())
        )

    def __init__(
        self,
        tshark_path: str = "tshark",
        allowed_dirs: list[str] | None = None,
    ) -> None:
        self._tool_paths: dict[str, str | None] = {
            "tshark": self._resolve_tool_path("tshark", tshark_path),
            "capinfos": self._resolve_tool_path("capinfos"),
            "mergecap": self._resolve_tool_path("mergecap"),
            "editcap": self._resolve_tool_path("editcap"),
            "dumpcap": self._resolve_tool_path("dumpcap"),
            "text2pcap": self._resolve_tool_path("text2pcap"),
        }
        self.tshark_path = self._tool_paths["tshark"] or tshark_path
        self.capinfos_path = self._tool_paths["capinfos"]
        self.mergecap_path = self._tool_paths["mergecap"]
        self.editcap_path = self._tool_paths["editcap"]
        self.dumpcap_path = self._tool_paths["dumpcap"]
        self.text2pcap_path = self._tool_paths["text2pcap"]
        self._version: str | None = None
        self._cache = ResultCache()

        self._allowed_dirs: list[Path] | None = None
        if allowed_dirs:
            resolved_dirs = [Path(d).expanduser().resolve() for d in allowed_dirs]
            invalid_dirs = [str(path) for path in resolved_dirs if not path.is_dir()]
            if invalid_dirs:
                raise ValueError("Allowed directories must already exist and be directories")
            self._allowed_dirs = resolved_dirs
            logger.info("Path sandbox enabled: %s", self._allowed_dirs)

    @staticmethod
    def _ok(data: str, stderr: str = "", truncated: bool = False) -> str:
        """Wrap successful command output in the canonical success envelope.

        Every client method returns this shape (or an error envelope), so the
        raw text lives in ``data`` and is never re-parsed by consumers — output
        that happens to look like JSON can no longer be mistaken for an error.
        Diagnostic stderr is kept in a separate field so it never corrupts
        structured (``-T json`` / ``-T fields``) output in ``data``.
        """
        envelope: dict[str, Any] = {"success": True, "data": data}
        if stderr:
            envelope["stderr"] = stderr
        if truncated:
            envelope["truncated"] = True
        return json.dumps(envelope)

    @staticmethod
    def _unwrap(result: str) -> tuple[bool, str]:
        """Extract (success, text) from a client envelope for internal reuse.

        On a success envelope, returns the ``data`` text. On an error envelope,
        returns ``(False, <original envelope>)`` so callers can propagate it
        unchanged. Non-envelope strings are treated as raw success text.
        """
        try:
            parsed = json.loads(result)
        except (json.JSONDecodeError, ValueError):
            return True, result
        if isinstance(parsed, dict) and "success" in parsed:
            if parsed.get("success") is True:
                data = parsed.get("data", "")
                return True, data if isinstance(data, str) else json.dumps(data)
            return False, result
        return True, result

    @classmethod
    def _output_paths(cls, cmd: list[str]) -> list[str]:
        """Return files a command writes to so their cache entries can be invalidated."""
        paths: list[str] = []
        for i, arg in enumerate(cmd):
            if arg == "-w" and i + 1 < len(cmd):
                paths.append(cmd[i + 1])
            elif arg.startswith("-w") and len(arg) > 2:
                paths.append(arg[2:])

        binary = cls._get_binary_name(cmd[0]).removesuffix(".exe") if cmd else ""
        if binary == "editcap":
            if "-r" in cmd:
                r_idx = cmd.index("-r")
                if r_idx + 2 < len(cmd):
                    paths.append(cmd[r_idx + 2])
            elif len(cmd) >= 3:
                paths.append(cmd[-1])
        elif binary == "text2pcap" and len(cmd) >= 3:
            paths.append(cmd[-1])
        return paths

    @classmethod
    def _is_cacheable_command(cls, cmd: list[str]) -> bool:
        """Cache only read-only offline tshark commands without side-effecting write flags."""
        if not cmd:
            return False
        binary = cls._get_binary_name(cmd[0]).removesuffix(".exe")
        if binary != "tshark":
            return False
        has_read = False
        for arg in cmd[1:]:
            if arg == "-r" or (arg.startswith("-r") and len(arg) > 2) or arg.split("=", 1)[0] == "--read-file":
                has_read = True
            elif (
                arg in ("-w", "-i", "-D")
                or (arg.startswith(("-w", "-i")) and len(arg) > 2)
                or arg.split("=", 1)[0]
                in ("--write-file", "--interface", "--export-objects", "--export-tls-session-keys")
            ):
                return False
        return has_read

    @classmethod
    def _extract_read_file(cls, cmd: list[str]) -> str | None:
        """Extract the offline input capture path if ``cmd`` is cacheable."""
        if not cls._is_cacheable_command(cmd):
            return None
        for i, arg in enumerate(cmd[1:], start=1):
            if arg == "-r" and i + 1 < len(cmd):
                return cmd[i + 1]
            if arg.startswith("-r") and len(arg) > 2:
                return arg[2:]
            if arg.startswith("--read-file="):
                return arg.split("=", 1)[1]
            if arg == "--read-file" and i + 1 < len(cmd):
                return cmd[i + 1]
        return None

    _SENSITIVE_UAT_RE = re.compile(r"^uat:([A-Za-z0-9_.-]+):(.*)$", re.DOTALL)
    _SENSITIVE_PREF_RE = re.compile(
        r"^([a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.(?:[a-z0-9_.-]*(?:keylog|key_file|key_info_file|private_key|privkey|decipherkey|passphrase|password|secret|_pwd)[a-z0-9_.-]*|file|key)):(.+)$",
        re.IGNORECASE | re.DOTALL,
    )

    @classmethod
    def _redact_arg(cls, arg: str) -> str | None:
        """Return a redacted replacement for a sensitive argument, or None if safe."""
        uat_match = cls._SENSITIVE_UAT_RE.match(arg)
        if uat_match:
            return f"uat:{uat_match.group(1)}:<redacted>"
        pref_match = cls._SENSITIVE_PREF_RE.match(arg)
        if pref_match:
            return f"{pref_match.group(1)}:<redacted>"
        return None

    @classmethod
    def _redact_command(cls, cmd: list[str]) -> str:
        """Render a command without exposing passphrases, UATs, or key/keylog paths."""
        redacted: list[str] = []
        for arg in cmd:
            replacement = cls._redact_arg(arg)
            redacted.append(replacement if replacement is not None else arg)
        return " ".join(redacted)

    @classmethod
    def _redact_diagnostics(cls, text: str, cmd: list[str]) -> str:
        """Remove sensitive command arguments from subprocess diagnostics."""
        for arg in cmd:
            if cls._redact_arg(arg) is not None:
                text = text.replace(arg, "<redacted>")
        return text

    @staticmethod
    def _paginate(output: str, limit_lines: int, offset_lines: int) -> tuple[str, bool]:
        """Slice full command output to an offset/limit window.

        Returns the windowed text and whether it was truncated. A truncation
        footer is appended so callers can page forward. Applied *after* caching
        so the cache always holds the complete output.
        """
        lines = output.splitlines()
        total_lines = len(lines)

        if offset_lines > 0:
            lines = lines[offset_lines:]

        truncated = False
        if limit_lines > 0 and len(lines) > limit_lines:
            lines = lines[:limit_lines]
            truncated = True

        final_output = "\n".join(lines)
        if truncated:
            final_output += (
                f"\n\n[Showing {limit_lines}/{total_lines} lines. Next: offset={offset_lines + limit_lines}]"
            )
        return final_output, truncated

    @staticmethod
    async def _read_stream_bounded(
        stream: asyncio.StreamReader,
        maximum: int,
        proc: asyncio.subprocess.Process,
    ) -> tuple[bytes, bool]:
        """Drain one pipe while enforcing a byte ceiling and killing on overflow."""
        chunks = bytearray()
        while True:
            chunk = await stream.read(min(64 * 1024, maximum + 1 - len(chunks)))
            if not chunk:
                return bytes(chunks), False
            chunks.extend(chunk)
            if len(chunks) > maximum:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                return bytes(chunks[:maximum]), True

    @staticmethod
    async def _iter_lines_bounded(
        stream: asyncio.StreamReader,
        max_bytes: int,
        proc: asyncio.subprocess.Process,
    ) -> AsyncIterator[bytes]:
        """Yield newline-delimited lines using bounded chunk reads without 64 KiB LimitOverrunError."""
        read_fn = getattr(stream, "read", None)
        if read_fn is None:
            total_bytes = 0
            while True:
                line_bytes = await stream.readline()
                if not line_bytes:
                    return
                total_bytes += len(line_bytes)
                if total_bytes > max_bytes:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                    raise _StreamByteLimitError
                yield line_bytes

        buffer = bytearray()
        yielded_bytes = 0
        while True:
            remaining = max_bytes + 1 - yielded_bytes - len(buffer)
            if remaining <= 0:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                raise _StreamByteLimitError
            chunk = await read_fn(min(64 * 1024, remaining))
            if not chunk:
                if buffer:
                    yielded_bytes += len(buffer)
                    if yielded_bytes > max_bytes:
                        with contextlib.suppress(ProcessLookupError):
                            proc.kill()
                        raise _StreamByteLimitError
                    yield bytes(buffer)
                return
            buffer.extend(chunk)
            while True:
                nl = buffer.find(b"\n")
                if nl < 0:
                    break
                line_bytes = bytes(buffer[: nl + 1])
                del buffer[: nl + 1]
                yielded_bytes += len(line_bytes)
                if yielded_bytes > max_bytes:
                    with contextlib.suppress(ProcessLookupError):
                        proc.kill()
                    raise _StreamByteLimitError
                yield line_bytes
            if yielded_bytes + len(buffer) > max_bytes:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                raise _StreamByteLimitError

    async def _read_process_output(
        self,
        proc: asyncio.subprocess.Process,
        *,
        limit_lines: int = 0,
        offset_lines: int = 0,
        stream_limit: bool = False,
        timeout: int = 30,
    ) -> tuple[str, str, bool, str | None, bool, bool]:
        """Read process stdout and stderr with optional streaming truncation.

        Returns (final_output, error, truncated, raw_to_cache, byte_limit_exceeded, killed_for_limit).
        """
        can_stream = (
            stream_limit
            and limit_lines > 0
            and proc.stdout is not None
            and (hasattr(proc.stdout, "read") or hasattr(proc.stdout, "readline"))
        )

        if can_stream:
            lines: list[str] = []
            target_lines = offset_lines + limit_lines
            truncated = False
            killed_for_limit = False
            stdout_exceeded = False
            read_lines = 0

            stderr_task = (
                asyncio.create_task(self._read_stream_bounded(proc.stderr, self.MAX_STDERR_BYTES, proc))
                if proc.stderr is not None
                else None
            )

            stdout_stream = proc.stdout
            if stdout_stream is None:  # defensive: guarded by can_stream above
                raise RuntimeError("subprocess stdout pipe is unavailable")
            try:
                try:
                    async for line_bytes in self._iter_lines_bounded(stdout_stream, self.MAX_STDOUT_BYTES, proc):
                        read_lines += 1
                        if read_lines > target_lines:
                            truncated = True
                            killed_for_limit = True
                            with contextlib.suppress(ProcessLookupError):
                                proc.kill()
                            break
                        lines.append(line_bytes.decode("utf-8", errors="replace").rstrip("\r\n"))
                except _StreamByteLimitError:
                    truncated = True
                    stdout_exceeded = True
                    killed_for_limit = True
            except (asyncio.CancelledError, Exception):
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
                if stderr_task is not None:
                    stderr_task.cancel()
                raise

            await proc.wait()
            stderr_bytes = b""
            stderr_exceeded = False
            if stderr_task is not None:
                stderr_bytes, stderr_exceeded = await stderr_task

            error = stderr_bytes.decode("utf-8", errors="replace")
            windowed = lines[offset_lines:] if offset_lines > 0 else lines
            final_output = "\n".join(windowed)
            if truncated:
                final_output += (
                    f"\n\n[Showing {limit_lines}/{read_lines} lines. Next: offset={offset_lines + limit_lines}]"
                )
            raw_to_cache = "\n".join(lines) if not truncated and not stdout_exceeded else None
            return final_output, error, truncated, raw_to_cache, (stdout_exceeded or stderr_exceeded), killed_for_limit

        stdout_pipe = getattr(proc, "stdout", None)
        stderr_pipe = getattr(proc, "stderr", None)
        if stdout_pipe is None or stderr_pipe is None:
            try:
                stdout, stderr = await proc.communicate()
            except (asyncio.CancelledError, Exception):
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                raise
            exceeded = len(stdout) > self.MAX_STDOUT_BYTES or len(stderr) > self.MAX_STDERR_BYTES
            stdout = stdout[: self.MAX_STDOUT_BYTES]
            stderr = stderr[: self.MAX_STDERR_BYTES]
        else:
            stdout_task = asyncio.create_task(self._read_stream_bounded(stdout_pipe, self.MAX_STDOUT_BYTES, proc))
            stderr_task = asyncio.create_task(self._read_stream_bounded(stderr_pipe, self.MAX_STDERR_BYTES, proc))
            try:
                (stdout, stdout_exceeded), (stderr, stderr_exceeded) = await asyncio.gather(stdout_task, stderr_task)
                await proc.wait()
            except (asyncio.CancelledError, Exception):
                stdout_task.cancel()
                stderr_task.cancel()
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                raise
            exceeded = stdout_exceeded or stderr_exceeded
        output = stdout.decode("utf-8", errors="replace")
        error = stderr.decode("utf-8", errors="replace")
        final_output, truncated = self._paginate(output, limit_lines, offset_lines)
        return final_output, error, truncated, output if not exceeded else None, exceeded, False

    async def _stream_field_rows(
        self,
        cmd: list[str],
        consumer: FieldRowConsumer,
        *,
        max_rows: int,
        timeout: int = 30,
    ) -> FieldStreamResult:
        """Run one fields command and fold decoded rows through a consumer.

        This seam owns subprocess lifetime, byte/row limits, stderr draining,
        timeout, and cancellation. Callers only keep their aggregate state.
        Streamed results intentionally bypass the raw-output cache.
        """
        binary = self._get_binary_name(cmd[0]) if cmd else ""
        if binary not in self._ALLOWED_BINARIES:
            return {
                "success": False,
                "error": {
                    "type": "SecurityError",
                    "message": f"Execution of '{binary}' is not allowed",
                },
            }
        if max_rows < 1:
            return {
                "success": False,
                "error": {"type": "InvalidParameter", "message": "max_rows must be positive"},
            }

        process_kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if create_no_window:
                process_kwargs["creationflags"] = create_no_window

        try:
            proc = await asyncio.create_subprocess_exec(*cmd, **process_kwargs)
        except Exception as exc:
            logger.exception("Stream command execution failed: %s", self._redact_command(cmd))
            return {
                "success": False,
                "error": {
                    "type": "ExecutionError",
                    "message": "Command execution failed",
                    "details": str(exc),
                },
            }
        stderr_task = (
            asyncio.create_task(self._read_stream_bounded(proc.stderr, self.MAX_STDERR_BYTES, proc))
            if proc.stderr is not None
            else None
        )

        async def stop_stderr_reader() -> None:
            if stderr_task is None:
                return
            if not stderr_task.done():
                stderr_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await stderr_task

        async def consume() -> FieldStreamResult:
            rows = 0
            bytes_read = 0
            header_seen = False
            stdout = proc.stdout
            if stdout is None:
                raise RuntimeError("subprocess stdout pipe is unavailable")
            try:
                async for line_bytes in self._iter_lines_bounded(stdout, self.MAX_STREAM_STDOUT_BYTES, proc):
                    bytes_read += len(line_bytes)
                    line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not header_seen:
                        header_seen = True
                        continue
                    if not line:
                        continue
                    if rows >= max_rows:
                        with contextlib.suppress(ProcessLookupError):
                            proc.kill()
                        return {
                            "success": False,
                            "rows": rows,
                            "bytes_read": bytes_read,
                            "error": {
                                "type": "LimitExceeded",
                                "message": f"Matching packet rows exceed the {max_rows} row limit",
                            },
                        }
                    consumer([_unquote_tsv_cell(cell) for cell in line.split("\t")])
                    rows += 1
            except _StreamByteLimitError:
                return {
                    "success": False,
                    "rows": rows,
                    "bytes_read": self.MAX_STREAM_STDOUT_BYTES + 1,
                    "error": {
                        "type": "LimitExceeded",
                        "message": f"Streamed stdout exceeded {self.MAX_STREAM_STDOUT_BYTES} bytes",
                    },
                }

            await proc.wait()
            stderr = ""
            stderr_exceeded = False
            if stderr_task is not None:
                stderr_bytes, stderr_exceeded = await stderr_task
                stderr = stderr_bytes.decode("utf-8", errors="replace")
            if stderr_exceeded:
                return {
                    "success": False,
                    "rows": rows,
                    "bytes_read": bytes_read,
                    "error": {"type": "LimitExceeded", "message": "tshark stderr exceeded its safety limit"},
                }
            # Same downgrade as _run_command: exit 14 means the capture was
            # truncated mid-packet; the rows already streamed are still valid.
            # Old tshark (3.x/4.0/4.2) reports a mid-packet truncation with exit
            # code 2; 4.4+ uses the dedicated warning code 14. Either way the rows
            # dissected so far are valid, so both downgrade when output exists.
            short_read = (
                proc.returncode != 0 and self._is_capture_short_read(binary, proc.returncode, stderr) and rows > 0
            )
            if proc.returncode != 0 and not short_read:
                return {
                    "success": False,
                    "rows": rows,
                    "bytes_read": bytes_read,
                    "error": {
                        "type": "ExecutionError",
                        "message": f"Command failed with exit code {proc.returncode}",
                        "details": self._redact_diagnostics(stderr, cmd),
                    },
                }
            result: FieldStreamResult = {"success": True, "rows": rows, "bytes_read": bytes_read}
            if short_read:
                result["short_read"] = True
            filtered_stderr = self._filter_benign_stderr(cmd[0], stderr)
            if filtered_stderr:
                result["stderr"] = self._redact_diagnostics(filtered_stderr, cmd)
            return result

        try:
            result = await asyncio.wait_for(consume(), timeout=timeout)
            if not result["success"]:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                await stop_stderr_reader()
            return result
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            await stop_stderr_reader()
            return {
                "success": False,
                "error": {"type": "TimeoutError", "message": f"Command timed out after {timeout} seconds"},
            }
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            await stop_stderr_reader()
            raise
        except Exception as exc:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            await stop_stderr_reader()
            logger.exception("Stream command failed while consuming rows: %s", self._redact_command(cmd))
            return {
                "success": False,
                "error": {
                    "type": "ExecutionError",
                    "message": "Command output could not be consumed",
                    "details": str(exc),
                },
            }

    async def _run_to_file(
        self,
        cmd: list[str],
        dest: Path,
        *,
        timeout: int,
        max_bytes: int,
        min_lines: int = 1,
    ) -> dict[str, Any]:
        """Run one allowlisted command with stdout written straight to ``dest``.

        Used for bulk exports (the capture index) where piping every line through
        Python would dominate the cost. The file is bounded by polling its size;
        stderr is drained in the background with the usual ceiling.
        """
        binary = self._get_binary_name(cmd[0]) if cmd else ""
        if binary not in self._ALLOWED_BINARIES:
            return {
                "success": False,
                "error": {"type": "SecurityError", "message": f"Execution of '{binary}' is not allowed"},
            }

        process_kwargs: dict[str, Any] = {"stderr": subprocess.PIPE, "stdin": subprocess.DEVNULL}
        if sys.platform == "win32":
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if create_no_window:
                process_kwargs["creationflags"] = create_no_window

        with dest.open("wb") as handle:
            try:
                proc = await asyncio.create_subprocess_exec(*cmd, stdout=handle, **process_kwargs)
            except Exception as exc:
                logger.exception("File export execution failed: %s", self._redact_command(cmd))
                return {
                    "success": False,
                    "error": {"type": "ExecutionError", "message": "Command execution failed", "details": str(exc)},
                }
            stderr_task = (
                asyncio.create_task(self._read_stream_bounded(proc.stderr, self.MAX_STDERR_BYTES, proc))
                if proc.stderr is not None
                else None
            )

            async def stop() -> None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                if stderr_task is not None and not stderr_task.done():
                    stderr_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await stderr_task

            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            try:
                while proc.returncode is None:
                    with contextlib.suppress(asyncio.TimeoutError):
                        await asyncio.wait_for(proc.wait(), timeout=0.5)
                    if dest.stat().st_size > max_bytes:
                        await stop()
                        return {
                            "success": False,
                            "error": {"type": "LimitExceeded", "message": f"Export exceeded {max_bytes} bytes"},
                        }
                    if proc.returncode is None and loop.time() > deadline:
                        await stop()
                        return {
                            "success": False,
                            "error": {"type": "TimeoutError", "message": f"Command timed out after {timeout} seconds"},
                        }
            except (asyncio.CancelledError, Exception):
                await stop()
                raise

        stderr = ""
        if stderr_task is not None:
            stderr_bytes, _ = await stderr_task
            stderr = stderr_bytes.decode("utf-8", errors="replace")
        bytes_written = dest.stat().st_size
        short_read = (
            proc.returncode != 0
            and self._is_capture_short_read(binary, proc.returncode, stderr)
            and bytes_written > 0
            and _has_at_least_lines(dest, min_lines)
        )
        if proc.returncode != 0 and not short_read:
            return {
                "success": False,
                "error": {
                    "type": "ExecutionError",
                    "message": f"Command failed with exit code {proc.returncode}",
                    "details": self._redact_diagnostics(stderr, cmd),
                },
            }
        result: dict[str, Any] = {"success": True, "bytes_written": bytes_written}
        if short_read:
            result["short_read"] = True
        filtered_stderr = self._filter_benign_stderr(cmd[0], stderr)
        if filtered_stderr:
            result["stderr"] = self._redact_diagnostics(filtered_stderr, cmd)
        return result

    async def _run_command(
        self,
        cmd: list[str],
        limit_lines: int = 0,
        offset_lines: int = 0,
        timeout: int = 30,
        stream_limit: bool = False,
        *,
        accept_interface_listing: bool = False,
    ) -> str:
        """Run command with error handling, validation, timeout, and caching."""
        pcap_file = self._extract_read_file(cmd)

        # The cache stores the full, unpaginated stdout keyed by the command only.
        # Pagination is applied *after* retrieval so different offset/limit values
        # over the same command never pollute one another.
        if pcap_file:
            cached = self._cache.get(pcap_file, cmd)
            if cached is not None:
                logger.debug("Cache hit for: %s", self._redact_command(cmd[:4]))
                text, truncated = self._paginate(cached, limit_lines, offset_lines)
                return self._ok(text, truncated=truncated)

        binary = self._get_binary_name(cmd[0]) if cmd else ""
        if binary not in self._ALLOWED_BINARIES:
            logger.error("Blocked execution of disallowed binary: %s", binary)
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "SecurityError",
                        "message": f"Execution of '{binary}' is not allowed",
                        "details": f"Allowed binaries: {', '.join(sorted(self._ALLOWED_BINARIES))}",
                    },
                }
            )

        safe_command = self._redact_command(cmd)
        logger.debug("Executing: %s", safe_command)
        try:
            process_kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "stdin": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if create_no_window:
                    process_kwargs["creationflags"] = create_no_window
            proc = await asyncio.create_subprocess_exec(*cmd, **process_kwargs)

            try:
                (
                    final_output,
                    error,
                    truncated,
                    raw_to_cache,
                    byte_limit_exceeded,
                    killed_for_limit,
                ) = await asyncio.wait_for(
                    self._read_process_output(
                        proc,
                        limit_lines=limit_lines,
                        offset_lines=offset_lines,
                        stream_limit=stream_limit,
                        timeout=timeout,
                    ),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                logger.warning("Command timed out after %ds: %s", timeout, safe_command)
                return json.dumps(
                    {
                        "success": False,
                        "error": {
                            "type": "TimeoutError",
                            "message": f"Command timed out after {timeout} seconds",
                            "details": "The Wireshark subprocess was terminated.",
                        },
                    }
                )
            except (asyncio.CancelledError, Exception):
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
                raise

            if byte_limit_exceeded:
                logger.warning("Command exceeded output limit and was terminated: %s", safe_command)
                return json.dumps(
                    {
                        "success": False,
                        "error": {
                            "type": "LimitExceeded",
                            "message": "Wireshark subprocess output exceeded the safety limit",
                            "details": (
                                f"stdout is limited to {self.MAX_STDOUT_BYTES} bytes and "
                                f"stderr to {self.MAX_STDERR_BYTES} bytes"
                            ),
                        },
                    }
                )

            if proc.returncode != 0 and not killed_for_limit:
                # A capture truncated mid-packet (a sniffer killed with pkill leaves
                # exactly this) makes tshark exit 14 on 4.4+ and 2 on older releases
                # while the rows dissected so far stay valid, and stderr carries the
                # "cut short" note. Downgrade to a success envelope with that note
                # instead of failing every tool on an otherwise usable capture.
                # Object export writes files and prints nothing, so it has no rows to check.
                if self._is_capture_short_read(binary, proc.returncode, error) and (
                    final_output or "--export-objects" in cmd
                ):
                    truncated = True
                    logger.warning(
                        "tshark reported a truncated capture (exit %d); returning partial output: %s",
                        proc.returncode,
                        safe_command,
                    )
                elif accept_interface_listing and _INTERFACE_LINE.search(final_output or ""):
                    # tshark -D prints extcap interfaces and then exits non-zero when
                    # Npcap is absent. The interface rows are the result; stderr explains why
                    # local adapters are missing.
                    logger.warning(
                        "Interface list exited %d; keeping stdout rows: %s",
                        proc.returncode,
                        safe_command,
                    )
                    stderr_note = self._filter_benign_stderr(cmd[0], error) if error else ""
                    return self._ok(final_output, stderr_note)
                else:
                    logger.warning("Command failed (exit %d): %s", proc.returncode, safe_command)
                    diagnostics = self._redact_diagnostics(error or final_output, cmd)
                    long_path = _windows_long_path_mismatch(cmd, diagnostics)
                    return json.dumps(
                        {
                            "success": False,
                            "error": {
                                "type": "ExecutionError",
                                "message": long_path or f"Command failed with exit code {proc.returncode}",
                                "details": diagnostics,
                            },
                        }
                    )

            for out_path in self._output_paths(cmd):
                self._cache.invalidate_file(out_path)

            # The stdout-only cache cannot retain the short-read warning. Do not
            # turn a second read of an incomplete capture into an unqualified hit.
            if pcap_file and raw_to_cache is not None and proc.returncode == 0:
                self._cache.put(pcap_file, cmd, raw_to_cache)

            stderr_note = self._filter_benign_stderr(cmd[0], error) if (error and not killed_for_limit) else ""
            return self._ok(final_output, stderr_note, truncated=truncated)

        except Exception as e:
            logger.exception("Command execution failed: %s", self._redact_command(cmd))
            return json.dumps(
                {
                    "success": False,
                    "error": {
                        "type": "ExecutionError",
                        "message": "Command execution failed",
                        "details": str(e),
                    },
                }
            )


def _unquote_tsv_cell(cell: str) -> str:
    """Decode one TSV cell emitted by tshark (RFC-4180 doubled quotes under quote=d)."""
    s = cell.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('""', '"')
    return s


def _has_at_least_lines(path: Path, min_lines: int) -> bool:
    """Return True when ``path`` has at least ``min_lines`` non-empty lines."""
    if min_lines <= 1:
        return path.stat().st_size > 0
    seen = 0
    with path.open("rb") as handle:
        for line in handle:
            if line.strip():
                seen += 1
                if seen >= min_lines:
                    return True
    return False


TSharkClient = WiresharkSuiteClient
