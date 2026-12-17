"""Tests for TSharkClient core functionality."""

import asyncio
import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest

from wireshark_mcp.tshark._capability import parse_suite_version
from wireshark_mcp.tshark.client import TSharkClient, _windows_long_path_mismatch


class TestValidation:
    """Tests for file and protocol validation."""

    def test_validate_file_not_found(self, real_client: TSharkClient) -> None:
        result = real_client._validate_file("/nonexistent/file.pcap")
        assert not result["success"]
        assert result["error"]["type"] == "FileNotFound"

    def test_validate_file_empty_path(self, real_client: TSharkClient) -> None:
        result = real_client._validate_file("")
        assert not result["success"]
        assert result["error"]["type"] == "InvalidParameter"

    def test_validate_file_exists(self, tmp_pcap: str, real_client: TSharkClient) -> None:
        result = real_client._validate_file(tmp_pcap)
        assert result["success"]

    def test_validate_file_is_directory(self, tmp_dir: str, real_client: TSharkClient) -> None:
        result = real_client._validate_file(tmp_dir)
        assert not result["success"]
        assert result["error"]["type"] == "InvalidParameter"

    def test_validate_protocol_valid(self, real_client: TSharkClient) -> None:
        result = real_client._validate_protocol("tcp", TSharkClient.VALID_ENDPOINT_TYPES)
        assert result["success"]

    def test_validate_protocol_invalid(self, real_client: TSharkClient) -> None:
        result = real_client._validate_protocol("invalid", TSharkClient.VALID_ENDPOINT_TYPES)
        assert not result["success"]
        assert result["error"]["type"] == "InvalidParameter"

    def test_validate_protocol_case_insensitive(self, real_client: TSharkClient) -> None:
        result = real_client._validate_protocol("TCP", TSharkClient.VALID_ENDPOINT_TYPES)
        assert result["success"]

    @pytest.mark.parametrize(
        "path",
        [
            r"C:\captures\NUL.pcap",
            r"C:\captures\NUL .pcap",
            r"C:\captures\con.txt",
            r"C:\captures\capture.pcap:secret",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\cap.pcap",
        ],
    )
    def test_windows_unsafe_input_paths_are_rejected(self, monkeypatch, path: str) -> None:
        client = TSharkClient()
        monkeypatch.setattr("wireshark_mcp.tshark._validation.sys.platform", "win32")

        result = client._validate_file(path)

        assert result["success"] is False
        assert result["error"]["type"] == "InvalidParameter"

    @pytest.mark.parametrize(
        "path",
        [
            r"C:\captures\LPT1.pcapng",
            r"C:\captures\output.pcapng:hidden",
            r"\\?\C:\captures\output.pcapng",
        ],
    )
    def test_windows_unsafe_output_paths_are_rejected(self, monkeypatch, path: str) -> None:
        client = TSharkClient()
        monkeypatch.setattr("wireshark_mcp.tshark._validation.sys.platform", "win32")

        result = client._validate_output_path(path)

        assert result["success"] is False
        assert result["error"]["type"] == "InvalidParameter"

    def test_windows_normal_path_is_not_flagged(self, monkeypatch) -> None:
        monkeypatch.setattr("wireshark_mcp.tshark._validation.sys.platform", "win32")

        assert TSharkClient._is_unsafe_windows_path(r"C:\captures\trace.pcapng") is False

    def test_long_existing_windows_path_explains_max_path(self, monkeypatch) -> None:
        monkeypatch.setattr("wireshark_mcp.tshark.client.sys.platform", "win32")
        long_name = "C:\\" + ("p" * 300) + "\\trace.pcap"
        monkeypatch.setattr(Path, "is_file", lambda self: str(self) == long_name)

        message = _windows_long_path_mismatch(
            ["tshark", "-r", long_name],
            'tshark: The file "trace.pcap" doesn\'t exist.',
        )

        assert message is not None
        assert "MAX_PATH" in message
        assert str(len(long_name)) in message

    def test_missing_short_windows_path_stays_a_normal_failure(self, monkeypatch) -> None:
        monkeypatch.setattr("wireshark_mcp.tshark.client.sys.platform", "win32")

        assert (
            _windows_long_path_mismatch(
                ["tshark", "-r", r"C:\missing.pcap"],
                'tshark: The file "missing.pcap" doesn\'t exist.',
            )
            is None
        )


class TestSandbox:
    """Tests for path sandbox enforcement."""

    def test_sandbox_allows_file_in_allowed_dir(self, tmp_dir: str, tmp_pcap: str) -> None:
        client = TSharkClient(allowed_dirs=[tmp_dir])
        result = client._validate_file(tmp_pcap)
        assert result["success"]

    def test_sandbox_blocks_file_outside_allowed_dir(self, tmp_dir: str) -> None:
        client = TSharkClient(allowed_dirs=[tmp_dir])
        result = client._validate_file("/etc/passwd")
        assert not result["success"]
        assert result["error"]["type"] == "PermissionDenied"

    def test_sandbox_blocks_path_traversal(self, tmp_dir: str) -> None:
        client = TSharkClient(allowed_dirs=[tmp_dir])
        malicious_path = f"{tmp_dir}/../../../etc/passwd"
        result = client._validate_file(malicious_path)
        assert not result["success"]
        assert result["error"]["type"] == "PermissionDenied"

    def test_no_sandbox_allows_any_path(self, tmp_pcap: str) -> None:
        client = TSharkClient()
        result = client._validate_file(tmp_pcap)
        assert result["success"]

    def test_no_sandbox_blocks_all_output_paths(self) -> None:
        client = TSharkClient()
        result = client._validate_output_path("/tmp/output.pcap")
        assert not result["success"]
        assert result["error"]["type"] == "PermissionDenied"
        assert "WIRESHARK_MCP_ALLOWED_DIRS" in result["error"]["message"]

    def test_allowed_directory_must_exist(self, tmp_path) -> None:
        with pytest.raises(ValueError, match="must already exist"):
            TSharkClient(allowed_dirs=[str(tmp_path / "missing")])

    def test_temporary_output_requires_allowed_directory(self) -> None:
        result = TSharkClient()._create_temporary_output_dir("test_")
        assert result["success"] is False
        assert result["error"]["type"] == "PermissionDenied"

    def test_temporary_output_is_created_inside_allowed_directory(self, tmp_path) -> None:
        result = TSharkClient(allowed_dirs=[str(tmp_path)])._create_temporary_output_dir("test_")
        assert result["success"] is True
        assert str(result["path"]).startswith(str(tmp_path))

    @pytest.mark.asyncio
    async def test_cve_2026_43901_export_fails_closed_without_allowed_dirs(self, tmp_path) -> None:
        pcap = tmp_path / "input.pcap"
        pcap.write_bytes(b"")
        destination = tmp_path / "exported"

        result = json.loads(await TSharkClient().export_objects(str(pcap), "http", str(destination)))

        assert result["success"] is False
        assert result["error"]["type"] == "PermissionDenied"
        assert not destination.exists()

    def test_sandbox_output_path_validation(self, tmp_dir: str) -> None:
        client = TSharkClient(allowed_dirs=[tmp_dir])
        result = client._validate_output_path(f"{tmp_dir}/output.pcap")
        assert result["success"]

        result = client._validate_output_path("/tmp/evil/output.pcap")
        assert not result["success"]


class TestCapabilities:
    """Tests for check_capabilities."""

    @pytest.mark.asyncio
    async def test_check_capabilities(self, real_client: TSharkClient) -> None:
        result = await real_client.check_capabilities()
        assert result["success"]
        assert "tshark" in result["data"]
        assert "capinfos" in result["data"]
        assert "_meta" in result["data"]

    def test_client_prefers_env_tool_paths(self, monkeypatch) -> None:
        monkeypatch.setenv("WIRESHARK_MCP_TSHARK_PATH", "/opt/wireshark/tshark")
        monkeypatch.setenv("WIRESHARK_MCP_CAPINFOS_PATH", "/opt/wireshark/capinfos")
        monkeypatch.setenv("WIRESHARK_MCP_MERGECAP_PATH", "/opt/wireshark/mergecap")
        monkeypatch.setenv("WIRESHARK_MCP_EDITCAP_PATH", "/opt/wireshark/editcap")
        monkeypatch.setenv("WIRESHARK_MCP_DUMPCAP_PATH", "/opt/wireshark/dumpcap")
        monkeypatch.setenv("WIRESHARK_MCP_TEXT2PCAP_PATH", "/opt/wireshark/text2pcap")

        client = TSharkClient()

        assert client.tshark_path == "/opt/wireshark/tshark"
        assert client.capinfos_path == "/opt/wireshark/capinfos"
        assert client.mergecap_path == "/opt/wireshark/mergecap"
        assert client.editcap_path == "/opt/wireshark/editcap"
        assert client.dumpcap_path == "/opt/wireshark/dumpcap"
        assert client.text2pcap_path == "/opt/wireshark/text2pcap"

    def test_describe_capabilities_reports_capture_backend_fallback(self, mock_client) -> None:
        capabilities = mock_client.describe_capabilities()
        assert capabilities["_meta"]["capture_backend"] == "dumpcap"
        assert capabilities["dumpcap"]["requirement"] == "optional"
        assert "path" not in capabilities["dumpcap"]

        mock_client.dumpcap_path = None
        mock_client._tool_paths["dumpcap"] = None

        fallback_capabilities = mock_client.describe_capabilities()
        assert fallback_capabilities["_meta"]["capture_backend"] == "tshark"

    @pytest.mark.real_wireshark
    @pytest.mark.asyncio
    async def test_check_capabilities_detects_real_tshark_when_installed(self) -> None:
        if shutil.which("tshark") is None:
            pytest.skip("tshark not installed on this host")

        result = await TSharkClient().check_capabilities()

        assert result["success"]
        assert result["data"]["tshark"]["available"] is True
        # Git builds used to report the commit token (`eac916f07299).`) as the version.
        assert re.fullmatch(r"\d+\.\d+\.\d+", result["data"]["tshark"]["version"])

    @pytest.mark.parametrize(
        ("banner", "expected"),
        [
            ("TShark (Wireshark) 4.6.10 (Git commit eac916f07299).\n", "4.6.10"),
            ("Capinfos (Wireshark) 4.6.10 (Git commit eac916f07299).\n", "4.6.10"),
            ("Dumpcap (Wireshark) 4.4.0.\n", "4.4.0"),
            ("TShark 4.6.0\n", "4.6.0"),
            ("Mergecap (Wireshark) 3.6.2.\nCopyright 1998-2026\nGLib: 2.90.1\n", "3.6.2"),
            ("tshark: Error processing rsa_privkeys:\n", "unknown"),
            ("", "unknown"),
        ],
    )
    def test_parse_suite_version_ignores_git_commit_token(self, banner: str, expected: str) -> None:
        assert parse_suite_version(banner) == expected

    @pytest.mark.asyncio
    async def test_windows_capability_probes_do_not_open_console_windows(self, monkeypatch) -> None:
        captured_kwargs = []
        client = TSharkClient()
        client._tool_paths = {name: name for name in client._tool_paths}

        class FakeProc:
            async def communicate(self):
                return b"TShark 4.6.0", b""

        async def fake_exec(*_args, **kwargs):
            captured_kwargs.append(kwargs)
            return FakeProc()

        monkeypatch.setattr(client, "_tool_is_available", lambda _path: True)
        monkeypatch.setattr("wireshark_mcp.tshark._capability.sys.platform", "win32")
        monkeypatch.setattr("wireshark_mcp.tshark._capability.subprocess.CREATE_NO_WINDOW", 0x08000000, raising=False)
        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        result = await client.check_capabilities()

        assert result["success"] is True
        assert captured_kwargs
        assert all(kwargs["creationflags"] == 0x08000000 for kwargs in captured_kwargs)

    def test_non_executable_tool_path_is_unavailable_on_posix(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr("wireshark_mcp.toolchain.sys.platform", "linux")
        non_exec = tmp_path / "dumpcap"
        non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        if os.name == "nt":
            orig_access = os.access
            target = os.path.normcase(str(non_exec))
            monkeypatch.setattr(
                "wireshark_mcp.toolchain.os.access",
                lambda path, mode: (
                    False if os.path.normcase(str(path)) == target and bool(mode & os.X_OK) else orig_access(path, mode)
                ),
            )
        else:
            non_exec.chmod(0)

        assert TSharkClient._tool_is_available(str(non_exec)) is False

        monkeypatch.setenv("WIRESHARK_MCP_DUMPCAP_PATH", str(non_exec))
        monkeypatch.setenv("WIRESHARK_MCP_TSHARK_PATH", str(non_exec))
        client = TSharkClient()
        assert client._tool_is_available(client.dumpcap_path) is False
        assert client._select_capture_backend() == "tshark"

    @pytest.mark.asyncio
    async def test_check_capabilities_marks_permission_error_unavailable(self, monkeypatch) -> None:
        client = TSharkClient()
        client._tool_paths = {name: (f"/usr/bin/{name}" if name == "tshark" else None) for name in client._tool_paths}
        monkeypatch.setattr(client, "_tool_is_available", lambda path: bool(path))

        async def deny_exec(*_args, **_kwargs):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr("asyncio.create_subprocess_exec", deny_exec)
        result = await client.check_capabilities()

        assert result["success"] is True
        assert result["data"]["tshark"]["available"] is False


class TestRunCommand:
    """Tests for _run_command error handling."""

    @pytest.mark.asyncio
    async def test_file_not_found_returns_error(self, real_client: TSharkClient) -> None:
        result_str = await real_client.get_protocol_stats("/nonexistent.pcap")
        result = json.loads(result_str)
        assert not result["success"]
        assert result["error"]["type"] == "FileNotFound"

    @pytest.mark.asyncio
    async def test_binary_whitelist_blocks_unknown(self, real_client: TSharkClient) -> None:
        result_str = await real_client._run_command(["curl", "http://evil.com"])
        result = json.loads(result_str)
        assert not result["success"]
        assert result["error"]["type"] == "SecurityError"

    @pytest.mark.asyncio
    async def test_binary_whitelist_allows_windows_exe_names(self, real_client: TSharkClient) -> None:
        result_str = await real_client._run_command(["C:\\Wireshark\\tshark.exe", "-v"])
        result = json.loads(result_str)
        assert not result["success"]
        assert result["error"]["type"] != "SecurityError"

    @pytest.mark.asyncio
    async def test_binary_whitelist_allows_windows_exe_names_case_insensitive(self, real_client: TSharkClient) -> None:
        result_str = await real_client._run_command(["C:\\Wireshark\\tshark.EXE", "-v"])
        result = json.loads(result_str)
        assert not result["success"]
        assert result["error"]["type"] != "SecurityError"

    @pytest.mark.asyncio
    async def test_windows_subprocesses_are_started_without_a_console_window(self, monkeypatch) -> None:
        captured_kwargs = {}
        client = TSharkClient()

        class FakeProc:
            returncode = 0
            stdout = None
            stderr = None

            async def communicate(self):
                return b"TShark 4.6.0", b""

        async def fake_exec(*_args, **kwargs):
            captured_kwargs.update(kwargs)
            return FakeProc()

        monkeypatch.setattr("wireshark_mcp.tshark.client.sys.platform", "win32")
        monkeypatch.setattr("wireshark_mcp.tshark.client.subprocess.CREATE_NO_WINDOW", 0x08000000, raising=False)
        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        result = json.loads(await client._run_command(["tshark", "-v"]))

        assert result["success"] is True
        assert captured_kwargs["creationflags"] == 0x08000000

    def test_sensitive_command_arguments_are_redacted(self) -> None:
        rendered = TSharkClient._redact_command(
            [
                "tshark",
                "-o",
                'uat:80211_keys:"wpa-pwd","super-secret:CorpWifi"',
                "-o",
                "tls.keylog_file:/secret/keys.log",
            ]
        )
        assert "super-secret" not in rendered
        assert "/secret/keys.log" not in rendered
        assert rendered.count("<redacted>") == 2

    @pytest.mark.asyncio
    async def test_subprocess_output_is_bounded(self, monkeypatch) -> None:
        killed = {"value": False}

        class FakeStream:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload

            async def read(self, maximum: int) -> bytes:
                chunk, self.payload = self.payload[:maximum], self.payload[maximum:]
                return chunk

        class FakeProc:
            returncode = 0
            stdout = FakeStream(b"x" * 33)
            stderr = FakeStream(b"")

            def kill(self) -> None:
                killed["value"] = True

            async def wait(self) -> int:
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient()
        client.MAX_STDOUT_BYTES = 32
        result = json.loads(await client._run_command([client.tshark_path, "-v"]))
        assert result["success"] is False
        assert result["error"]["type"] == "LimitExceeded"
        assert killed["value"] is True

    @pytest.mark.asyncio
    async def test_timeout_kills_and_reaps_subprocess(self, monkeypatch) -> None:
        state = {"killed": False, "waited": False}

        class FakeProc:
            returncode = None
            stdout = None
            stderr = None

            async def communicate(self):
                await asyncio.sleep(1)
                return b"", b""

            def kill(self) -> None:
                state["killed"] = True

            async def wait(self) -> int:
                state["waited"] = True
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        result = json.loads(await TSharkClient()._run_command(["tshark", "-v"], timeout=0.01))
        assert result["error"]["type"] == "TimeoutError"
        assert state == {"killed": True, "waited": True}

    @pytest.mark.asyncio
    async def test_cancellation_kills_and_waits_proc(self, monkeypatch) -> None:
        state = {"killed": False, "waited": False}

        class FakeProc:
            returncode = 0
            stdout = None
            stderr = None

            async def communicate(self) -> tuple[bytes, bytes]:
                await asyncio.sleep(10)
                return b"", b""

            def kill(self) -> None:
                state["killed"] = True

            async def wait(self) -> int:
                state["waited"] = True
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient()
        task = asyncio.create_task(client._run_command(["tshark", "-v"]))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert state == {"killed": True, "waited": True}


class TestEnvelopeContract:
    """The client must always return an envelope, so `data` is never re-parsed."""

    def test_ok_wraps_data_as_string(self) -> None:
        wrapped = json.loads(TSharkClient._ok("hello"))
        assert wrapped == {"success": True, "data": "hello"}

    def test_stderr_kept_out_of_data(self) -> None:
        # Diagnostic stderr must not corrupt structured data (e.g. -T json).
        wrapped = json.loads(TSharkClient._ok('[{"frame":1}]', stderr="tshark: warning"))
        assert wrapped["data"] == '[{"frame":1}]'
        assert json.loads(wrapped["data"]) == [{"frame": 1}]  # data stays parseable
        assert wrapped["stderr"] == "tshark: warning"

    def test_unwrap_success_returns_data(self) -> None:
        ok, text = TSharkClient._unwrap(TSharkClient._ok("payload"))
        assert ok is True
        assert text == "payload"

    def test_unwrap_error_propagates_envelope(self) -> None:
        err = json.dumps({"success": False, "error": {"type": "X", "message": "boom"}})
        ok, text = TSharkClient._unwrap(err)
        assert ok is False
        assert text == err

    def test_unwrap_tolerates_bare_text(self) -> None:
        ok, text = TSharkClient._unwrap("just raw text")
        assert ok is True
        assert text == "just raw text"


class TestFieldRowStreaming:
    @pytest.mark.asyncio
    async def test_stream_fields_consumes_rows_incrementally(self, monkeypatch, tmp_pcap: str) -> None:
        captured_command: tuple[str, ...] = ()

        class FakeStream:
            def __init__(self, chunks: list[bytes]) -> None:
                self.chunks = chunks

            async def readline(self) -> bytes:
                return self.chunks.pop(0) if self.chunks else b""

            async def read(self, _maximum: int) -> bytes:
                return self.chunks.pop(0) if self.chunks else b""

        class FakeProc:
            returncode = 0
            stdout = FakeStream(
                [
                    b"frame.number\tip.src\n",
                    b'"1"\t"10.0.0.1"\n',
                    b'"2"\t"10.0.0.2"\n',
                ]
            )
            stderr = FakeStream([b"diagnostic\n"])

            def kill(self) -> None:  # pragma: no cover - successful completion
                raise AssertionError("completed stream must not be killed")

            async def wait(self) -> int:
                return 0

        async def fake_exec(*args, **_kwargs):
            nonlocal captured_command
            captured_command = args
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        consumed: list[list[str]] = []

        result = await TSharkClient().stream_fields(
            tmp_pcap,
            ["frame.number", "ip.src"],
            consumed.append,
            display_filter="ip",
            max_rows=10,
        )

        assert result["success"] is True
        assert result["rows"] == 2
        assert consumed == [["1", "10.0.0.1"], ["2", "10.0.0.2"]]
        assert result["stderr"] == "diagnostic\n"
        assert "-n" in captured_command
        assert captured_command[captured_command.index("-Y") + 1] == "ip"
        assert "separator=/t" in captured_command

    @pytest.mark.asyncio
    async def test_stream_row_limit_kills_and_reaps_subprocess(self, monkeypatch) -> None:
        state = {"killed": False, "waited": False}

        class FakeStream:
            def __init__(self) -> None:
                self.lines = iter([b"header\n", b"1\n", b"2\n", b"3\n"])

            async def readline(self) -> bytes:
                return next(self.lines, b"")

        class FakeProc:
            returncode = 0
            stdout = FakeStream()
            stderr = None

            def kill(self) -> None:
                state["killed"] = True

            async def wait(self) -> int:
                state["waited"] = True
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        consumed: list[list[str]] = []
        client = TSharkClient()

        result = await client._stream_field_rows([client.tshark_path], consumed.append, max_rows=2)

        assert result["success"] is False
        assert result["error"]["type"] == "LimitExceeded"
        assert result["rows"] == 2
        assert consumed == [["1"], ["2"]]
        assert state == {"killed": True, "waited": True}

    @pytest.mark.asyncio
    async def test_stream_byte_limit_kills_before_consuming_oversized_row(self, monkeypatch) -> None:
        state = {"killed": False, "waited": False}

        class FakeStream:
            def __init__(self) -> None:
                self.lines = iter([b"header\n", b"1\n"])

            async def readline(self) -> bytes:
                return next(self.lines, b"")

        class FakeProc:
            returncode = 0
            stdout = FakeStream()
            stderr = None

            def kill(self) -> None:
                state["killed"] = True

            async def wait(self) -> int:
                state["waited"] = True
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        consumed: list[list[str]] = []
        client = TSharkClient()
        client.MAX_STREAM_STDOUT_BYTES = 8

        result = await client._stream_field_rows([client.tshark_path], consumed.append, max_rows=10)

        assert result["success"] is False
        assert result["error"]["type"] == "LimitExceeded"
        assert result["rows"] == 0
        assert consumed == []
        assert state == {"killed": True, "waited": True}

    @pytest.mark.asyncio
    async def test_stream_cancellation_kills_and_reaps_subprocess(self, monkeypatch) -> None:
        state = {"killed": False, "waited": False}

        class WaitingStream:
            async def readline(self) -> bytes:
                await asyncio.sleep(10)
                return b""

        class FakeProc:
            returncode = None
            stdout = WaitingStream()
            stderr = None

            def kill(self) -> None:
                state["killed"] = True

            async def wait(self) -> int:
                state["waited"] = True
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient()
        task = asyncio.create_task(client._stream_field_rows([client.tshark_path], lambda _row: None, max_rows=2))
        await asyncio.sleep(0.01)
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task
        assert state == {"killed": True, "waited": True}


class TestEnvelopeDataClassification:
    @pytest.mark.asyncio
    async def test_packet_data_mimicking_error_is_not_misclassified(self, monkeypatch, tmp_path) -> None:
        """Regression: field data that looks like {"success": false} must stay data."""
        from wireshark_mcp.tools.envelope import parse_tool_result

        pcap = tmp_path / "cap.pcap"
        pcap.write_bytes(b"\x00" * 64)
        evil = '{"success": false, "error": "this is packet DATA not an error"}'

        class FakeProc:
            returncode = 0

            async def communicate(self):
                return evil.encode(), b""

            def kill(self) -> None:  # pragma: no cover
                pass

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        client = TSharkClient()
        raw = await client._run_command([client.tshark_path, "-r", str(pcap), "-T", "fields"])
        wrapped = parse_tool_result(raw)

        assert wrapped["success"] is True
        assert wrapped["data"] == evil


class TestPagination:
    """Tests for offset/limit windowing and cache/pagination independence."""

    def test_paginate_windows_and_marks_truncation(self) -> None:
        output = "\n".join(str(i) for i in range(10))
        text, truncated = TSharkClient._paginate(output, limit_lines=3, offset_lines=0)
        assert text.startswith("0\n1\n2")
        assert truncated is True
        assert "Next: offset=3" in text

    def test_paginate_offset_slices_from_start(self) -> None:
        output = "\n".join(str(i) for i in range(10))
        text, truncated = TSharkClient._paginate(output, limit_lines=0, offset_lines=5)
        assert text == "5\n6\n7\n8\n9"
        assert truncated is False

    def test_paginate_no_limit_returns_all(self) -> None:
        output = "a\nb\nc"
        text, truncated = TSharkClient._paginate(output, limit_lines=0, offset_lines=0)
        assert text == "a\nb\nc"
        assert truncated is False

    def test_output_paths_detects_write_target(self) -> None:
        assert TSharkClient._output_paths(["mergecap", "-w", "out.pcap", "a.pcap"]) == ["out.pcap"]
        assert TSharkClient._output_paths(["tshark", "-r", "in.pcap"]) == []

    @pytest.mark.asyncio
    async def test_different_offsets_do_not_pollute_cache(self, monkeypatch, tmp_path) -> None:
        """Regression: paginated reads must not overwrite each other in the cache."""
        pcap = tmp_path / "cap.pcap"
        pcap.write_bytes(b"\x00" * 64)
        full = "\n".join(f"row{i}" for i in range(6))

        client = TSharkClient()
        calls = {"n": 0}

        class FakeProc:
            returncode = 0

            async def communicate(self):
                calls["n"] += 1
                return full.encode(), b""

            def kill(self) -> None:  # pragma: no cover - not reached
                pass

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        cmd = [client.tshark_path, "-r", str(pcap), "-T", "fields"]

        _, first = client._unwrap(await client._run_command(cmd, limit_lines=2, offset_lines=0))
        assert first.startswith("row0\nrow1")
        assert "Next: offset=2" in first

        # Second call: same command, different window — served from cache, correct slice.
        _, second = client._unwrap(await client._run_command(cmd, limit_lines=0, offset_lines=4))
        assert second == "row4\nrow5"
        assert calls["n"] == 1  # subprocess ran only once; window applied post-cache

    @pytest.mark.asyncio
    async def test_stream_limit_terminates_early_when_limit_exceeded(self, monkeypatch, tmp_path) -> None:
        pcap = tmp_path / "cap.pcap"
        pcap.write_bytes(b"\x00" * 64)

        killed = {"called": False}
        read_lines_count = {"n": 0}
        total_available = 10

        class FakeStream:
            async def readline(self) -> bytes:
                if read_lines_count["n"] < total_available:
                    line = f"packet_{read_lines_count['n']}\n".encode()
                    read_lines_count["n"] += 1
                    return line
                return b""

        class FakeProc:
            returncode = 0
            stdout = FakeStream()
            stderr = None

            def kill(self) -> None:
                killed["called"] = True

            async def wait(self) -> int:
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        client = TSharkClient()
        cmd = [client.tshark_path, "-r", str(pcap), "-T", "fields"]
        raw = await client._run_command(cmd, limit_lines=3, stream_limit=True)
        wrapped = json.loads(raw)

        assert wrapped["success"] is True
        assert wrapped["truncated"] is True
        assert killed["called"] is True
        # Read exactly limit + 1 (4 lines) before terminating
        assert read_lines_count["n"] == 4
        assert "packet_0\npacket_1\npacket_2" in wrapped["data"]
        assert "[Showing 3/4 lines. Next: offset=3]" in wrapped["data"]
        # Incomplete output must never pollute the cache
        assert client._cache.get(str(pcap), cmd) is None

    @pytest.mark.asyncio
    async def test_stream_limit_caches_when_within_limit(self, monkeypatch, tmp_path) -> None:
        pcap = tmp_path / "cap.pcap"
        pcap.write_bytes(b"\x00" * 64)

        killed = {"called": False}
        read_lines_count = {"n": 0}
        items = ["line0\n", "line1\n"]

        class FakeStream:
            async def readline(self) -> bytes:
                if read_lines_count["n"] < len(items):
                    line = items[read_lines_count["n"]].encode()
                    read_lines_count["n"] += 1
                    return line
                return b""

        class FakeProc:
            returncode = 0
            stdout = FakeStream()
            stderr = None

            def kill(self) -> None:
                killed["called"] = True

            async def wait(self) -> int:
                return 0

        async def fake_exec(*_args, **_kwargs):
            return FakeProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)

        client = TSharkClient()
        cmd = [client.tshark_path, "-r", str(pcap), "-T", "fields"]
        raw = await client._run_command(cmd, limit_lines=5, stream_limit=True)
        wrapped = json.loads(raw)

        assert wrapped["success"] is True
        assert "truncated" not in wrapped
        assert killed["called"] is False
        assert wrapped["data"] == "line0\nline1"
        # Naturally completed output IS cached
        assert client._cache.get(str(pcap), cmd) == "line0\nline1"


class TestSuiteBehavior:
    @pytest.mark.asyncio
    async def test_list_interfaces_prefers_dumpcap_when_available(self, mock_client) -> None:
        result = await mock_client.list_interfaces()
        assert "dumpcap" in result
        assert mock_client._last_cmd[0] == "dumpcap"

    @pytest.mark.asyncio
    async def test_list_interfaces_falls_back_to_tshark(self, mock_client) -> None:
        mock_client.dumpcap_path = None
        mock_client._tool_paths["dumpcap"] = None

        result = await mock_client.list_interfaces()
        assert "tshark" in result
        assert mock_client._last_cmd[0] == "tshark"

    @pytest.mark.asyncio
    async def test_capture_backend_env_forces_tshark_over_dumpcap(self, mock_client, monkeypatch) -> None:
        monkeypatch.setenv("WIRESHARK_MCP_CAPTURE_BACKEND", "TShark")

        assert mock_client.describe_capabilities()["_meta"]["capture_backend"] == "tshark"
        await mock_client.list_interfaces()
        assert mock_client._last_cmd[0] == "tshark"
        await mock_client.capture_packets("USBPcap1", "/tmp/out.pcapng", duration=10)
        assert mock_client._last_cmd[0] == "tshark"

    @pytest.mark.asyncio
    async def test_capture_backend_env_dumpcap_or_unknown_keeps_default(self, mock_client, monkeypatch, caplog) -> None:
        monkeypatch.setenv("WIRESHARK_MCP_CAPTURE_BACKEND", "dumpcap")
        await mock_client.list_interfaces()
        assert mock_client._last_cmd[0] == "dumpcap"

        with caplog.at_level("WARNING", logger="wireshark_mcp"):
            monkeypatch.setenv("WIRESHARK_MCP_CAPTURE_BACKEND", "bogus")
            await mock_client.list_interfaces()
            assert mock_client._last_cmd[0] == "dumpcap"
        assert "WIRESHARK_MCP_CAPTURE_BACKEND" in caplog.text

    @pytest.mark.asyncio
    async def test_capture_prefers_dumpcap_when_available(self, mock_client) -> None:
        result = await mock_client.capture_packets("en0", "/tmp/out.pcapng", duration=10)
        assert "dumpcap" in result
        assert mock_client._last_cmd[0] == "dumpcap"

    @pytest.mark.asyncio
    async def test_capture_falls_back_to_tshark(self, mock_client) -> None:
        mock_client.dumpcap_path = None
        mock_client._tool_paths["dumpcap"] = None

        result = await mock_client.capture_packets("en0", "/tmp/out.pcapng", duration=10)
        assert "tshark" in result
        assert mock_client._last_cmd[0] == "tshark"


class TestWave1SandboxCacheStreamingAndNative:
    """Regression & integration tests for Wave 1 sandbox, cache, streaming, and tshark fixes."""

    def test_output_path_rejects_allowed_root_and_existing_dir_while_output_dir_allows_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        sub = sandbox / "sub"
        sub.mkdir()
        client = TSharkClient(allowed_dirs=[str(sandbox)])

        assert not client._validate_output_path(str(sandbox))["success"]
        assert not client._validate_output_path(str(sub))["success"]
        assert not client._validate_output_path(f"{sub}/")["success"]
        assert client._validate_output_path(str(sandbox / "split_prefix"))["success"]
        assert client._validate_output_dir(str(sandbox))["success"]

        monkeypatch.setattr("wireshark_mcp.tshark._validation.sys.platform", "win32")
        assert client._is_unsafe_windows_path(r"C:\safe\CONIN$")
        assert client._is_unsafe_windows_path(r"C:\safe\CONOUT$.txt")
        assert client._is_unsafe_windows_path(r"\??\C:\Windows\System32")

        assert client._safe_cli_path("-evil.pcap") == os.path.join(".", "-evil.pcap")
        assert not client._validate_file("-")["success"]

    def test_redact_command_and_diagnostics_cover_all_keylogs_and_uats(self) -> None:
        cmd = [
            "tshark",
            "-o",
            "ssh.keylog_file:/secret/ssh.keys",
            "-o",
            'uat:rsa_keys:"127.0.0.1","443","http","","/secret/rsa.pem"',
        ]
        rendered = TSharkClient._redact_command(cmd)
        assert "/secret/ssh.keys" not in rendered
        assert "/secret/rsa.pem" not in rendered
        assert "ssh.keylog_file:<redacted>" in rendered
        assert "uat:rsa_keys:<redacted>" in rendered

        diag = TSharkClient._redact_diagnostics("err ssh.keylog_file:/secret/ssh.keys failed", cmd)
        assert "/secret/ssh.keys" not in diag

    @pytest.mark.asyncio
    async def test_side_effecting_commands_are_never_cached_and_editcap_invalidates_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cap = tmp_path / "in.pcap"
        cap.write_bytes(b"\x00" * 64)
        out_pcap = tmp_path / "out.pcap"
        out_pcap.write_bytes(b"\x00" * 64)
        calls = {"n": 0}

        class OkProc:
            returncode = 0
            stdout = None
            stderr = None

            async def communicate(self) -> tuple[bytes, bytes]:
                return b"ok", b""

        async def fake_exec(*args, **_kwargs):
            calls["n"] += 1
            for arg in args:
                if ".partial-" in str(arg):
                    Path(arg).write_bytes(b"\x00" * 64)
            return OkProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient(allowed_dirs=[str(tmp_path)])
        client._tool_paths["tshark"] = client._tool_paths.get("tshark") or "tshark"
        client._tool_paths["editcap"] = client._tool_paths.get("editcap") or "editcap"
        monkeypatch.setattr(client, "_tool_is_available", lambda path: bool(path))

        for _ in range(2):
            await client.filter_and_save(str(cap), str(out_pcap), "tcp")
        assert calls["n"] == 2

        read_cmd = [client.tshark_path, "-r", str(out_pcap), "-T", "fields"]
        await client._run_command(read_cmd)
        assert client._cache.get(str(out_pcap), read_cmd) == "ok"
        assert json.loads(await client.editcap_trim(str(cap), str(out_pcap)))["success"] is True
        assert client._cache.get(str(out_pcap), read_cmd) is None

    def test_result_cache_keylog_invalidation_and_utf8_ttl_eviction(self, tmp_path: Path) -> None:
        cap = tmp_path / "tls.pcap"
        keylog = tmp_path / "keys.log"
        cap.write_bytes(b"cap")
        keylog.write_text("CLIENT_RANDOM a b\n", encoding="utf-8")

        cache = TSharkClient()._cache
        cache._ttl = 0
        utf8_val = "你好" * 5
        cmd = ["tshark", "-r", str(cap), "-o", f"tls.keylog_file:{keylog}"]
        cache.put(str(cap), cmd, utf8_val)
        assert cache.stats["bytes"] == len(utf8_val.encode("utf-8"))

        time.sleep(0.01)
        assert cache.get(str(cap), cmd) is None
        assert cache.stats["bytes"] == 0

        cache._ttl = 300
        cache.put(str(cap), cmd, "v1")
        assert cache.get(str(cap), cmd) == "v1"
        keylog.write_text("CLIENT_RANDOM a b\nCLIENT_RANDOM c d\n", encoding="utf-8")
        assert cache.get(str(cap), cmd) is None

    @pytest.mark.asyncio
    async def test_streaming_handles_over_64kib_lines_without_limit_overrun(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cap = tmp_path / "bigline.pcap"
        cap.write_bytes(b"\x00" * 32)
        long_cell = "A" * 80_000

        class ChunkedReader:
            def __init__(self, payload: bytes) -> None:
                self._buf = payload
                self._pos = 0

            async def read(self, n: int) -> bytes:
                if self._pos >= len(self._buf):
                    return b""
                chunk = self._buf[self._pos : self._pos + min(n, 16_384)]
                self._pos += len(chunk)
                return chunk

        class BigProc:
            returncode = 0

            def __init__(self, payload: bytes) -> None:
                self.stdout = ChunkedReader(payload)
                self.stderr = ChunkedReader(b"")

            def kill(self) -> None:
                pass

            async def wait(self) -> int:
                return 0

        async def fake_exec(*_args, **_kwargs):
            return BigProc(f"col\n{long_cell}\n".encode("ascii"))

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient()

        rows: list[list[str]] = []
        res = await client._stream_field_rows([client.tshark_path, "-r", str(cap)], rows.append, max_rows=10)
        assert res["success"] is True
        assert rows == [[long_cell]]

        raw = await client._run_command([client.tshark_path, "-r", str(cap)], limit_lines=5, stream_limit=True)
        parsed = json.loads(raw)
        assert parsed["success"] is True
        assert long_cell in parsed["data"]

    @pytest.mark.asyncio
    async def test_nonzero_exit_not_swallowed_when_output_exceeds_limit_lines(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cap = tmp_path / "fail.pcap"
        cap.write_bytes(b"\x00" * 32)

        class FailProc:
            returncode = 2
            stdout = None
            stderr = None

            async def communicate(self) -> tuple[bytes, bytes]:
                return b"line1\nline2\nline3\nline4\n", b"tshark: fatal syntax error"

        async def fake_exec(*_args, **_kwargs):
            return FailProc()

        monkeypatch.setattr("asyncio.create_subprocess_exec", fake_exec)
        client = TSharkClient()
        res = json.loads(await client._run_command([client.tshark_path, "-r", str(cap)], limit_lines=2))
        assert res["success"] is False
        assert res["error"]["type"] == "ExecutionError"
        assert "fatal syntax error" in res["error"]["details"]

    @pytest.mark.asyncio
    async def test_follow_stream_http2_mode_validation_and_truncated_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = TSharkClient()
        monkeypatch.setattr(client, "_validate_file", lambda _p: {"success": True})

        bad_mode = json.loads(await client.follow_stream("x.pcap", 1, protocol="tcp", mode="bogus"))
        assert not bad_mode["success"]
        assert bad_mode["error"]["type"] == "InvalidParameter"

        async def fake_run(cmd: list[str], **_kw) -> str:
            assert "follow,http2,ascii,2,0" in cmd
            return client._ok("line1\nline2\nline3\nline4")

        monkeypatch.setattr(client, "_run_command", fake_run)
        ok_res = json.loads(await client.follow_stream("x.pcap", 2, protocol="http2", mode="ascii", limit_lines=2))
        assert ok_res["success"] is True
        assert ok_res["truncated"] is True
        assert "offset_lines=2" in ok_res["data"]

    @pytest.mark.real_wireshark
    @pytest.mark.skipif(shutil.which("tshark") is None, reason="requires installed tshark")
    @pytest.mark.asyncio
    async def test_real_tshark_display_filter_beyond_limit_and_details_search(self, tmp_path: Path) -> None:
        import importlib.util

        spec_path = Path(__file__).parent / "fixtures" / "generate_pcaps.py"
        spec = importlib.util.spec_from_file_location("fixtures_gen", spec_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        capture = str(mod.build_all_fixtures(tmp_path)["dns_tunnel"])

        client = TSharkClient()
        # Frame 3 is past limit=1 raw frame; -Y without -c must find frame 3.
        packets_res = json.loads(await client.read_packets_json(capture, limit=1, display_filter="frame.number == 3"))
        assert packets_res["success"] is True
        parsed_packets = json.loads(packets_res["data"])
        assert len(parsed_packets) == 1
        assert parsed_packets[0]["_source"]["layers"]["frame"]["frame.number"] == "3"

        prefs_res = json.loads(
            await client.extract_with_prefs(
                capture,
                prefs=["tcp.desegment_tcp_streams:TRUE"],
                fields=["frame.number"],
                display_filter="frame.number == 3",
                limit=1,
            )
        )
        assert prefs_res["success"] is True
        assert "\n3" in prefs_res["data"]

        # Dot-containing string in scope='details' must not fail with PCRE2 exit 4.
        search_res = json.loads(
            await client.search_packet_contents(capture, "10.", search_type="string", scope="details")
        )
        assert search_res["success"] is True
        assert "frame.number" in search_res["data"]

    def test_baseline_startup_stderr_filter_preserves_capture_warnings(self, tmp_path: Path, monkeypatch) -> None:
        from wireshark_mcp.tshark import client as client_mod

        fake_tshark = tmp_path / "tshark"
        fake_tshark.write_text("", encoding="utf-8")
        cache_key = str(fake_tshark.resolve())
        monkeypatch.setitem(
            client_mod._BASELINE_STDERR_CACHE,
            cache_key,
            frozenset(
                {
                    "tshark: Error processing rsa_privkeys:",
                    "Error loading RSA key file /tmp/rdp_rsa.pem: No such file or directory",
                }
            ),
        )
        raw = (
            "tshark: Error processing rsa_privkeys:\n"
            "Error loading RSA key file /tmp/rdp_rsa.pem: No such file or directory\n"
            "capture-specific warning\n"
        )
        assert TSharkClient._filter_benign_stderr(str(fake_tshark), raw) == "capture-specific warning\n"
        assert (
            TSharkClient._filter_benign_stderr(
                str(fake_tshark),
                "tshark: Error processing rsa_privkeys:\nError loading RSA key file /tmp/rdp_rsa.pem: No such file or directory\n",
            )
            == ""
        )

    @pytest.mark.real_wireshark
    @pytest.mark.skipif(shutil.which("tshark") is None, reason="requires installed tshark")
    @pytest.mark.asyncio
    async def test_real_tshark_packet_list_has_no_host_baseline_stderr(self, tmp_path: Path) -> None:
        import importlib.util

        spec_path = Path(__file__).parent / "fixtures" / "generate_pcaps.py"
        spec = importlib.util.spec_from_file_location("fixtures_gen", spec_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        capture = str(mod.build_all_fixtures(tmp_path)["dns_tunnel"])

        client = TSharkClient()
        res = json.loads(await client.get_packet_list(capture, limit=5))
        assert res["success"] is True
        assert "stderr" not in res or "Error processing rsa_privkeys" not in res["stderr"]
