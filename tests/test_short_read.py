"""A generic subprocess failure is not evidence of a truncated capture."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from wireshark_mcp.tshark.client import TSharkClient


def _process(code: int, diagnostic: str, output: bytes = b'frame.number\n"1"\n') -> SimpleNamespace:
    stdout, stderr = asyncio.StreamReader(), asyncio.StreamReader()
    stdout.feed_data(output)
    stdout.feed_eof()
    stderr.feed_data(diagnostic.encode())
    stderr.feed_eof()
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr, wait=AsyncMock(), kill=Mock())


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize(
    "binary,code,diagnostic,success",
    [
        ("tshark", 14, "capture cut short", True),
        ("tshark", 2, "The file appears to have been cut short in the middle of a packet", True),
        ("tshark.exe", 2, "capture cut short", True),
        ("tshark", 2, "The file appears to be damaged or corrupt", False),
        ("tshark", 1, "invalid field", False),
        ("editcap", 2, "write failed", False),
        ("capinfos", 14, "read failed", False),
    ],
)
async def test_only_tshark_short_reads_are_downgraded(monkeypatch, streaming, binary, code, diagnostic, success):
    monkeypatch.setattr("asyncio.create_subprocess_exec", AsyncMock(return_value=_process(code, diagnostic)))
    client = TSharkClient()
    if streaming:
        result = await client._stream_field_rows([binary], lambda _row: None, max_rows=20)
    else:
        result = json.loads(await client._run_command([binary]))
    assert result["success"] is success
    if success:
        assert result["stderr"] == diagnostic
    else:
        assert result["error"]["type"] == "ExecutionError"


@pytest.mark.asyncio
async def test_partial_capture_output_is_not_cached_without_warning(monkeypatch, tmp_path):
    async def execute(*_args, **_kwargs):
        return _process(14, "capture cut short")

    execute_mock = AsyncMock(side_effect=execute)
    monkeypatch.setattr("asyncio.create_subprocess_exec", execute_mock)
    pcap = tmp_path / "partial.pcap"
    pcap.write_bytes(b"fixture")
    client = TSharkClient()
    first = json.loads(await client._run_command(["tshark", "-r", str(pcap)]))
    second = json.loads(await client._run_command(["tshark", "-r", str(pcap)]))
    assert first["stderr"] == second["stderr"] == "capture cut short"
    assert execute_mock.await_count == 2


@pytest.mark.asyncio
async def test_object_export_from_truncated_capture_lists_only_new_files(monkeypatch, tmp_path):
    async def execute(*args, **_kwargs):
        assert "-q" in args
        Path(args[-1].partition(",")[2], "setup(1).exe").write_bytes(b"new object")
        return _process(2, "capture cut short", output=b"")

    monkeypatch.setattr("asyncio.create_subprocess_exec", execute)
    pcap = tmp_path / "partial.pcap"
    pcap.write_bytes(b"fixture")
    dest = tmp_path / "exports"
    dest.mkdir()
    (dest / "setup.exe").write_bytes(b"earlier")

    result = json.loads(await TSharkClient(allowed_dirs=[str(tmp_path)]).export_objects(str(pcap), "http", str(dest)))

    assert result == {
        "success": True,
        "data": f"Exported 1 http object(s) to {dest}\nsetup(1).exe (10 bytes)",
        "stderr": "capture cut short",
        "truncated": True,
    }


def _export_command_writing(name: str, delay: float = 0.0):
    async def execute(*args, **_kwargs):
        await asyncio.sleep(delay)
        Path(args[-1].partition(",")[2], name).write_bytes(Path(args[2]).name.encode())
        return _process(0, "", output=b"")

    return execute


@pytest.mark.asyncio
async def test_concurrent_object_exports_keep_existing_files_and_report_their_own(monkeypatch, tmp_path):
    monkeypatch.setattr("asyncio.create_subprocess_exec", _export_command_writing("report.txt", delay=0.05))
    client = TSharkClient(allowed_dirs=[str(tmp_path)])
    dest = tmp_path / "exports"
    dest.mkdir()
    (dest / "report.txt").write_bytes(b"earlier")
    for name in ("a.pcap", "b.pcap"):
        (tmp_path / name).write_bytes(b"fixture")

    results = await asyncio.gather(
        *(client.export_objects(str(tmp_path / name), "http", str(dest)) for name in ("a.pcap", "b.pcap"))
    )

    listed = [json.loads(result)["data"].splitlines()[1].partition(" ")[0] for result in results]
    assert sorted(listed) == ["report(1).txt", "report(2).txt"]
    assert [(dest / name).read_bytes() for name in listed] == [b"a.pcap", b"b.pcap"]
    assert sorted(path.name for path in dest.iterdir()) == ["report(1).txt", "report(2).txt", "report.txt"]
    assert (dest / "report.txt").read_bytes() == b"earlier"


@pytest.mark.asyncio
async def test_object_export_skips_a_name_taken_after_it_was_chosen(monkeypatch, tmp_path):
    from wireshark_mcp.tshark import _validation

    chosen = _validation.unused_path

    def taken_by_another_writer(directory, name):
        target = chosen(directory, name)
        if not target.exists() and target.name == "report.txt":
            target.write_bytes(b"other writer")
        return target

    monkeypatch.setattr(_validation, "unused_path", taken_by_another_writer)
    monkeypatch.setattr("asyncio.create_subprocess_exec", _export_command_writing("report.txt"))
    (tmp_path / "a.pcap").write_bytes(b"fixture")
    dest = tmp_path / "exports"

    result = json.loads(
        await TSharkClient(allowed_dirs=[str(tmp_path)]).export_objects(str(tmp_path / "a.pcap"), "http", str(dest))
    )

    assert result["data"] == f"Exported 1 http object(s) to {dest}\nreport(1).txt (6 bytes)"
    assert (dest / "report.txt").read_bytes() == b"other writer"


@pytest.mark.asyncio
async def test_object_export_fails_when_a_truncated_capture_yields_no_objects(monkeypatch, tmp_path):
    async def execute(*_args, **_kwargs):
        return _process(2, "capture cut short", output=b"")

    monkeypatch.setattr("asyncio.create_subprocess_exec", execute)
    (tmp_path / "a.pcap").write_bytes(b"fixture")
    dest = tmp_path / "exports"

    result = json.loads(
        await TSharkClient(allowed_dirs=[str(tmp_path)]).export_objects(str(tmp_path / "a.pcap"), "http", str(dest))
    )

    assert result == {
        "success": False,
        "error": {
            "type": "ExecutionError",
            "message": "The capture is cut short and no http objects were exported",
            "details": "capture cut short",
        },
    }
    assert list(dest.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("failing", ["os.makedirs", "tempfile.mkdtemp"])
async def test_object_export_reports_a_folder_it_cannot_create(monkeypatch, tmp_path, failing):
    def refuse(*_args, **_kwargs):
        raise PermissionError("denied")

    execute = AsyncMock()
    monkeypatch.setattr("asyncio.create_subprocess_exec", execute)
    (tmp_path / "a.pcap").write_bytes(b"fixture")
    dest = tmp_path / "exports"
    client = TSharkClient(allowed_dirs=[str(tmp_path)])
    monkeypatch.setattr(f"wireshark_mcp.tshark._extraction.{failing}", refuse)

    result = json.loads(await client.export_objects(str(tmp_path / "a.pcap"), "http", str(dest)))

    assert result["error"] == {
        "type": "ExecutionError",
        "message": f"Could not create {dest} or a temporary folder in it: denied",
    }
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_object_export_names_files_saved_before_a_failed_move(monkeypatch, tmp_path):
    async def execute(*args, **_kwargs):
        staging = Path(args[-1].partition(",")[2])
        (staging / "a.bin").write_bytes(b"first")
        (staging / "b.bin").write_bytes(b"second")
        return _process(0, "", output=b"")

    replace = os.replace

    def fail_second(source, target):
        if Path(source).name == "b.bin":
            raise PermissionError("locked")
        replace(source, target)

    monkeypatch.setattr("asyncio.create_subprocess_exec", execute)
    monkeypatch.setattr("wireshark_mcp.tshark._extraction.os.replace", fail_second)
    (tmp_path / "a.pcap").write_bytes(b"fixture")
    dest = tmp_path / "exports"

    result = json.loads(
        await TSharkClient(allowed_dirs=[str(tmp_path)]).export_objects(str(tmp_path / "a.pcap"), "http", str(dest))
    )

    assert result["error"] == {
        "type": "ExecutionError",
        "message": f"Could not save exported objects to {dest}: locked",
        "details": "Saved before the failure: a.bin (5 bytes)",
    }
    assert [path.name for path in dest.iterdir()] == ["a.bin"]
