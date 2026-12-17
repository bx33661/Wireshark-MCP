"""Tests for file operation tools."""

import json
import os
import stat
from pathlib import Path

import pytest
from conftest import MockTSharkClient, call_tool_text
from mcp.server import MCPServer

from wireshark_mcp.tools.utility import register_utility_tools
from wireshark_mcp.tshark.client import TSharkClient


class TestGetFileInfo:
    """Tests for get_file_info."""

    @pytest.mark.asyncio
    async def test_capinfos_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.get_file_info("test.pcap")
        assert "capinfos" in result
        assert "test.pcap" in result


class TestMergePcapFiles:
    """Tests for merge_pcap_files."""

    @pytest.mark.asyncio
    async def test_merge_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.merge_pcap_files("merged.pcap", ["a.pcap", "b.pcap"])
        assert "mergecap" in result
        assert "-w .partial-" in result
        assert "a.pcap" in result
        assert "b.pcap" in result

    @pytest.mark.asyncio
    @pytest.mark.parametrize("input_index", [0, 1, 2])
    async def test_merge_rejects_output_matching_any_input(self, tmp_path: Path, input_index: int) -> None:
        client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
        mcp = MCPServer("test")
        register_utility_tools(mcp, client)
        captures = {tmp_path / f"input-{n}.pcap": f"capture {n}".encode() for n in range(3)}
        for path, content in captures.items():
            path.write_bytes(content)

        answer = await call_tool_text(
            mcp,
            "wireshark_merge_pcaps",
            {"input_files": ",".join(map(str, captures)), "output_file": str(list(captures)[input_index])},
        )

        result = json.loads(answer)
        assert result["success"] is False
        assert result["error"]["type"] == "InvalidParameter"
        assert "Output path refers to an input file" in result["error"]["message"]
        assert client._commands == []
        assert {path: path.read_bytes() for path in captures} == captures

    @pytest.mark.asyncio
    @pytest.mark.parametrize("existing_output", [False, True], ids=["new-output", "existing-output"])
    async def test_merge_accepts_a_separate_output(self, tmp_path: Path, existing_output: bool) -> None:
        client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
        capture = tmp_path / "source.pcap"
        capture.write_bytes(b"capture")
        output = tmp_path / "merged.pcap"
        if existing_output:
            output.write_bytes(capture.read_bytes())

        result = json.loads(await client.merge_pcap_files(str(output), [str(capture)]))

        assert result["success"] is True
        [(mergecap, write_flag, partial, source)] = client._commands
        assert (mergecap, write_flag, source) == ("mergecap", "-w", str(capture))
        assert Path(partial).parent == tmp_path
        assert Path(partial).name.startswith(".partial-")
        assert Path(partial).suffix == ".pcap"
        assert capture.read_bytes() == b"capture"


class TestEditcapTools:
    """Tests for editcap-backed helpers."""

    @pytest.mark.asyncio
    async def test_editcap_trim_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.editcap_trim(
            "input.pcap",
            "trimmed.pcap",
            start_time="2026-03-14T10:00:00",
            stop_time="2026-03-14T10:05:00",
        )
        assert "editcap" in result
        assert "-A 2026-03-14T10:00:00" in result
        assert "-B 2026-03-14T10:05:00" in result

    @pytest.mark.asyncio
    async def test_editcap_split_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.editcap_split("input.pcap", "split-output", packets_per_file=500)
        assert "editcap" in result
        assert "-c 500" in result
        assert "split-output" in result

    @pytest.mark.asyncio
    async def test_editcap_time_shift_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.editcap_time_shift("input.pcap", "shifted.pcap", 1.5)
        assert "editcap" in result
        assert "-t 1.5" in result

    @pytest.mark.asyncio
    async def test_editcap_deduplicate_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.editcap_deduplicate("input.pcap", "deduped.pcap", duplicate_window=8)
        assert "editcap" in result
        assert "-D 8" in result


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "options"),
    [
        ("filter_and_save", {"display_filter": "tcp"}),
        ("editcap_extract_frames", {"frame_ranges": "1"}),
        ("editcap_trim", {}),
        ("editcap_time_shift", {"seconds": 1.0}),
        ("editcap_deduplicate", {}),
        ("text2pcap_import", {}),
    ],
)
async def test_capture_writer_rejects_its_input_file(
    tmp_path: Path, method: str, options: dict[str, str | float]
) -> None:
    client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"original capture")

    result = json.loads(await getattr(client, method)(str(capture), str(capture), **options))

    assert result["success"] is False
    assert result["error"]["type"] == "InvalidParameter"
    assert "Output path refers to an input file" in result["error"]["message"]
    assert client._commands == []
    assert capture.read_bytes() == b"original capture"


@pytest.mark.asyncio
async def test_capture_writer_rejects_hard_link_to_input(tmp_path: Path) -> None:
    client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"original capture")
    output = tmp_path / "alias.pcap"
    output.hardlink_to(capture)

    result = json.loads(await client.filter_and_save(str(capture), str(output), "tcp"))

    assert result["success"] is False
    assert result["error"]["type"] == "InvalidParameter"
    assert client._commands == []
    assert capture.read_bytes() == output.read_bytes() == b"original capture"


_WRITERS = [
    ("merge_pcap_files", lambda c, src, out: c.merge_pcap_files(out, [src])),
    ("filter_and_save", lambda c, src, out: c.filter_and_save(src, out, "tcp")),
    ("editcap_extract_frames", lambda c, src, out: c.editcap_extract_frames(src, out, "1")),
    ("editcap_trim", lambda c, src, out: c.editcap_trim(src, out)),
    ("editcap_time_shift", lambda c, src, out: c.editcap_time_shift(src, out, 1.0)),
    ("editcap_deduplicate", lambda c, src, out: c.editcap_deduplicate(src, out)),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("succeeds", "writes", "message"),
    [
        (True, True, None),
        (False, True, "Command timed out; nothing was saved to {output}"),
        (True, False, "No output was written to {output}"),
    ],
    ids=["success", "failure", "no-output"],
)
@pytest.mark.parametrize("call", [call for _, call in _WRITERS], ids=[name for name, _ in _WRITERS])
async def test_capture_writer_saves_output_only_when_the_command_succeeds(
    tmp_path: Path, monkeypatch, call, succeeds: bool, writes: bool, message: str | None
) -> None:
    client = TSharkClient(allowed_dirs=[str(tmp_path)])
    client._tool_paths = {name: name for name in client._tool_paths}
    monkeypatch.setattr(client, "_tool_is_available", lambda _path: True)
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"capture")
    output = tmp_path / "out.pcap"
    output.write_bytes(b"earlier output")

    async def run_command(cmd: list[str], *args, **kwargs) -> str:
        [partial] = [arg for arg in cmd if ".partial-" in arg]
        if writes:
            Path(partial).write_bytes(b"written by the command")
        if succeeds:
            return client._ok("")
        return json.dumps({"success": False, "error": {"type": "TimeoutError", "message": "Command timed out"}})

    client._run_command = run_command  # type: ignore[method-assign]
    result = json.loads(await call(client, str(capture), str(output)))

    assert result["success"] is (message is None)
    assert output.read_bytes() == (b"earlier output" if message else b"written by the command")
    assert sorted(path.name for path in tmp_path.iterdir()) == ["out.pcap", "source.pcap"]
    if message:
        assert result["error"]["message"] == message.format(output=output)


@pytest.mark.asyncio
@pytest.mark.parametrize("dangling", [False, True], ids=["link-to-file", "dangling-link"])
@pytest.mark.parametrize("call", [call for _, call in _WRITERS], ids=[name for name, _ in _WRITERS])
async def test_capture_writer_rejects_a_symlinked_output(tmp_path: Path, call, dangling: bool) -> None:
    client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"capture")
    target = tmp_path / "target.pcap"
    if not dangling:
        target.write_bytes(b"earlier output")
    output = tmp_path / "out.pcap"
    try:
        output.symlink_to(target)
    except OSError:
        pytest.skip("symlinks not supported on this host")

    result = json.loads(await call(client, str(capture), str(output)))

    assert result["success"] is False
    assert result["error"]["type"] == "InvalidParameter"
    assert "symbolic link" in result["error"]["message"]
    assert client._commands == []
    assert output.is_symlink()
    assert target.exists() is not dangling
    if not dangling:
        assert target.read_bytes() == b"earlier output"


@pytest.mark.asyncio
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root can write read-only files")
@pytest.mark.parametrize("call", [call for _, call in _WRITERS], ids=[name for name, _ in _WRITERS])
async def test_capture_writer_keeps_a_read_only_output(tmp_path: Path, call) -> None:
    client = MockTSharkClient(allowed_dirs=[str(tmp_path)])
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"capture")
    output = tmp_path / "out.pcap"
    output.write_bytes(b"earlier output")
    output.chmod(0o444)

    result = json.loads(await call(client, str(capture), str(output)))

    assert result["success"] is False
    assert result["error"]["type"] == "InvalidParameter"
    assert "not writable" in result["error"]["message"]
    assert client._commands == []
    assert output.read_bytes() == b"earlier output"


def _client_whose_command_writes(tmp_path: Path) -> TSharkClient:
    client = TSharkClient(allowed_dirs=[str(tmp_path)])

    async def run_command(cmd: list[str], *args, **kwargs) -> str:
        [partial] = [arg for arg in cmd if ".partial-" in arg]
        Path(partial).write_bytes(b"written by the command")
        return client._ok("")

    client._run_command = run_command  # type: ignore[method-assign]
    return client


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
async def test_capture_writer_keeps_the_mode_of_an_existing_output(tmp_path: Path) -> None:
    client = _client_whose_command_writes(tmp_path)
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"capture")
    output = tmp_path / "out.pcap"
    output.write_bytes(b"earlier output")
    output.chmod(0o600)

    result = json.loads(await client.filter_and_save(str(capture), str(output), "tcp"))

    assert result["success"] is True
    assert output.read_bytes() == b"written by the command"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.asyncio
@pytest.mark.parametrize("released", [True, False], ids=["lock-released", "lock-held"])
async def test_capture_writer_waits_for_a_locked_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, released: bool
) -> None:
    client = _client_whose_command_writes(tmp_path)
    capture = tmp_path / "source.pcap"
    capture.write_bytes(b"capture")
    output = tmp_path / "out.pcap"
    output.write_bytes(b"earlier output")
    real_replace, attempts = os.replace, []

    def locked_replace(src: str, dst: str) -> None:
        attempts.append(dst)
        if not released or len(attempts) < 3:
            raise PermissionError(13, "The process cannot access the file")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", locked_replace)
    result = json.loads(await client.filter_and_save(str(capture), str(output), "tcp"))

    assert result["success"] is released
    assert len(attempts) == (3 if released else 5)
    assert output.read_bytes() == (b"written by the command" if released else b"earlier output")
    assert sorted(path.name for path in tmp_path.iterdir()) == ["out.pcap", "source.pcap"]
    if not released:
        assert result["error"]["message"].startswith(f"Could not save {output}")


@pytest.mark.parametrize(("name", "suffix"), [("a" * 240 + ".pcapng.gz", ".pcapng.gz"), ("case 1.2.pcap", ".2.pcap")])
def test_capture_writer_temporary_name_is_short_and_keeps_the_suffix(name: str, suffix: str) -> None:
    partial = Path(MockTSharkClient()._partial_path(f"/evidence/{name}"))

    assert partial.parent == Path("/evidence")
    assert partial.name.startswith(".partial-")
    assert partial.name.endswith(suffix)
    assert len(partial.name) <= len(".partial-") + 12 + len(suffix)


class TestText2PcapTools:
    """Tests for text2pcap-backed helpers."""

    @pytest.mark.asyncio
    async def test_text2pcap_import_command(self, mock_client: MockTSharkClient) -> None:
        result = await mock_client.text2pcap_import(
            "hexdump.txt",
            "imported.pcapng",
            encapsulation="ether",
            timestamp_format="%H:%M:%S.%f",
            ascii_mode=True,
        )
        assert "text2pcap" in result
        assert "-t %H:%M:%S.%f" in result
        assert "-a" in result
        assert "-E ether" in result
