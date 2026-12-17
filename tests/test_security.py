"""Tests for security tools and credential extraction."""

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from wireshark_mcp.mcp_app import cap_result_text
from wireshark_mcp.tools.envelope import parse_tool_result, success_response
from wireshark_mcp.tools.findings import mask_secret
from wireshark_mcp.tools.security import make_security_tools
from wireshark_mcp.tools.yara_scan import _unused_path
from wireshark_mcp.tshark.client import TSharkClient


class TestSecretMasking:
    def test_mask_secret_with_user_pass(self) -> None:
        masked = mask_secret("admin:secret123")
        assert masked.startswith("admin:s")
        assert "secret123" not in masked
        assert "*" in masked

    def test_mask_short_password(self) -> None:
        masked = mask_secret("123456")
        assert masked == "1*****"
        assert "123456" not in masked

    def test_mask_very_short_secret(self) -> None:
        masked = mask_secret("ab")
        assert masked == "**"


class TestExtractCredentials:
    @pytest.mark.asyncio
    async def test_extract_short_credentials_not_dropped(self) -> None:
        mock_client = AsyncMock()

        # Simulate TSV with short credentials: frame, stream, src, dst, cred
        mock_client.extract_fields.side_effect = [
            # HTTP Basic Auth: short credentials admin:pw (8 chars!)
            success_response("1\t0\t192.168.1.10\t192.168.1.1\tadmin:pw\n"),
            # FTP PASS: short password 123 (3 chars!)
            success_response("5\t1\t192.168.1.10\t192.168.1.2\t123\n"),
        ]
        mock_client.search_packet_contents.return_value = success_response("")

        tools = dict(make_security_tools(mock_client))
        raw_result = await tools["wireshark_extract_credentials"]("test.pcap")
        parsed = parse_tool_result(raw_result)

        assert parsed["success"] is True
        data = parsed["data"]
        assert "findings" in data
        assert len(data["findings"]) == 1

        finding = data["findings"][0]
        assert finding["severity"] == "high"
        assert finding["confidence"] == "confirmed"

        evidence = finding["evidence"]
        # Both HTTP and FTP credentials MUST be present, despite being < 20 chars!
        protocols = [e["protocol"] for e in evidence]
        assert "HTTP" in protocols
        assert "FTP" in protocols

        # Check evidence anchors
        http_ev = next(e for e in evidence if e["protocol"] == "HTTP")
        assert http_ev["frame"] == 1
        assert http_ev["stream"] == 0
        assert "admin:" in http_ev["value"]
        assert "admin:pw" not in http_ev["value"]  # masked!

        ftp_ev = next(e for e in evidence if e["protocol"] == "FTP")
        assert ftp_ev["frame"] == 5
        assert ftp_ev["stream"] == 1
        assert ftp_ev["value"] == "1**"

    @pytest.mark.asyncio
    async def test_no_credentials_returns_clean_coverage(self) -> None:
        mock_client = AsyncMock()
        mock_client.extract_fields.return_value = success_response("")
        mock_client.search_packet_contents.return_value = success_response("")

        tools = dict(make_security_tools(mock_client))
        raw_result = await tools["wireshark_extract_credentials"]("test.pcap")
        parsed = parse_tool_result(raw_result)

        assert parsed["success"] is True
        assert parsed["data"]["findings"] == []
        assert "No plaintext credentials" in parsed["data"]["summary"]
        assert parsed["coverage"]["status"] == "complete"

    def test_mask_secret_does_not_leak_colons_in_password(self) -> None:
        assert mask_secret("admin:p@ss:secret") == "admin:p**********"
        assert mask_secret("my:ftp:pass", user_pass=False) == "m**********"

    @pytest.mark.asyncio
    async def test_extract_credentials_strips_footers_and_uses_telnet_filter(self) -> None:
        mock_client = AsyncMock()
        mock_client.extract_fields.side_effect = [
            success_response(
                "frame.number\ttcp.stream\tip.src\tip.dst\thttp.authbasic\n"
                "1\t0\t10.0.0.1\t10.0.0.2\tadmin:p@ss:extra\n\n"
                "[Showing 2/10 lines. Next: offset=2]"
            ),
            success_response("1\t0\t10.0.0.1\t10.0.0.2\tftp:secret:val\n\n[Showing 1/5 lines. Next: offset=1]"),
        ]
        mock_client.search_packet_contents.return_value = success_response(
            "No.\tTime\tSource\tDestination\tProtocol\tLength\tInfo\n"
            "9\t0.10\t10.0.0.1\t10.0.0.2\tTELNET\t64\tTelnet Data ... login:"
        )

        tools = dict(make_security_tools(mock_client))
        parsed = parse_tool_result(await tools["wireshark_extract_credentials"]("test.pcap"))
        ev = parsed["data"]["findings"][0]["evidence"]
        http_ev = next(e for e in ev if e["protocol"] == "HTTP")
        ftp_ev = next(e for e in ev if e["protocol"] == "FTP")
        telnet_ev = next(e for e in ev if e["protocol"] == "Telnet")
        assert http_ev["value"] == "admin:p*********"
        assert ftp_ev["value"] == "f*************"
        assert telnet_ev["frame"] == 9
        call_kwargs = mock_client.search_packet_contents.call_args.kwargs
        assert call_kwargs["scope"] == "filter"
        assert "telnet &&" in mock_client.search_packet_contents.call_args.args[1]

    @pytest.mark.asyncio
    async def test_yara_scan_stages_exports_survives_bad_user_rule_and_normalizes_severity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import types

        from wireshark_mcp.tools import yara_scan

        dest = tmp_path / "exported"
        dest.mkdir()
        pre_existing = dest / "pre_existing_host_file.txt"
        pre_existing.write_text("unrelated file", encoding="utf-8")

        fake_home = tmp_path / "home"
        user_yara_dir = fake_home / ".wireshark-mcp" / "yara"
        user_yara_dir.mkdir(parents=True)
        (user_yara_dir / "broken.yar").write_text("BROKEN SYNTAX {{{", encoding="utf-8")
        (user_yara_dir / "custom.yar").write_text(
            'rule Custom { strings: $a = "evil" condition: $a }', encoding="utf-8"
        )
        monkeypatch.setattr(yara_scan.Path, "home", classmethod(lambda _cls: fake_home))

        compiled_calls: list[dict[str, str]] = []
        scanned_files: list[str] = []

        class _FakeRules:
            def match(self, path: str) -> list[Any]:
                scanned_files.append(Path(path).name)
                return [
                    types.SimpleNamespace(
                        rule="UpperCaseRule",
                        meta={"severity": "HIGH", "category": "malware", "description": "Detected payload"},
                    )
                ]

        def fake_compile(*, source: str | None = None, sources: dict[str, str] | None = None) -> Any:
            if source is not None:
                if "BROKEN" in source:
                    raise ValueError("syntax error")
                return object()
            assert sources is not None
            compiled_calls.append(dict(sources))
            return _FakeRules()

        monkeypatch.setattr(yara_scan, "_YARA_AVAILABLE", True)
        monkeypatch.setattr(yara_scan, "_yara_module", types.SimpleNamespace(compile=fake_compile))
        monkeypatch.setattr(yara_scan, "_compiled_rules", None)

        from unittest.mock import Mock

        mock_client = AsyncMock()
        mock_client._validate_output_dir = Mock(return_value={"success": True})

        def make_temp(prefix: str = "") -> dict[str, Any]:
            d = tmp_path / f"{prefix}stage"
            d.mkdir(exist_ok=True)
            return {"success": True, "path": str(d)}

        mock_client._create_temporary_output_dir = Mock(side_effect=make_temp)
        mock_client._safe_cli_path = Mock(side_effect=lambda p: str(p))

        async def fake_export(_pcap: str, _proto: str, export_dir: str) -> str:
            (Path(export_dir) / "fresh_payload.bin").write_bytes(b"evil")
            return success_response("Exported 1 object")

        mock_client.export_objects.side_effect = fake_export

        tools = dict(yara_scan.make_yara_tools(mock_client))
        parsed = parse_tool_result(await tools["wireshark_yara_scan"]("cap.pcap", dest_dir=str(dest)))

        assert parsed["success"] is True
        assert scanned_files == ["fresh_payload.bin"]
        assert "pre_existing_host_file.txt" not in scanned_files
        assert (dest / "fresh_payload.bin").is_file()
        assert compiled_calls and "builtin_basic" in compiled_calls[0] and "user_custom" in compiled_calls[0]
        assert "user_broken" not in compiled_calls[0]
        assert parsed["data"]["findings"][0]["severity"] == "high"
        assert "Severity breakdown: high: 1" in parsed["data"]["summary"]

        # 0 exported objects keeps canonical {findings: [], summary: ...} shape
        async def fake_empty_export(_pcap: str, _proto: str, _export_dir: str) -> str:
            return success_response("Exported 0 objects")

        mock_client.export_objects.side_effect = fake_empty_export
        empty_parsed = parse_tool_result(await tools["wireshark_yara_scan"]("cap.pcap"))
        assert empty_parsed["data"]["findings"] == []
        assert "nothing to scan" in empty_parsed["data"]["summary"]

    @pytest.mark.asyncio
    async def test_yara_scan_keeps_same_named_files_from_other_captures(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from wireshark_mcp.tools import yara_scan

        class _FakeRules:
            def match(self, path: str) -> list[Any]:
                return [SimpleNamespace(rule="Evil", meta={})] if b"evil" in Path(path).read_bytes() else []

        monkeypatch.setattr(yara_scan, "_YARA_AVAILABLE", True)
        monkeypatch.setattr(yara_scan, "_compiled_rules", _FakeRules())

        exported = {
            "monday.pcap": {"setup.exe": b"clean monday"},
            "tuesday.pcap": {"setup.exe": b"evil tuesday", "setup(1).exe": b"evil tuesday, second"},
        }

        async def fake_export(pcap: str, _proto: str, export_dir: str) -> str:
            for name, content in exported[pcap].items():
                (Path(export_dir) / name).write_bytes(content)
            return success_response("")

        client = TSharkClient(allowed_dirs=[str(tmp_path)])
        monkeypatch.setattr(client, "export_objects", fake_export)
        scan = dict(yara_scan.make_yara_tools(client))["wireshark_yara_scan"]
        dest = tmp_path / "exports"

        first = parse_tool_result(await scan("monday.pcap", dest_dir=str(dest)))
        second = parse_tool_result(await scan("tuesday.pcap", dest_dir=str(dest)))
        unsaved = parse_tool_result(await scan("tuesday.pcap"))

        assert {path.name: path.read_bytes() for path in dest.iterdir()} == {
            "setup.exe": b"clean monday",
            "setup(1).exe": b"evil tuesday, second",
            "setup(2).exe": b"evil tuesday",
        }
        assert {f["details"]["file"]: f["details"]["saved_as"] for f in second["data"]["findings"]} == {
            "setup.exe": "setup(2).exe",
            "setup(1).exe": "setup(1).exe",
        }
        assert "renamed" not in first["data"]["summary"]
        assert "1 file(s) renamed to keep existing files" in second["data"]["summary"]
        assert [f["id"] for f in unsaved["data"]["findings"]] == [f["id"] for f in second["data"]["findings"]]
        assert all(f["details"]["saved_as"] is None for f in unsaved["data"]["findings"])
        assert [path.name for path in tmp_path.iterdir()] == ["exports"]

    @pytest.mark.asyncio
    async def test_yara_scan_reports_a_truncated_capture_as_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from wireshark_mcp.tools import yara_scan

        monkeypatch.setattr(yara_scan, "_YARA_AVAILABLE", True)
        monkeypatch.setattr(
            yara_scan, "_compiled_rules", SimpleNamespace(match=lambda _path: [SimpleNamespace(rule="Evil", meta={})])
        )
        cut_pcap = "/captures/" + "x" * 150 + "/cut.pcap"

        async def fake_export(pcap: str, _proto: str, export_dir: str) -> str:
            (Path(export_dir) / "evil.bin").write_bytes(b"evil")
            if pcap == cut_pcap:
                stderr = f'tshark: The file "{pcap}" appears to have been cut short in the middle of a packet.'
                return json.dumps({"success": True, "data": "", "stderr": stderr, "truncated": True})
            return json.dumps({"success": True, "data": "", "stderr": "other warning"})

        client = TSharkClient(allowed_dirs=[str(tmp_path)])
        monkeypatch.setattr(client, "export_objects", fake_export)
        scan = dict(yara_scan.make_yara_tools(client))["wireshark_yara_scan"]

        raw = await scan(cut_pcap)
        cut = parse_tool_result(raw)
        capped = json.loads(cap_result_text(raw, 1200))
        whole = parse_tool_result(await scan("whole.pcap"))

        assert cut["coverage"]["status"] == "partial"
        assert cut["truncated"] is True
        assert "Capture is cut short" in cut["data"]["summary"].splitlines()[0]
        assert len(raw) > 1200
        assert len(capped["data"]["findings"]) == 1
        assert capped["coverage"]["status"] == "partial"
        assert "Capture is cut short" in capped["data"]["summary"].splitlines()[0]
        assert whole["coverage"]["status"] == "complete"
        assert "truncated" not in whole
        assert "cut short" not in whole["data"]["summary"]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("setup.exe", "setup(2).exe"),
        (".htaccess", ".htaccess(2)"),
        ("n" * 251 + ".exe", "n" * 248 + "(2).exe"),
        ("\uac00" * 85, "\uac00" * 84 + "(2)"),
        ("track.php%3fid=" + "q" * 240, "track(2).php%3fid=qqqqqq"),
    ],
    ids=["extension", "dotfile", "long-name", "long-multibyte-name", "long-url-query"],
)
def test_unused_path_numbers_taken_names(monkeypatch: pytest.MonkeyPatch, name: str, expected: str) -> None:
    attempts = iter([True, True, False])
    monkeypatch.setattr(os.path, "lexists", lambda _path: next(attempts))

    target = _unused_path(Path("exports"), name)

    assert target == Path("exports") / expected
    assert len(os.fsencode(target.name)) <= 255
