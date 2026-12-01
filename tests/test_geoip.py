"""Tests for GeoIP search directories and metadata-driven database dispatch."""

from __future__ import annotations

import json
import types
from typing import TYPE_CHECKING, Any

import pytest

from wireshark_mcp.tools import geoip

if TYPE_CHECKING:
    from pathlib import Path


class _FakeMeta:
    def __init__(self, database_type: str) -> None:
        self.database_type = database_type


class _FakeCityReader:
    def metadata(self) -> _FakeMeta:
        return _FakeMeta("GeoLite2-City")

    def city(self, _ip: str) -> Any:
        return types.SimpleNamespace(
            country=types.SimpleNamespace(iso_code="US"),
            city=types.SimpleNamespace(name="Mountain View"),
            traits=types.SimpleNamespace(autonomous_system_number=None, autonomous_system_organization=None),
        )


class _FakeCountryReader:
    def metadata(self) -> _FakeMeta:
        return _FakeMeta("GeoLite2-Country")

    def country(self, _ip: str) -> Any:
        return types.SimpleNamespace(country=types.SimpleNamespace(iso_code="DE"))

    def city(self, _ip: str) -> Any:  # pragma: no cover - must never be called for Country DB
        raise TypeError("country database cannot run city()")


class _FakeAsnReader:
    def metadata(self) -> _FakeMeta:
        return _FakeMeta("GeoLite2-ASN")

    def asn(self, _ip: str) -> Any:
        return types.SimpleNamespace(autonomous_system_number=15169, autonomous_system_organization="Google LLC")

    def city(self, _ip: str) -> Any:  # pragma: no cover - must never be called for ASN DB
        raise TypeError("ASN database cannot run city()")


def test_iter_geoip_dirs_covers_linux_and_windows() -> None:
    linux_dirs = geoip._iter_geoip_dirs(platform="linux", env={}, home="/home/tester")
    assert linux_dirs[0] == "/home/tester/.wireshark-mcp/geoip"
    assert "/var/lib/GeoIP" in linux_dirs
    assert "/usr/share/GeoIP" in linux_dirs

    win_dirs = geoip._iter_geoip_dirs(
        platform="win32",
        env={"PROGRAMDATA": r"C:\ProgramData", "LOCALAPPDATA": r"C:\Users\tester\AppData\Local"},
        home=r"C:\Users\tester",
    )
    assert win_dirs[0] == r"C:\Users\tester\.wireshark-mcp\geoip"
    assert r"C:\ProgramData\MaxMind\GeoIPUpdate\GeoIP" in win_dirs
    assert r"C:\ProgramData\GeoIP" in win_dirs
    assert r"C:\Users\tester\AppData\Local\GeoIP" in win_dirs


@pytest.mark.parametrize(
    ("reader_cls", "expected_tokens"),
    [
        (_FakeCityReader, ["US", "Mountain View"]),
        (_FakeCountryReader, ["DE"]),
        (_FakeAsnReader, ["AS15169", "Google LLC"]),
    ],
)
@pytest.mark.asyncio
async def test_geoip_enrich_dispatches_by_database_type(
    mock_client, monkeypatch: pytest.MonkeyPatch, reader_cls: type[Any], expected_tokens: list[str]
) -> None:
    async def fake_extract(*_args: Any, **_kwargs: Any) -> str:
        return mock_client._ok("ip.src\tip.dst\n8.8.8.8\t10.0.0.1")

    monkeypatch.setattr(mock_client, "extract_fields", fake_extract)
    monkeypatch.setattr(geoip, "_GEOIP_AVAILABLE", True)
    monkeypatch.setattr(geoip, "_get_readers", lambda: (reader_cls(), None))

    tools = dict(geoip.make_geoip_tools(mock_client))
    payload = json.loads(await tools["wireshark_geoip_enrich"]("trace.pcap"))

    assert payload["success"] is True
    for token in expected_tokens:
        assert token in payload["data"]


@pytest.mark.asyncio
async def test_geoip_enrich_uses_companion_asn_database_with_city_db(
    tmp_path: Path, mock_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    city_db = tmp_path / "GeoLite2-City.mmdb"
    asn_db = tmp_path / "GeoLite2-ASN.mmdb"
    city_db.write_bytes(b"city")
    asn_db.write_bytes(b"asn")

    opened: dict[str, Any] = {
        str(city_db): _FakeCityReader(),
        str(asn_db): _FakeAsnReader(),
    }
    fake_geoip2 = types.SimpleNamespace(
        database=types.SimpleNamespace(Reader=lambda path: opened[path]),
    )

    monkeypatch.setenv("GEOIP_DB_PATH", str(city_db))
    monkeypatch.setattr(geoip, "_GEOIP_AVAILABLE", True)
    monkeypatch.setattr(geoip, "geoip2", fake_geoip2, raising=False)
    monkeypatch.setattr(geoip, "_geoip2_readers", {})

    async def fake_extract(*_args: Any, **_kwargs: Any) -> str:
        return mock_client._ok("ip.src\tip.dst\n8.8.8.8\t192.168.1.1")

    monkeypatch.setattr(mock_client, "extract_fields", fake_extract)

    tools = dict(geoip.make_geoip_tools(mock_client))
    payload = json.loads(await tools["wireshark_geoip_enrich"]("trace.pcap"))

    assert payload["success"] is True
    assert "US" in payload["data"]
    assert "Mountain View" in payload["data"]
    assert "AS15169" in payload["data"]
    assert "Google LLC" in payload["data"]


@pytest.mark.asyncio
async def test_geoip_enrich_propagates_errors_and_handles_tunnels_and_ipv6(
    mock_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wireshark_mcp.tools.envelope import error_response

    monkeypatch.setattr(geoip, "_GEOIP_AVAILABLE", True)
    monkeypatch.setattr(geoip, "_get_readers", lambda: (_FakeCityReader(), None))

    async def failing_extract(*_args: Any, **_kwargs: Any) -> str:
        return error_response("tshark failed", error_type="ExecutionError")

    monkeypatch.setattr(mock_client, "extract_fields", failing_extract)
    tools = dict(geoip.make_geoip_tools(mock_client))
    err_payload = json.loads(await tools["wireshark_geoip_enrich"]("trace.pcap"))
    assert err_payload["success"] is False
    assert err_payload["error"]["type"] == "ExecutionError"

    async def tunnel_extract(*_args: Any, **_kwargs: Any) -> str:
        return mock_client._ok(
            "ip.src\tip.dst\tipv6.src\tipv6.dst\n10.0.0.1,8.8.8.8\t192.168.1.1\t2001:4860:4860::8888\tfe80::1"
        )

    monkeypatch.setattr(mock_client, "extract_fields", tunnel_extract)
    ok_payload = json.loads(await tools["wireshark_geoip_enrich"]("trace.pcap"))
    assert ok_payload["success"] is True
    assert "8.8.8.8" in ok_payload["data"]
    assert "2001:4860:4860::8888" in ok_payload["data"]
    assert "10.0.0.1" not in ok_payload["data"]
    assert "fe80::1" not in ok_payload["data"]
