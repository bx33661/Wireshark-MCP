"""Persistent investigation case files (`wireshark_case`)."""

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

import pytest
from conftest import call_tool_text

from wireshark_mcp.cases import CaseError, CaseStore, render_case_markdown, summarize_case
from wireshark_mcp.mcp_app import WiresharkMCP
from wireshark_mcp.tools.case import register_case_tools, resolve_case_store
from wireshark_mcp.tools.findings import finalize_findings
from wireshark_mcp.tools.threat import make_threat_tools
from wireshark_mcp.tshark.client import TSharkClient

FIXTURES = Path(__file__).parent / "fixtures" / "pcaps"


def _tool_result(pcap: str, observation: str = "Scanner 10.0.0.5 probed 20 ports.") -> str:
    findings = finalize_findings(
        "wireshark_detect_port_scan",
        pcap,
        [
            {
                "observation": observation,
                "severity": "high",
                "confidence": "likely",
                "evidence": [{"frame": 1, "filter": "ip.src == 10.0.0.5"}],
            }
        ],
        "port_scan",
    )
    return json.dumps(
        {
            "success": True,
            "data": {"findings": findings, "summary": "x"},
            "scope": {"pcap_file": pcap},
            "coverage": {"status": "complete"},
        }
    )


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.pcap"
    shutil.copy(FIXTURES / "syn_scan_burst.pcap", path)
    return path


def test_case_lifecycle_round_trips_through_disk(tmp_path: Path, capture: Path) -> None:
    store = CaseStore(tmp_path / "cases")
    case = store.create("Scan triage", [capture])
    assert case["captures"][0]["sha256"] and case["captures"][0]["bytes"] == capture.stat().st_size

    first = store.record(case["case_id"], _tool_result(str(capture)))
    again = store.record(case["case_id"], _tool_result(str(capture)))
    assert len(first["new_findings"]) == 1
    assert again["new_findings"] == [] and again["known_findings"] == 1

    finding_id = first["new_findings"][0]
    store.set_verdict(case["case_id"], finding_id, "confirmed", "Matches the change window scanner.")
    store.add_note(case["case_id"], "Scanner is the vulnerability management appliance.")

    reloaded = CaseStore(tmp_path / "cases").load(case["case_id"])
    summary = summarize_case(reloaded)
    assert summary["queries"] == 2
    assert summary["verdicts"] == {"open": 0, "confirmed": 1, "dismissed": 0}
    assert reloaded["findings"][finding_id]["queries"] == [1, 2]

    report = render_case_markdown(reloaded)
    assert "## Confirmed findings" in report
    assert "tshark -n -r" in report and finding_id in report
    assert "Matches the change window scanner." in report


def test_record_rejects_failures_and_unidentified_findings(tmp_path: Path, capture: Path) -> None:
    store = CaseStore(tmp_path)
    case_id = store.create("t", [capture])["case_id"]
    with pytest.raises(CaseError):
        store.record(case_id, json.dumps({"success": False, "error": {"message": "x"}}))
    with pytest.raises(CaseError):
        store.record(case_id, "not json")
    with pytest.raises(CaseError):
        store.record(case_id, json.dumps({"success": True, "data": {"findings": [{"observation": "no id"}]}}))


def test_record_warns_when_result_came_from_another_capture(tmp_path: Path, capture: Path) -> None:
    store = CaseStore(tmp_path)
    case_id = store.create("t", [capture])["case_id"]
    result = store.record(case_id, _tool_result("/elsewhere/other.pcap"))
    assert result["warnings"]


def test_case_ids_cannot_escape_the_store(tmp_path: Path) -> None:
    store = CaseStore(tmp_path)
    for bad in ("../x", "case-../../etc", "case-ZZZZZZZZZZZZ", ""):
        with pytest.raises(CaseError):
            store.load(bad)


def test_verdict_requires_a_recorded_finding(tmp_path: Path, capture: Path) -> None:
    store = CaseStore(tmp_path)
    case_id = store.create("t", [capture])["case_id"]
    with pytest.raises(CaseError):
        store.set_verdict(case_id, "wf-0000000000000000", "confirmed")
    with pytest.raises(CaseError):
        store.set_verdict(case_id, "wf-0000000000000000", "maybe")


def _server(allowed: list[str] | None) -> WiresharkMCP:
    mcp = WiresharkMCP("test")
    register_case_tools(mcp, TSharkClient(allowed_dirs=allowed))
    return mcp


@pytest.mark.asyncio
async def test_case_tool_fails_closed_without_an_allowed_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    text = await call_tool_text(_server(None), "wireshark_case", {"action": "list"})
    payload = json.loads(text)
    assert payload["success"] is False
    assert payload["error"]["type"] == "PermissionDenied"


@pytest.mark.asyncio
async def test_case_dir_override_must_stay_inside_allowed_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WIRESHARK_MCP_CASE_DIR", "/tmp/not-allowed-cases")
    text = await call_tool_text(_server([str(tmp_path)]), "wireshark_case", {"action": "list"})
    assert json.loads(text)["error"]["type"] == "PermissionDenied"


def test_case_store_skips_a_read_only_first_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Mirrors the container layout: evidence mounted read-only first, results writable second.
    captures, results = tmp_path / "captures", tmp_path / "results"
    captures.mkdir()
    results.mkdir()
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    real_access = os.access
    monkeypatch.setattr(os, "access", lambda path, mode: Path(path) != captures and real_access(path, mode))
    store = resolve_case_store(TSharkClient(allowed_dirs=[str(captures), str(results)]))
    assert isinstance(store, CaseStore)
    assert store.root.resolve() == results.resolve() / ".wireshark-mcp-cases"


@pytest.mark.asyncio
async def test_case_store_fails_over_on_write_permission_without_probing_on_read(
    tmp_path: Path, capture: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captures, results = tmp_path / "captures", tmp_path / "results"
    captures.mkdir()
    results.mkdir()
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    # Simulate Windows NTFS ACL: os.access(..., W_OK) returns True on `captures`,
    # yet creating files there fails with PermissionError.
    monkeypatch.setattr(os, "access", lambda _path, _mode: True)

    original_mkstemp = tempfile.mkstemp
    mkstemp_dirs: list[Path] = []

    def guarded_mkstemp(*args: Any, **kwargs: Any):
        target_dir = Path(kwargs["dir"])
        mkstemp_dirs.append(target_dir)
        if target_dir.resolve().is_relative_to(captures.resolve()):
            raise PermissionError(13, "ACL denies write")
        return original_mkstemp(*args, **kwargs)

    monkeypatch.setattr("wireshark_mcp.cases.tempfile.mkstemp", guarded_mkstemp)
    mcp = _server([str(captures), str(results)])

    listed = json.loads(await call_tool_text(mcp, "wireshark_case", {"action": "list"}))
    assert listed["success"] is True
    assert listed["data"]["cases"] == []
    assert mkstemp_dirs == []

    created = json.loads(await call_tool_text(mcp, "wireshark_case", {"action": "create", "text": "ACL failover"}))
    assert created["success"] is True
    case_id = created["data"]["case_id"]
    assert (results / ".wireshark-mcp-cases" / f"{case_id}.json").is_file()
    assert not (captures / ".wireshark-mcp-cases" / f"{case_id}.json").exists()

    listed_after = json.loads(await call_tool_text(mcp, "wireshark_case", {"action": "list"}))
    assert [item["case_id"] for item in listed_after["data"]["cases"]] == [case_id]


@pytest.mark.real_wireshark
@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
@pytest.mark.asyncio
async def test_case_tool_records_a_real_detector_result(
    tmp_path: Path, capture: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    mcp = _server([str(tmp_path)])

    async def call(**arguments: Any) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(await call_tool_text(mcp, "wireshark_case", arguments))
        assert result["success"], result
        return result

    created = await call(action="create", text="SYN burst", target=str(capture))
    case_id = created["data"]["case_id"]
    assert (tmp_path / ".wireshark-mcp-cases" / f"{case_id}.json").is_file()

    detector = dict(make_threat_tools(TSharkClient(allowed_dirs=[str(tmp_path)])))
    scan = await detector["wireshark_detect_port_scan"](str(capture))
    recorded = await call(action="record", case_id=case_id, text=scan)
    assert recorded["data"]["warnings"] == []
    finding_id = recorded["data"]["new_findings"][0]

    await call(action="verdict", case_id=case_id, target=finding_id, text="dismissed: authorised scanner")
    shown = await call(action="show", case_id=case_id)
    assert shown["data"]["verdicts"]["dismissed"] == 1
    report = await call(action="report", case_id=case_id)
    assert "authorised scanner" in report["data"]["markdown"]
    listed = await call(action="list")
    assert listed["data"]["cases"][0]["case_id"] == case_id


@pytest.mark.asyncio
async def test_case_record_target_tool_partial_truncated_and_corrupt_json(
    tmp_path: Path, capture: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("WIRESHARK_MCP_CASE_DIR", raising=False)
    mcp = _server([str(tmp_path)])
    created = json.loads(
        await call_tool_text(mcp, "wireshark_case", {"action": "create", "text": "Edge", "target": str(capture)})
    )
    case_id = created["data"]["case_id"]

    # Recording a 0-finding truncated result preserves target tool name and counts toward partial_queries
    zero_finding_result = json.dumps(
        {
            "success": True,
            "data": {"findings": [], "summary": "ok"},
            "scope": {"pcap_file": str(capture)},
            "truncated": True,
        }
    )
    rec = json.loads(
        await call_tool_text(
            mcp,
            "wireshark_case",
            {
                "action": "record",
                "case_id": case_id,
                "target": "wireshark_detect_port_scan",
                "text": zero_finding_result,
            },
        )
    )
    assert rec["success"] is True

    store = CaseStore(tmp_path / ".wireshark-mcp-cases")
    loaded = store.load(case_id)
    assert loaded["queries"][0]["tool"] == "wireshark_detect_port_scan"
    assert summarize_case(loaded)["partial_queries"] == 1

    # Corrupt case JSON surfaces CaseError -> InvalidParameter instead of unhandled JSONDecodeError
    (tmp_path / ".wireshark-mcp-cases" / f"{case_id}.json").write_text("{corrupt", encoding="utf-8")
    shown = json.loads(await call_tool_text(mcp, "wireshark_case", {"action": "show", "case_id": case_id}))
    assert shown["success"] is False
    assert shown["error"]["type"] == "InvalidParameter"
