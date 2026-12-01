"""Keep current user documentation aligned with the public product surface."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import TYPE_CHECKING

from wireshark_mcp.installer._clients import _get_client_configs, _normalize_client_key, get_client_configs
from wireshark_mcp.server import _build_server

if TYPE_CHECKING:
    import pytest

ROOT = Path(__file__).resolve().parents[1]
CURRENT_DOCS = (
    ROOT / "README.md",
    ROOT / "README_zh.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
    ROOT / "CHANGELOG.md",
    ROOT / "ROADMAP.md",
    ROOT / "ROADMAP_zh.md",
    ROOT / "docs" / "README.md",
    ROOT / "docs" / "README_zh.md",
    ROOT / "docs" / "aggregation.md",
    ROOT / "docs" / "aggregation_zh.md",
    ROOT / "docs" / "architecture.md",
    ROOT / "docs" / "architecture_zh.md",
    ROOT / "docs" / "deployment-scenarios.md",
    ROOT / "docs" / "deployment-scenarios_zh.md",
    ROOT / "docs" / "deepseek-harness.md",
    ROOT / "docs" / "deepseek-harness_zh.md",
    ROOT / "docs" / "manual-configuration.md",
    ROOT / "docs" / "manual-configuration_zh.md",
    ROOT / "docs" / "platform-validation.md",
    ROOT / "docs" / "platform-validation_zh.md",
    ROOT / "docs" / "prompt-engineering.md",
    ROOT / "docs" / "prompt-engineering_zh.md",
    ROOT / "docs" / "release-checklist.md",
    ROOT / "skills" / "wireshark-traffic-analysis" / "SKILL.md",
    ROOT / "skills" / "wireshark-traffic-analysis" / "references" / "playbooks.md",
    ROOT / "docs" / "skills.md",
    ROOT / "docs" / "skills_zh.md",
    ROOT / "docs" / "agent-evaluation.md",
    ROOT / "docs" / "agent-evaluation_zh.md",
    ROOT / "docs" / "agent-evaluation-results.md",
    ROOT / "docs" / "agent-evaluation-results_zh.md",
    ROOT / "docs" / "analysis-path-benchmark.md",
    ROOT / "docs" / "analysis-path-benchmark_zh.md",
    ROOT / "docs" / "configuration.md",
    ROOT / "docs" / "configuration_zh.md",
    ROOT / "docs" / "capture-index.md",
    ROOT / "docs" / "capture-index_zh.md",
    ROOT / "docs" / "findings-and-cases.md",
    ROOT / "docs" / "findings-and-cases_zh.md",
    ROOT / "docs" / "installation.md",
    ROOT / "docs" / "installation_zh.md",
    ROOT / "docs" / "plugin-installation.md",
    ROOT / "docs" / "plugin-installation_zh.md",
    ROOT / "docs" / "security-hardening-v3.md",
    ROOT / "docs" / "security-hardening-v3_zh.md",
    ROOT / "docs" / "compatibility-matrix.md",
    ROOT / "docs" / "archive" / "README.md",
    *sorted((ROOT / "skills").rglob("*.md")),
)


def _text(path: Path) -> str:
    assert path.exists(), f"document is missing: {path.relative_to(ROOT)}"
    return path.read_text(encoding="utf-8")


def test_current_documentation_has_no_broken_local_links() -> None:
    missing: list[str] = []
    markdown_link = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
    html_link = re.compile(r'href="([^"]+)"')

    for document in CURRENT_DOCS:
        targets = markdown_link.findall(_text(document)) + html_link.findall(_text(document))
        for raw_target in targets:
            target = raw_target.strip().strip("<>").split("#", 1)[0]
            if not target or re.match(r"^(?:https?://|mailto:)", target):
                continue
            if not (document.parent / target).resolve().exists():
                missing.append(f"{document.relative_to(ROOT)} -> {raw_target}")

    assert not missing, "broken local documentation links:\n" + "\n".join(missing)


def test_current_documentation_names_only_registered_tools() -> None:
    mcp = _build_server(host="127.0.0.1", port=8080, log_level="ERROR")
    registered = {tool.name for tool in asyncio.run(mcp.list_tools())}
    references = {
        name for document in CURRENT_DOCS for name in re.findall(r"\bwireshark_[a-z0-9_]+\b", _text(document))
    }

    # The package/module name is not an MCP tool.
    unknown = references - registered - {"wireshark_mcp"}
    assert not unknown, f"documentation references unknown tools: {sorted(unknown)}"


def test_current_documentation_does_not_restore_removed_interfaces() -> None:
    forbidden = {
        "wireshark_decode_payload": "removed MCP tool",
        "wireshark_security_audit": "removed MCP tool; security_audit is a prompt",
        "--no-backup": "unsupported installer option",
        "wireshark-mcp rollback": "unsupported command",
        "spec/changes": "removed change-record directory",
    }
    offenders: list[str] = []

    for document in CURRENT_DOCS:
        content = _text(document)
        for value, reason in forbidden.items():
            if value in content:
                offenders.append(f"{document.relative_to(ROOT)}: {value} ({reason})")

    assert not offenders, "stale documentation interfaces:\n" + "\n".join(offenders)


def test_documented_installer_client_flags_are_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    slugs: set[str] = set()
    for document in CURRENT_DOCS:
        for match in re.finditer(r"--client\s+([A-Za-z0-9_.-]+)", _text(document)):
            slug = match.group(1)
            if slug in {"NAME", "all"}:
                continue
            slugs.add(slug)

    assert slugs
    unsupported: list[str] = []
    for slug in sorted(slugs):
        matched = False
        for plat in ("darwin", "linux", "win32"):
            monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", plat)
            try:
                if get_client_configs([slug]):
                    matched = True
                    break
            except ValueError:
                continue
        if not matched:
            unsupported.append(slug)

    assert not unsupported, f"documented --client values rejected by installer on all platforms: {unsupported}"


def test_manual_configuration_does_not_claim_unimplemented_installer_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    supported_keys: set[str] = set()
    for plat in ("darwin", "linux", "win32"):
        monkeypatch.setattr("wireshark_mcp.installer._clients.sys.platform", plat)
        supported_keys.update(_normalize_client_key(name) for name in _get_client_configs())

    for doc_name in ("manual-configuration.md", "manual-configuration_zh.md"):
        content = _text(ROOT / "docs" / doc_name)
        assert "Pi Agent (manual extension)" not in content
        assert "Other / Manual setup" not in content

        sections = re.split(r"(?m)^###\s+(.+)$", content)
        for heading, body in zip(sections[1::2], sections[2::2], strict=False):
            if any(phrase in body for phrase in ("The installer writes", "安装器会把", "Select **", "选择 **")):
                assert _normalize_client_key(heading.strip()) in supported_keys, (
                    f"{doc_name} section {heading!r} claims installer support not present in _clients.py"
                )
