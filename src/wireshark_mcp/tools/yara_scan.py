"""YARA-based malware scanning for exported network objects."""

import logging
import os
import shutil
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from ..tshark.client import TSharkClient
from .envelope import envelope_response, error_response, parse_tool_result
from .findings import Finding, FindingEvidence, Severity, finalize_findings
from .formatting import CRIT, INFO, OK, WARN

logger = logging.getLogger("wireshark_mcp")

_YARA_AVAILABLE = False
_yara_module: Any = None

try:
    import yara as _yara_mod

    _YARA_AVAILABLE = True
    _yara_module = _yara_mod
except ImportError:
    pass

_compiled_rules: Any = None


def is_yara_available() -> bool:
    """Return True when yara-python is installed."""
    return bool(_YARA_AVAILABLE)


def _load_yara_rules() -> Any:
    """Load and compile YARA rules from bundled + user directories."""
    global _compiled_rules
    if _compiled_rules is not None:
        return _compiled_rules

    candidates: dict[str, str] = {}

    try:
        data_ref = importlib_resources.files("wireshark_mcp") / "data" / "yara" / "basic_rules.yar"
        with importlib_resources.as_file(data_ref) as fp:
            candidates["builtin_basic"] = fp.read_text(encoding="utf-8")
    except Exception:
        logger.warning("Could not load bundled YARA rules")

    user_dir = Path.home() / ".wireshark-mcp" / "yara"
    if user_dir.exists():
        for ext in ("*.yar", "*.yara"):
            for f in sorted(user_dir.glob(ext)):
                namespace = f"user_{f.stem}"
                if namespace in candidates:
                    namespace = f"user_{f.name}"
                try:
                    candidates[namespace] = f.read_text(encoding="utf-8")
                except Exception:
                    logger.warning("Could not load user YARA rule: %s", f)

    valid_sources: dict[str, str] = {}
    for namespace, source in candidates.items():
        try:
            _yara_module.compile(source=source)
            valid_sources[namespace] = source
        except Exception as exc:
            logger.warning("Skipping invalid YARA rule source %s: %s", namespace, exc)

    if not valid_sources:
        return None

    try:
        _compiled_rules = _yara_module.compile(sources=valid_sources)
    except Exception as exc:
        logger.error("Failed to compile YARA rules: %s", exc)
        return None

    logger.info("YARA rules compiled: %d source(s)", len(valid_sources))
    return _compiled_rules


def _severity_icon(severity: str) -> str:
    """Map severity to formatting icon."""
    mapping = {"critical": CRIT, "high": WARN, "medium": INFO, "low": OK}
    return mapping.get(severity.lower(), INFO)


def _finding_severity(value: str) -> Severity:
    """Map free-form rule metadata onto the shared severity scale."""
    lowered = str(value).lower()
    if lowered in ("info", "low", "medium", "high", "critical"):
        return lowered  # type: ignore[return-value]
    return "medium"


def _unused_path(directory: Path, name: str) -> Path:
    """Return a free path in directory, adding ``(N)`` to name if taken and keeping it within 255 bytes."""
    target = directory / name
    stem, extension = os.path.splitext(name)
    number = 1
    while os.path.lexists(target):
        ending = f"({number}){extension[:16]}"
        while len(os.fsencode(stem + ending)) > 255:
            stem = stem[:-1]
        target = directory / f"{stem}{ending}"
        number += 1
    return target


def make_yara_tools(client: TSharkClient) -> list[tuple[str, Any]]:
    """Build YARA scanning tools."""

    async def wireshark_yara_scan(
        pcap_file: str,
        protocol: str = "http",
        dest_dir: str = "",
    ) -> str:
        """[Security] YARA scan exported files. Detects malware, webshells, shellcode. protocol: http|smb|tftp."""
        if not _YARA_AVAILABLE:
            return error_response(
                "yara-python library not installed. Install with: pip install wireshark-mcp[yara]",
                error_type="DependencyMissing",
            )

        rules = _load_yara_rules()
        if rules is None:
            return error_response(
                "No YARA rules available. Place .yar files in ~/.wireshark-mcp/yara/",
                error_type="ConfigurationError",
            )

        if dest_dir:
            dir_validation = client._validate_output_dir(dest_dir)
            if not dir_validation["success"]:
                return error_response(
                    dir_validation["error"]["message"],
                    error_type=dir_validation["error"]["type"],
                )

        # Always export into a fresh staging directory so pre-existing files in dest_dir
        # are never mixed into the scan results or findings for this capture.
        temp_result = client._create_temporary_output_dir("wireshark_yara_")
        if not temp_result["success"]:
            return error_response(
                temp_result["error"]["message"],
                error_type=temp_result["error"]["type"],
            )
        staging_dir = str(temp_result["path"])

        try:
            export_result = await client.export_objects(pcap_file, protocol, staging_dir)
            wrapped = parse_tool_result(export_result)
            if not wrapped["success"]:
                err = wrapped.get("error") or {}
                return error_response(
                    f"Failed to export {protocol} objects: {err.get('message', 'unknown')}",
                    error_type=err.get("type", "ToolError"),
                )

            staging_path = Path(staging_dir)
            files = sorted(f for f in staging_path.iterdir() if f.is_file())

            if not files:
                return envelope_response(
                    data={
                        "findings": [],
                        "summary": f"{OK} No files exported from {protocol} traffic — nothing to scan.",
                    },
                    scope={"pcap_file": pcap_file, "protocol": protocol},
                    coverage={"status": "complete", "files": 0, "scan_errors": 0},
                )

            saved_names: dict[str, str] = {}
            if dest_dir:
                dest_path = Path(client._safe_cli_path(dest_dir))
                dest_path.mkdir(parents=True, exist_ok=True)
                for fpath in files:
                    target = _unused_path(dest_path, fpath.name)
                    shutil.copy2(fpath, target)
                    saved_names[fpath.name] = target.name

            results: list[str] = []
            findings: list[Finding] = []
            total_matches = 0
            severity_counts: dict[str, int] = {}
            scan_errors = 0

            for fpath in files:
                try:
                    matches = rules.match(str(fpath))
                except Exception as exc:
                    scan_errors += 1
                    logger.warning("YARA scan failed for exported object %s: %s", fpath.name, exc)
                    continue

                if matches:
                    for match in matches:
                        severity_raw = "medium"
                        category = "unknown"
                        description = match.rule

                        if hasattr(match, "meta"):
                            severity_raw = str(match.meta.get("severity", "medium"))
                            category = str(match.meta.get("category", "unknown"))
                            description = str(match.meta.get("description", match.rule))

                        sev_norm = _finding_severity(severity_raw)
                        findings.append(
                            Finding(
                                observation=f"YARA rule {match.rule} matched exported {protocol} object {fpath.name}.",
                                severity=sev_norm,
                                # A signature hit is strong but rules can be broad; confirm by
                                # reviewing the object and the stream that carried it.
                                confidence="likely",
                                evidence=[
                                    FindingEvidence(
                                        protocol=protocol.upper(),
                                        field="yara.rule",
                                        value=f"{fpath.name}: {match.rule}",
                                        description=description,
                                    )
                                ],
                                next_steps=[
                                    f"Locate the {protocol} transfer that carried {fpath.name} and follow its stream.",
                                ],
                                details={
                                    "file": fpath.name,
                                    "saved_as": saved_names.get(fpath.name),
                                    "rule": match.rule,
                                    "category": category,
                                },
                            )
                        )
                        icon = _severity_icon(sev_norm)
                        results.append(f"{icon} {fpath.name} | {match.rule} | {description} | {sev_norm} | {category}")
                        total_matches += 1
                        severity_counts[sev_norm] = severity_counts.get(sev_norm, 0) + 1

            output: list[str] = []
            if total_matches > 0:
                crit_high = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
                if crit_high > 0:
                    output.append(f"{CRIT} {total_matches} YARA match(es) in {len(files)} file(s)")
                else:
                    output.append(f"{WARN} {total_matches} YARA match(es) in {len(files)} file(s)")

                breakdown = ", ".join(f"{k}: {v}" for k, v in sorted(severity_counts.items()))
                output.append(f"Severity breakdown: {breakdown}")
                output.append("")
                output.append(f"{'File':<30} {'Rule':<25} {'Description':<35} {'Sev':<10} {'Cat'}")
                output.append("-" * 110)
                output.extend(results)
            else:
                output.append(f"{OK} No YARA matches in {len(files)} exported {protocol} file(s)")

            if scan_errors:
                output.append(f"{WARN} {scan_errors} exported file(s) could not be scanned; result is incomplete")

            if dest_dir:
                output.append(f"\nExported files saved to: {dest_dir}")
                renamed = sum(name != saved_as for name, saved_as in saved_names.items())
                if renamed:
                    output.append(f"{renamed} file(s) renamed to keep existing files; see saved_as in findings")

            finalize_findings("wireshark_yara_scan", pcap_file, findings, "yara_match")
            return envelope_response(
                data={"findings": findings, "summary": "\n".join(output)},
                scope={"pcap_file": pcap_file, "protocol": protocol},
                coverage={
                    "status": "partial" if scan_errors else "complete",
                    "files": len(files),
                    "scan_errors": scan_errors,
                },
            )

        finally:
            if os.path.exists(staging_dir):
                shutil.rmtree(staging_dir, ignore_errors=True)

    return [
        ("wireshark_yara_scan", wireshark_yara_scan),
    ]
