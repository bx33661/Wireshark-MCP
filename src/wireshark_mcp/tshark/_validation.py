"""Validation mixin for file path and protocol checks."""

from __future__ import annotations

import logging
import os
import sys
import tempfile
from pathlib import Path, PureWindowsPath
from typing import Any

logger = logging.getLogger("wireshark_mcp")

_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def unused_path(directory: Path, name: str) -> Path:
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


def claim_unused_path(directory: Path, name: str) -> Path:
    """Create an empty file at a free path in directory and return it, so no other writer takes that name."""
    while True:
        target = unused_path(directory, name)
        try:
            os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        except FileExistsError:
            continue
        return target


class ValidationMixin:
    """Path sandbox, file existence, and protocol whitelist validation."""

    _allowed_dirs: list[Path] | None

    @staticmethod
    def _is_unsafe_windows_path(filepath: str) -> bool:
        """Reject Windows device namespaces, reserved names, and NTFS ADS paths."""
        if sys.platform != "win32":
            return False

        normalized = filepath.replace("/", "\\")
        if normalized.startswith(("\\\\.\\", "\\\\?\\", "\\??\\")):
            return True

        path = PureWindowsPath(filepath)
        parts = path.parts[1:] if path.anchor else path.parts
        for part in parts:
            if ":" in part:
                return True
            base_name = part.rstrip(" .").split(".", 1)[0].rstrip(" ").upper()
            if base_name in _WINDOWS_RESERVED_NAMES:
                return True
        return False

    @staticmethod
    def _safe_cli_path(filepath: str) -> str:
        """Expand '~' and prefix './' on leading '-' filenames so CLI tools treat them as paths."""
        expanded = os.path.expanduser(filepath) if filepath.startswith("~") else filepath
        if expanded.startswith("-"):
            return os.path.join(".", expanded)
        return expanded

    def _resolve_sandbox_path(
        self,
        raw_path: str,
        *,
        kind: str,
        require_allowed_dirs: bool,
        allow_root: bool = True,
    ) -> tuple[Path | None, dict[str, Any] | None]:
        """Validate path syntax and sandbox containment, returning ``(resolved_path, error_dict)``."""
        if not raw_path or raw_path.strip() == "-":
            return None, {
                "success": False,
                "error": {"type": "InvalidParameter", "message": f"{kind} cannot be empty or '-'"},
            }

        if self._is_unsafe_windows_path(raw_path):
            return None, {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": "Windows device paths, reserved names, and alternate data streams are not allowed",
                },
            }

        if require_allowed_dirs and not self._allowed_dirs:
            logger.warning("Blocked file write because WIRESHARK_MCP_ALLOWED_DIRS is not configured")
            return None, {
                "success": False,
                "error": {
                    "type": "PermissionDenied",
                    "message": (
                        "File writes are disabled. Set WIRESHARK_MCP_ALLOWED_DIRS "
                        "to one or more dedicated writable directories."
                    ),
                },
            }

        try:
            path = Path(raw_path).expanduser().resolve()
        except (OSError, RuntimeError):
            return None, {
                "success": False,
                "error": {"type": "InvalidParameter", "message": f"{kind} could not be resolved"},
            }

        if self._allowed_dirs:
            contained = False
            for allowed in self._allowed_dirs:
                allowed_resolved = allowed.resolve()
                if allow_root:
                    if self._is_path_within(path, allowed_resolved):
                        contained = True
                        break
                elif (
                    path != allowed_resolved
                    and self._is_path_within(path, allowed_resolved)
                    and self._is_path_within(path.parent, allowed_resolved)
                ):
                    contained = True
                    break
            if not contained:
                logger.warning("Path sandbox violation (%s): %s", kind, raw_path)
                msg = (
                    "Access denied: output path is outside allowed directories"
                    if require_allowed_dirs
                    else "Access denied: path is outside allowed directories"
                )
                return None, {"success": False, "error": {"type": "PermissionDenied", "message": msg}}

        return path, None

    def _validate_file(self, filepath: str) -> dict[str, Any]:
        """Validate file exists, is readable, and within allowed directories."""
        path, err = self._resolve_sandbox_path(filepath, kind="File path", require_allowed_dirs=False, allow_root=True)
        if err is not None or path is None:
            return err or {"success": False, "error": {"type": "InvalidParameter", "message": "Invalid file path"}}

        if not path.exists():
            return {"success": False, "error": {"type": "FileNotFound", "message": f"File not found: {filepath}"}}

        if not path.is_file():
            return {
                "success": False,
                "error": {"type": "InvalidParameter", "message": f"Path is not a file: {filepath}"},
            }

        return {"success": True}

    @staticmethod
    def _is_path_within(path: Path, parent: Path) -> bool:
        """Check if path is within parent directory (symlink-safe)."""
        try:
            path.resolve().relative_to(parent.resolve())
            return True
        except ValueError:
            return False

    @staticmethod
    def _get_binary_name(command: str) -> str:
        """Extract the executable name from POSIX or Windows-style paths."""
        return command.replace("\\", "/").rsplit("/", 1)[-1].lower()

    def _validate_protocol(self, protocol: str, valid_set: set[str]) -> dict[str, Any]:
        """Validate protocol against whitelist."""
        if protocol.lower() not in valid_set:
            return {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": f"Invalid protocol: {protocol}",
                    "details": f"Valid options: {', '.join(sorted(valid_set))}",
                },
            }
        return {"success": True}

    def _validate_output_dir(self, dirpath: str) -> dict[str, Any]:
        """Validate output directory path is within allowed directories (may equal root)."""
        path, err = self._resolve_sandbox_path(dirpath, kind="Output path", require_allowed_dirs=True, allow_root=True)
        if err is not None or path is None:
            return err or {"success": False, "error": {"type": "InvalidParameter", "message": "Invalid output path"}}

        if path.exists() and not path.is_dir():
            return {
                "success": False,
                "error": {"type": "InvalidParameter", "message": f"Output path is not a directory: {dirpath}"},
            }
        return {"success": True}

    def _validate_output_path(self, filepath: str) -> dict[str, Any]:
        """Validate output file/prefix path is strictly inside an allowed directory and not an existing dir."""
        if filepath and filepath.endswith(("/", "\\")):
            return {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": "Output path must be a file path or filename prefix, not a directory",
                },
            }

        path, err = self._resolve_sandbox_path(
            filepath, kind="Output path", require_allowed_dirs=True, allow_root=False
        )
        if err is not None or path is None:
            return err or {"success": False, "error": {"type": "InvalidParameter", "message": "Invalid output path"}}

        if path.is_dir():
            return {
                "success": False,
                "error": {
                    "type": "InvalidParameter",
                    "message": f"Output path cannot be an existing directory: {filepath}",
                },
            }

        return {"success": True}

    def _create_temporary_output_dir(self, prefix: str) -> dict[str, Any]:
        """Create a private temporary directory inside an explicitly allowed root."""
        if not self._allowed_dirs:
            return {
                "success": False,
                "error": {
                    "type": "PermissionDenied",
                    "message": (
                        "Temporary file writes are disabled. Set WIRESHARK_MCP_ALLOWED_DIRS "
                        "to one or more dedicated writable directories."
                    ),
                },
            }

        for root in self._allowed_dirs:
            try:
                return {"success": True, "path": tempfile.mkdtemp(prefix=prefix, dir=root)}
            except OSError:
                continue
        return {
            "success": False,
            "error": {
                "type": "PermissionDenied",
                "message": "No configured allowed directory is writable",
            },
        }
