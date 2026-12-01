#!/usr/bin/env python3
"""Bound offline TShark console output and retain an auditable execution record."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import BinaryIO

# Acquisition, extra file outputs and executable extensions need separate supervision.
SEPARATE_WORKFLOW = {
    "-r",
    "-w",
    "-i",
    "-f",
    "-a",
    "-b",
    "-I",
    "-A",
    "-U",
    "-W",
    "-H",
    "-X",
    "-G",
    "-h",
    "-v",
    "-D",
    "-L",
}
LONG_SEPARATE = {
    "--read-file",
    "--write-file",
    "--interface",
    "--autostop",
    "--ring-buffer",
    "--capture-comment",
    "--export-objects",
    "--export-tls-session-keys",
    "--log-file",
    "--monitor-mode",
    "--help",
    "--version",
    "--list-interfaces",
    "--list-data-link-types",
    "--list-time-stamp-types",
}
_SEPARATE_SHORT = {flag[1:] for flag in SEPARATE_WORKFLOW}
_SHORT_TAKES_ARG = set("YRdTetEojuNzKcCMFBs")
_LONG_TAKES_ARG = {
    "--read-filter",
    "--display-filter",
    "--decode-as",
    "--fields",
    "--format",
    "--export-type",
    "--option",
    "--statistic",
    "--temp-dir",
    "--timestamp-format",
    "--hexdump",
    "--color",
    "--enable-protocol",
    "--disable-protocol",
    "--disable-heuristic",
    "--enable-heuristic",
    "--only-protocols",
    "--capture-packet-count",
}
_BLOCKED_PREF_MODULES = frozenset({"uat", "gui", "capture", "console", "extcap", "nameres", "statistics"})
_BLOCKED_PREF_SUFFIXES = (
    ".file",
    "_file",
    "logfile",
    "filename",
    ".dir",
    "_dir",
    ".dirs",
    "_dirs",
    ".path",
    "_path",
    ".paths",
    "_paths",
    "networkpath",
    "configpath",
    ".folder",
    "_folder",
    "dirname",
    "pathname",
    ".binary",
    "_binary",
    ".config",
    "_config",
    ".profile",
    "_profile",
    ".script",
    "_script",
    "command",
    "_cmd",
    ".cmd",
    "database",
    "_db",
    ".db",
    "plugin",
    "keylog",
    "exec",
    "executable",
)
_PREF_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")


def _validate_pref_arg(pref: str) -> None:
    if not pref or any(ch in pref for ch in ("\x00", "\r", "\n")):
        raise ValueError("invalid -o preference")
    key, sep, _val = pref.partition(":")
    key_lower = key.lower()
    if (
        not sep
        or not key
        or key != key.strip()
        or key_lower == "uat"
        or key_lower.startswith("uat.")
        or not _PREF_KEY_RE.fullmatch(key)
        or key_lower.split(".", 1)[0] in _BLOCKED_PREF_MODULES
        or key_lower.endswith(_BLOCKED_PREF_SUFFIXES)
    ):
        raise ValueError(f"{pref}: disallowed preference; use the separately supervised workflow")


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _inspect_tail_args(args: list[str]) -> bool:
    """Validate offline tail arguments and return whether packet count was capped via ``-c``."""
    capped_input = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            break
        if arg.startswith("--") and len(arg) > 2:
            opt, has_eq, val = arg.partition("=")
            if opt != "--read-filter" and any(long_opt.startswith(opt) for long_opt in LONG_SEPARATE):
                raise ValueError(f"{arg}: use the separately supervised capture/export/extension workflow")
            if opt.startswith("--hexd") and (
                (has_eq and val == "help") or (not has_eq and args[i + 1 : i + 2] == ["help"])
            ):
                raise ValueError("use discovery directly; help output is not a completed offline scan")
            if "--option".startswith(opt):
                pref = val if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                _validate_pref_arg(pref)
                if not has_eq and i + 1 < len(args):
                    i += 1
            elif opt == "--capture-packet-count":
                capped_input = True
                if not has_eq and i + 1 < len(args):
                    i += 1
            elif not has_eq and any(long_opt.startswith(opt) for long_opt in _LONG_TAKES_ARG) and i + 1 < len(args):
                i += 1
            i += 1
            continue

        if arg.startswith("-") and len(arg) > 1:
            body = arg[1:]
            for pos, ch in enumerate(body):
                if ch in _SEPARATE_SHORT:
                    raise ValueError(f"{arg}: use the separately supervised capture/export/extension workflow")
                if ch == "c":
                    capped_input = True
                    if pos + 1 == len(body) and i + 1 < len(args):
                        i += 1
                    break
                if ch == "o":
                    pref = body[pos + 1 :] if pos + 1 < len(body) else (args[i + 1] if i + 1 < len(args) else "")
                    _validate_pref_arg(pref)
                    if pos + 1 == len(body) and i + 1 < len(args):
                        i += 1
                    break
                if ch in _SHORT_TAKES_ARG:
                    if pos + 1 == len(body) and i + 1 < len(args):
                        i += 1
                    break
        i += 1
    return capped_input


def validate_args(args: list[str]) -> None:
    _inspect_tail_args(args)


def _subprocess_kwargs() -> dict[str, int]:
    if sys.platform == "win32":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if flags:
            return {"creationflags": flags}
    return {}


def run_bounded(argv: list[str], stdout: BinaryIO, stderr: BinaryIO, *, timeout: float, budget: int) -> dict:
    """Drain both pipes without retaining output in memory; stop/reap on limit."""
    if not math.isfinite(timeout) or timeout <= 0 or budget <= 0:
        raise ValueError("timeout and budget must be finite and positive")
    start = time.monotonic()
    used = 0
    overflow = threading.Event()
    io_failed = threading.Event()
    lock = threading.Lock()
    process = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **_subprocess_kwargs()
    )

    def drain(source: BinaryIO, target: BinaryIO) -> None:
        nonlocal used
        try:
            while block := source.read(65536):
                with lock:
                    available = max(0, budget - used)
                    retained = block[:available]
                    used += len(retained)
                    if len(retained) < len(block):
                        overflow.set()
                if retained:
                    target.write(retained)
        except OSError:
            io_failed.set()
        finally:
            source.close()

    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=drain, args=(process.stdout, stdout), daemon=True),
        threading.Thread(target=drain, args=(process.stderr, stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()
    status = "completed"
    try:
        while process.poll() is None:
            if overflow.is_set() or io_failed.is_set() or time.monotonic() - start >= timeout:
                if io_failed.is_set():
                    status = "error"
                elif overflow.is_set():
                    status = "output_limit"
                else:
                    status = "timeout"
                process.kill()
                break
            time.sleep(0.01)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        for reader in readers:
            reader.join()
    if io_failed.is_set():
        status = "error"
    elif status == "timeout":
        pass
    elif overflow.is_set():
        status = "output_limit"
    elif process.returncode != 0:
        status = "error"
    return {
        "status": status,
        "returncode": process.returncode,
        "output_bytes": used,
        "elapsed_ms": round((time.monotonic() - start) * 1000, 2),
    }


def prepare(input_path: Path, output_dir: Path, *, timeout: float, budget: int, tail: list[str]) -> dict:
    """Validate one offline run and create its exclusive output directory; return the input identity."""
    validate_args(tail)
    if not math.isfinite(timeout) or timeout <= 0 or budget <= 0:
        raise ValueError("timeout and output budget must be finite and positive")
    capture = input_path.resolve(strict=True)
    if not capture.is_file():
        raise ValueError("input must be a regular capture file")
    identity = {"path": str(capture), "sha256": digest(capture), "size": capture.stat().st_size}
    output_dir.mkdir(parents=True, exist_ok=False)
    return identity


def execute(identity: dict, output_dir: Path, *, tshark: str, timeout: float, budget: int, tail: list[str]) -> dict:
    """Run one prepared offline query and write its execution record."""
    capture = Path(identity["path"])
    command = [tshark, "-n", "-r", str(capture), *tail]
    with (output_dir / "stdout.bin").open("xb") as out, (output_dir / "stderr.bin").open("xb") as err:
        try:
            execution = run_bounded(command, out, err, timeout=timeout, budget=budget)
        except OSError as exc:
            execution = {"status": "error", "returncode": None, "error": str(exc)}
    try:
        changed = digest(capture) != identity["sha256"]
    except OSError:
        changed = True
    capped_input = _inspect_tail_args(tail)
    complete = execution["status"] == "completed" and not changed and not capped_input
    record = {
        "schema_version": 1,
        "input": identity,
        "input_changed": changed,
        "argv": command,
        "execution": execution,
        "coverage": {"status": "complete" if complete else "partial"},
        "artifacts": {
            name: {"path": str((output_dir / name).resolve()), "sha256": digest(output_dir / name)}
            for name in ("stdout.bin", "stderr.bin")
        },
    }
    (output_dir / "execution.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return record


def exit_code(record: dict) -> int:
    if record["input_changed"]:
        return 1
    return {"completed": 0, "timeout": 124, "output_limit": 125}.get(record["execution"]["status"], 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True, help="new directory, never overwritten")
    parser.add_argument("--tshark", default="tshark")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--max-output-bytes", type=int, default=1048576)
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    tail = args.args[1:] if args.args[:1] == ["--"] else args.args
    limits = {"timeout": args.timeout, "budget": args.max_output_bytes, "tail": tail}
    try:
        identity = prepare(args.input, args.output_dir, **limits)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    record = execute(identity, args.output_dir, tshark=args.tshark, **limits)
    print(
        json.dumps(
            {
                "status": record["execution"]["status"],
                "coverage": record["coverage"]["status"],
                "record": str((args.output_dir / "execution.json").resolve()),
            }
        )
    )
    return exit_code(record)


if __name__ == "__main__":
    raise SystemExit(main())
