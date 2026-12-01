"""Build, look up, and query per-capture DuckDB index files.

An index is a single DuckDB file under the index directory, named by a hash of
the capture's resolved path. It records the capture's size, mtime and SHA-256;
a capture that changed since the build is treated as unindexed, so a stale
index can never answer for new bytes.

Tables in each file:

``packets``  one row per frame, one VARCHAR column per field in
             :data:`~wireshark_mcp.index.schema.INDEX_FIELDS`, holding tshark's
             own text for that field.
``flows``    one row per tcp.stream / udp.stream with endpoints, timing, packet
             and byte totals and TCP flag counts.
``pkt``      a view over ``packets`` adding typed convenience columns.
``index_meta`` key/value build metadata.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import shutil
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .schema import INDEX_FIELDS, SCHEMA_VERSION

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from ..tshark.client import TSharkClient

logger = logging.getLogger("wireshark_mcp")

INDEX_DIR_ENV = "WIRESHARK_MCP_INDEX_DIR"
INDEX_TIMEOUT_ENV = "WIRESHARK_MCP_INDEX_TIMEOUT"
DEFAULT_INDEX_TIMEOUT = 1800
MIN_INDEX_TIMEOUT = 30
MAX_INDEX_TIMEOUT = 7200
MAX_EXPORT_BYTES = 16 * 1024**3
QUERY_MEMORY_LIMIT = "2GB"
QUERY_MAX_TEMP_SIZE = "2GB"
MAX_SQL_STRING_CHARS = 65_536
MAX_SQL_COLLECTION_ITEMS = 1_000

_INVALID_FIELD_RE = re.compile(r"^\s+([A-Za-z0-9_.\-]+)\s*$", re.MULTILINE)
_EXPORT_NAME_RE = re.compile(r"^[A-Za-z0-9_+-][A-Za-z0-9_.+-]{0,127}$")


def resolve_index_dir() -> Path:
    raw = os.environ.get(INDEX_DIR_ENV, "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".wireshark-mcp" / "index"


def resolve_index_timeout() -> int:
    raw = os.environ.get(INDEX_TIMEOUT_ENV, "").strip()
    try:
        value = int(raw) if raw else DEFAULT_INDEX_TIMEOUT
    except ValueError:
        logger.warning("Ignoring non-integer %s=%r", INDEX_TIMEOUT_ENV, raw)
        value = DEFAULT_INDEX_TIMEOUT
    return min(max(value, MIN_INDEX_TIMEOUT), MAX_INDEX_TIMEOUT)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _sandbox_config() -> dict[str, Any]:
    """Read-only, no filesystem or network, no extensions, settings frozen."""
    return {
        "enable_external_access": False,
        "autoload_known_extensions": False,
        "autoinstall_known_extensions": False,
        "allow_community_extensions": False,
        "memory_limit": QUERY_MEMORY_LIMIT,
        "lock_configuration": True,
    }


def _bounded_json_value(value: Any, state: dict[str, bool] | None = None) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        if len(value) > MAX_SQL_STRING_CHARS:
            if state is not None:
                state["clipped"] = True
            return value[:MAX_SQL_STRING_CHARS]
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (list, tuple)):
        items = list(value)
        if len(items) > MAX_SQL_COLLECTION_ITEMS:
            if state is not None:
                state["clipped"] = True
            items = items[:MAX_SQL_COLLECTION_ITEMS]
        return [_bounded_json_value(item, state) for item in items]
    if isinstance(value, dict):
        entries = list(value.items())
        if len(entries) > MAX_SQL_COLLECTION_ITEMS:
            if state is not None:
                state["clipped"] = True
            entries = entries[:MAX_SQL_COLLECTION_ITEMS]
        return {str(key): _bounded_json_value(item, state) for key, item in entries}
    text = str(value)
    if len(text) > MAX_SQL_STRING_CHARS:
        if state is not None:
            state["clipped"] = True
        return text[:MAX_SQL_STRING_CHARS]
    return text


def _replace_with_retry(src: Path, dst: Path, attempts: int = 5) -> None:
    """Replace ``dst`` with ``src``, retrying briefly on transient Windows locks."""
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(0.05 * (attempt + 1))


class _Deadline:
    """Thread-safe interrupt timer for a DuckDB connection."""

    def __init__(self, connection: Any, timeout: float) -> None:
        self._connection = connection
        self._lock = threading.Lock()
        self._closed = False
        self.timed_out = False
        self._timer = threading.Timer(timeout, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _fire(self) -> None:
        with self._lock:
            if self._closed:
                return
            self.timed_out = True
            with contextlib.suppress(Exception):
                self._connection.interrupt()

    def cancel(self) -> None:
        with self._lock:
            self._closed = True
            self._timer.cancel()


@dataclass(frozen=True)
class IndexHandle:
    """A fresh index for one capture."""

    path: Path
    capture: Path
    columns: frozenset[str]
    packets: int
    meta: dict[str, Any]
    label: str = ""


class CaptureIndexError(Exception):
    """Build or query failure carrying an envelope error type."""

    def __init__(self, error_type: str, message: str, details: str | None = None) -> None:
        super().__init__(message)
        self.error_type = error_type
        self.message = message
        self.details = details


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _count_lines(path: Path) -> int:
    lines = 0
    last = b"\n"
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            lines += chunk.count(b"\n")
            last = chunk[-1:]
    return lines + (0 if last == b"\n" else 1)


_PROTO_REV = "list_reverse(string_split(COALESCE(\"frame.protocols\", ''), ':'))"
_IS_ICMP_ERROR = "regexp_matches(COALESCE(\"frame.protocols\", ''), '(^|:)icmpv?6?:.*(^|:)(tcp|udp)($|:)')"
_PREFER_V6_INNER = (
    "(COALESCE(\"ipv6.src\", '') <> '' AND (COALESCE(\"ip.src\", '') = '' OR "
    f"(list_position({_PROTO_REV}, 'ipv6') > 0 AND (list_position({_PROTO_REV}, 'ip') = 0 "
    f"OR list_position({_PROTO_REV}, 'ipv6') < list_position({_PROTO_REV}, 'ip')))))"
)
_PREFER_V6_OUTER = (
    "(COALESCE(\"ipv6.src\", '') <> '' AND (COALESCE(\"ip.src\", '') = '' OR "
    "position('ipv6' in COALESCE(\"frame.protocols\", '')) < position('ip' in COALESCE(\"frame.protocols\", ''))))"
)
_INNER_SRC_SQL = (
    f"CASE WHEN {_IS_ICMP_ERROR} THEN "
    f"(CASE WHEN {_PREFER_V6_OUTER} THEN NULLIF(split_part(\"ipv6.src\", ',', 1), '') ELSE NULLIF(split_part(\"ip.src\", ',', 1), '') END) "
    f"WHEN {_PREFER_V6_INNER} THEN NULLIF(list_last(string_split(COALESCE(\"ipv6.src\", ''), ',')), '') "
    "ELSE NULLIF(list_last(string_split(COALESCE(\"ip.src\", ''), ',')), '') END"
)
_INNER_DST_SQL = (
    f"CASE WHEN {_IS_ICMP_ERROR} THEN "
    f"(CASE WHEN {_PREFER_V6_OUTER} THEN NULLIF(split_part(\"ipv6.dst\", ',', 1), '') ELSE NULLIF(split_part(\"ip.dst\", ',', 1), '') END) "
    f"WHEN {_PREFER_V6_INNER} THEN NULLIF(list_last(string_split(COALESCE(\"ipv6.dst\", ''), ',')), '') "
    "ELSE NULLIF(list_last(string_split(COALESCE(\"ip.dst\", ''), ',')), '') END"
)
_TRANSPORT_SQL = (
    f"CASE WHEN {_IS_ICMP_ERROR} THEN NULL "
    "WHEN COALESCE(\"tcp.stream\", '') <> '' AND COALESCE(\"udp.stream\", '') <> '' THEN "
    f"(CASE WHEN list_position({_PROTO_REV}, 'udp') > 0 AND (list_position({_PROTO_REV}, 'tcp') = 0 "
    f"OR list_position({_PROTO_REV}, 'udp') < list_position({_PROTO_REV}, 'tcp')) THEN 'udp' ELSE 'tcp' END) "
    "WHEN COALESCE(\"tcp.stream\", '') <> '' THEN 'tcp' "
    "WHEN COALESCE(\"udp.stream\", '') <> '' THEN 'udp' END"
)

_FLOWS_SQL = f"""
CREATE TABLE flows AS
WITH classified AS (
    SELECT
        TRY_CAST("frame.number" AS BIGINT) AS frame,
        TRY_CAST("frame.time_epoch" AS DOUBLE) AS epoch,
        TRY_CAST("frame.len" AS BIGINT) AS len,
        {_IS_ICMP_ERROR} AS is_icmp_error,
        {_INNER_SRC_SQL} AS src,
        {_INNER_DST_SQL} AS dst,
        {_TRANSPORT_SQL} AS transport,
        "tcp.stream" AS tcp_stream,
        "udp.stream" AS udp_stream,
        "tcp.srcport" AS tcp_sport,
        "udp.srcport" AS udp_sport,
        "tcp.dstport" AS tcp_dport,
        "udp.dstport" AS udp_dport,
        "tcp.len" AS tcp_len_raw,
        "tcp.flags.syn" AS syn_raw,
        "tcp.flags.ack" AS ack_raw,
        "tcp.flags.reset" AS rst_raw,
        "tcp.flags.fin" AS fin_raw
    FROM packets
),
base AS (
    SELECT
        frame,
        epoch,
        len,
        src,
        dst,
        transport,
        TRY_CAST(list_last(string_split(COALESCE(CASE WHEN transport = 'tcp' THEN tcp_stream ELSE udp_stream END, ''), ',')) AS BIGINT) AS stream,
        TRY_CAST(list_last(string_split(COALESCE(CASE WHEN transport = 'tcp' THEN tcp_sport ELSE udp_sport END, ''), ',')) AS INTEGER) AS sport,
        TRY_CAST(list_last(string_split(COALESCE(CASE WHEN transport = 'tcp' THEN tcp_dport ELSE udp_dport END, ''), ',')) AS INTEGER) AS dport,
        CASE WHEN transport = 'tcp' THEN TRY_CAST(list_last(string_split(COALESCE(tcp_len_raw, ''), ',')) AS BIGINT) END AS tcp_len,
        CASE WHEN transport = 'tcp' THEN list_last(string_split(COALESCE(syn_raw, ''), ',')) IN ('1', 'True') ELSE FALSE END AS syn,
        CASE WHEN transport = 'tcp' THEN list_last(string_split(COALESCE(ack_raw, ''), ',')) IN ('1', 'True') ELSE FALSE END AS ack,
        CASE WHEN transport = 'tcp' THEN list_last(string_split(COALESCE(rst_raw, ''), ',')) IN ('1', 'True') ELSE FALSE END AS rst,
        CASE WHEN transport = 'tcp' THEN list_last(string_split(COALESCE(fin_raw, ''), ',')) IN ('1', 'True') ELSE FALSE END AS fin
    FROM classified
    WHERE NOT is_icmp_error AND transport IS NOT NULL
)
SELECT
    transport,
    stream,
    arg_min(src, frame) AS src,
    arg_min(sport, frame) AS sport,
    arg_min(dst, frame) AS dst,
    arg_min(dport, frame) AS dport,
    min(frame) AS first_frame,
    max(frame) AS last_frame,
    min(epoch) AS start_epoch,
    max(epoch) AS end_epoch,
    max(epoch) - min(epoch) AS duration,
    count(*) AS packets,
    sum(len) AS bytes,
    sum(tcp_len) AS payload_bytes,
    count(*) FILTER (WHERE syn AND NOT ack) AS syn,
    count(*) FILTER (WHERE syn AND ack) AS syn_ack,
    count(*) FILTER (WHERE rst) AS rst,
    count(*) FILTER (WHERE fin) AS fin
FROM base
WHERE stream IS NOT NULL
GROUP BY transport, stream
"""  # nosec B608

_PKT_TYPED_COLUMNS = f"""
    TRY_CAST("frame.number" AS BIGINT) AS frame,
    TRY_CAST("frame.time_epoch" AS DOUBLE) AS epoch,
    TRY_CAST("frame.time_relative" AS DOUBLE) AS rel,
    TRY_CAST("frame.len" AS INTEGER) AS len,
    {_INNER_SRC_SQL} AS src,
    {_INNER_DST_SQL} AS dst,
    {_TRANSPORT_SQL} AS transport,
    TRY_CAST(list_last(string_split(COALESCE(CASE WHEN ({_TRANSPORT_SQL}) = 'tcp' THEN "tcp.stream" WHEN ({_TRANSPORT_SQL}) = 'udp' THEN "udp.stream" END, ''), ',')) AS BIGINT) AS stream,
    TRY_CAST(list_last(string_split(COALESCE(CASE WHEN ({_TRANSPORT_SQL}) = 'tcp' THEN "tcp.srcport" WHEN ({_TRANSPORT_SQL}) = 'udp' THEN "udp.srcport" END, ''), ',')) AS INTEGER) AS sport,
    TRY_CAST(list_last(string_split(COALESCE(CASE WHEN ({_TRANSPORT_SQL}) = 'tcp' THEN "tcp.dstport" WHEN ({_TRANSPORT_SQL}) = 'udp' THEN "udp.dstport" END, ''), ',')) AS INTEGER) AS dport,
"""

# Stored in every index file (schema version 2).
_PKT_VIEW_SQL = f"CREATE VIEW pkt AS SELECT {_PKT_TYPED_COLUMNS} * FROM packets"  # nosec B608

# The query-time view over the stacked captures puts capture_id first.
_PKT_TEMP_VIEW_SQL = (
    f"CREATE TEMP VIEW pkt AS SELECT capture_id, {_PKT_TYPED_COLUMNS} * EXCLUDE (capture_id) FROM packets"  # nosec B608
)


def _unquote_sql(field: str) -> str:
    quoted = _quote_ident(field)
    return (
        f"CASE WHEN {quoted} IS NULL THEN NULL "
        f"WHEN len({quoted}) >= 2 AND left({quoted}, 1) = '\"' AND right({quoted}, 1) = '\"' "
        f"THEN replace(substr({quoted}, 2, len({quoted}) - 2), '\"\"', '\"') "
        f"ELSE {quoted} END AS {quoted}"
    )


def _load_index(tsv: Path, db_path: Path, fields: list[str], meta: dict[str, Any]) -> dict[str, Any]:
    import duckdb

    exported_rows = max(_count_lines(tsv) - 1, 0)
    # Column names come from INDEX_FIELDS and are quoted as SQL string literals.
    columns = "{" + ", ".join("'" + field.replace("'", "''") + "': 'VARCHAR'" for field in fields) + "}"
    read_options = (
        "delim = '\t', header = true, quote = '', escape = '', auto_detect = false, "
        "null_padding = false, ignore_errors = true, max_line_size = 16777216"
    )
    unquoted_cols = ", ".join(_unquote_sql(field) for field in fields)
    frame_expr = (
        'CASE WHEN "frame.number" IS NULL THEN NULL '
        'WHEN len("frame.number") >= 2 AND left("frame.number", 1) = \'"\' AND right("frame.number", 1) = \'"\' '
        'THEN replace(substr("frame.number", 2, len("frame.number") - 2), \'""\', \'"\') '
        'ELSE "frame.number" END'
    )
    load_sql = (
        f"CREATE TABLE packets AS SELECT {unquoted_cols} FROM read_csv(?, {read_options}, columns = {columns}) "  # nosec B608
        f"WHERE TRY_CAST({frame_expr} AS UBIGINT) IS NOT NULL"
    )
    try:
        connection = duckdb.connect(str(db_path))
    except duckdb.Error as exc:
        raise CaptureIndexError("ExecutionError", "Failed to create capture index", str(exc)) from exc
    try:
        connection.execute(load_sql, [str(tsv)])
        row = connection.execute("SELECT count(*) FROM packets").fetchone()
        packets = int(row[0]) if row else 0
        connection.execute(_FLOWS_SQL)
        connection.execute(_PKT_VIEW_SQL)
        row = connection.execute("SELECT count(*) FROM flows").fetchone()
        flows = int(row[0]) if row else 0
        protocols = sorted(
            str(token)
            for (token,) in connection.execute(
                "SELECT DISTINCT unnest(string_split(COALESCE(\"frame.protocols\", ''), ':')) FROM packets"
            ).fetchall()
            if token
        )
        str_fields = [
            field for field in fields if INDEX_FIELDS.get(field, "string") == "string" and field != "frame.protocols"
        ]
        ambiguous_fields: list[str] = []
        if str_fields and packets > 0:
            checks = ", ".join(
                f"bool_or(contains({_quote_ident(f)}, ',') OR contains({_quote_ident(f)}, '\\'))" for f in str_fields
            )
            flags = connection.execute(f"SELECT {checks} FROM packets").fetchone()  # nosec B608
            if flags:
                ambiguous_fields = [f for f, flag in zip(str_fields, flags, strict=True) if flag]
        meta = {
            **meta,
            "packets": packets,
            "flows": flows,
            "protocols": protocols,
            "ambiguous_filter_fields": ambiguous_fields,
            "rejected_rows": max(exported_rows - packets, 0),
        }
        connection.execute("CREATE TABLE index_meta (key VARCHAR PRIMARY KEY, value VARCHAR)")
        connection.executemany(
            "INSERT INTO index_meta VALUES (?, ?)", [(key, json.dumps(value)) for key, value in meta.items()]
        )
        connection.execute("CHECKPOINT")
    except duckdb.Error as exc:
        raise CaptureIndexError("ExecutionError", "Failed to load capture index", str(exc)) from exc
    finally:
        connection.close()
    return meta


class CaptureIndexStore:
    """Owns the index directory and every DuckDB connection the server opens."""

    def __init__(self, client: TSharkClient, index_dir: Path | None = None, build_timeout: int | None = None) -> None:
        self._client = client
        self._index_dir = index_dir or resolve_index_dir()
        self._build_timeout = build_timeout or resolve_index_timeout()
        self._locks: dict[Path, asyncio.Lock] = {}
        self._file_lock = threading.Lock()
        self._version: str | None = None
        self._spill_dirs: dict[int, Path] = {}

    @property
    def index_dir(self) -> Path:
        return self._index_dir

    def index_path(self, capture: Path) -> Path:
        digest = hashlib.sha256(str(capture).encode("utf-8", "surrogateescape")).hexdigest()[:24]
        return self._index_dir / f"{digest}.duckdb"

    # ── lookup ───────────────────────────────────────────────────────────
    def _read_meta(self, path: Path) -> dict[str, Any] | None:
        import duckdb

        try:
            connection = duckdb.connect(str(path), read_only=True, config=_sandbox_config())
        except Exception as exc:
            logger.warning("Ignoring unreadable capture index %s: %s", path, exc)
            return None
        try:
            rows = connection.execute("SELECT key, value FROM index_meta").fetchall()
        except Exception as exc:
            logger.warning("Ignoring capture index without metadata %s: %s", path, exc)
            return None
        finally:
            connection.close()
        return {key: json.loads(value) for key, value in rows}

    def describe(self, pcap_file: str) -> tuple[Path, dict[str, Any] | None, str]:
        """Return (capture path, metadata or None, state) without validating access."""
        capture = Path(pcap_file).expanduser().resolve()
        path = self.index_path(capture)
        if not path.exists():
            return capture, None, "missing"
        meta = self._read_meta(path)
        if meta is None:
            return capture, None, "unreadable"
        if meta.get("schema_version") != SCHEMA_VERSION:
            return capture, meta, "outdated_schema"
        try:
            stat = capture.stat()
        except OSError:
            return capture, meta, "capture_missing"
        if meta.get("capture_size") != stat.st_size or meta.get("capture_mtime_ns") != stat.st_mtime_ns:
            return capture, meta, "stale"
        return capture, meta, "fresh"

    def lookup(self, pcap_file: str) -> IndexHandle | None:
        """Return the fresh index for ``pcap_file``, or None."""
        from . import duckdb_available

        if not duckdb_available():
            return None
        capture, meta, state = self.describe(pcap_file)
        if state != "fresh" or meta is None:
            return None
        return IndexHandle(
            path=self.index_path(capture),
            capture=capture,
            columns=frozenset(meta.get("fields", [])),
            packets=int(meta.get("packets", 0)),
            meta=meta,
            label=capture.name,
        )

    # ── build ────────────────────────────────────────────────────────────
    async def build(self, pcap_file: str, *, force: bool = False) -> tuple[dict[str, Any], bool]:
        """Build the index, or reuse a fresh one unless ``force``. Returns (metadata, reused)."""
        validation = self._client._validate_file(pcap_file)
        if not validation["success"]:
            error = validation.get("error") or {}
            raise CaptureIndexError(error.get("type", "InvalidParameter"), error.get("message", "Invalid capture"))

        capture = Path(pcap_file).expanduser().resolve()
        lock = self._locks.setdefault(capture, asyncio.Lock())
        async with lock:
            if not force:
                _, meta, state = self.describe(pcap_file)
                if state == "fresh" and meta is not None:
                    return meta, True
            return await self._build_locked(capture), False

    async def _build_locked(self, capture: Path) -> dict[str, Any]:
        self._index_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        work = self._index_dir / f".build-{uuid.uuid4().hex}"
        work.mkdir(mode=0o700)
        started = time.monotonic()
        try:
            stat_before = capture.stat()
            sha_task = asyncio.create_task(asyncio.to_thread(_sha256, capture))
            tsv = work / "packets.tsv"
            fields = list(INDEX_FIELDS)
            dropped: list[str] = []
            for _attempt in range(3):
                exported = await self._client.export_fields_to_file(
                    str(capture), fields, tsv, timeout=self._build_timeout, max_bytes=MAX_EXPORT_BYTES
                )
                if exported.get("success"):
                    break
                error = exported.get("error") or {}
                details = str(error.get("details") or "")
                invalid = set(_INVALID_FIELD_RE.findall(details)) & set(fields) if "aren't valid" in details else set()
                if not invalid:
                    sha_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await sha_task
                    raise CaptureIndexError(
                        error.get("type", "ExecutionError"), error.get("message", "tshark export failed"), details
                    )
                # Older tshark builds lack some fields (ja4, newer names); index without them.
                dropped.extend(sorted(invalid))
                fields = [field for field in fields if field not in invalid]
            else:
                raise CaptureIndexError("ExecutionError", "tshark rejected the index field list")
            export_seconds = time.monotonic() - started
            sha256 = await sha_task
            stat_after = capture.stat()
            if (stat_before.st_size, stat_before.st_mtime_ns) != (stat_after.st_size, stat_after.st_mtime_ns):
                raise CaptureIndexError(
                    "ExecutionError", "Capture changed while it was being indexed; rebuild the index"
                )

            export_stderr = str(exported.get("stderr") or "")
            capture_truncated = bool(exported.get("short_read"))
            meta: dict[str, Any] = {
                "schema_version": SCHEMA_VERSION,
                "capture_path": str(capture),
                "capture_size": stat_after.st_size,
                "capture_mtime_ns": stat_after.st_mtime_ns,
                "capture_sha256": sha256,
                "fields": fields,
                "fields_unavailable": dropped,
                "capture_truncated": capture_truncated,
                **({"export_stderr": export_stderr} if capture_truncated else {}),
                "tshark": await self._tshark_version(),
                "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "export_seconds": round(export_seconds, 3),
            }
            temp_db = work / "index.duckdb"
            load_started = time.monotonic()
            meta = await asyncio.to_thread(_load_index, tsv, temp_db, fields, meta)
            load_seconds = round(time.monotonic() - load_started, 3)
            meta["load_seconds"] = load_seconds
            final = self.index_path(capture)
            with self._file_lock:
                _replace_with_retry(temp_db, final)
            meta["index_bytes"] = final.stat().st_size
            return meta
        finally:
            shutil.rmtree(work, ignore_errors=True)

    async def tshark_version(self) -> str:
        """The running tshark's version line, read once per store."""
        if self._version is None:
            self._version = await self._tshark_version()
        return self._version

    async def _tshark_version(self) -> str:
        raw = await self._client._run_command([self._client.tshark_path, "--version"], limit_lines=1)
        ok, output = self._client._unwrap(raw)
        return output.strip().splitlines()[0] if ok and output.strip() else "unknown"

    def drop(self, pcap_file: str) -> bool:
        path = self.index_path(Path(pcap_file).expanduser().resolve())
        with self._file_lock:
            if not path.exists():
                return False
            path.unlink(missing_ok=True)
            return True

    # ── queries ──────────────────────────────────────────────────────────
    def _connect(self, handles: Sequence[IndexHandle], *, sandbox: bool = True, ordered: bool = True) -> Any:
        """One sandboxed connection with ``packets``/``pkt``/``flows``/``captures`` over every handle.

        Each index file is attached read-only, the views are stacked with a
        ``capture_id`` column, and only then is external access switched off and
        the configuration locked, so a query cannot attach or read anything else.
        """
        import duckdb

        config = _sandbox_config()
        config.pop("enable_external_access")
        config.pop("lock_configuration")
        connection = duckdb.connect(":memory:", config=config)
        # Large captures spill past the memory limit into a private directory, removed on close.
        spill = self._index_dir / ".spill" / uuid.uuid4().hex
        spill.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._spill_dirs[id(connection)] = spill
        try:
            connection.execute(f"SET temp_directory = {_sql_string(str(spill))}")
            connection.execute(f"SET max_temp_directory_size = {_sql_string(QUERY_MAX_TEMP_SIZE)}")
            if not ordered:
                connection.execute("SET preserve_insertion_order = false")
            packets, flows, captures = [], [], []
            for position, handle in enumerate(handles):
                alias = f"c{position}"
                connection.execute(f"ATTACH {_sql_string(str(handle.path))} AS {alias} (READ_ONLY)")
                label = _sql_string(handle.label)
                packets.append(f"SELECT {label} AS capture_id, * FROM {alias}.packets")  # nosec B608
                flows.append(f"SELECT {label} AS capture_id, * FROM {alias}.flows")  # nosec B608
                captures.append((handle.label, str(handle.capture), handle.meta.get("capture_sha256"), handle.packets))
            connection.execute("CREATE TEMP VIEW packets AS " + " UNION ALL BY NAME ".join(packets))
            connection.execute("CREATE TEMP VIEW flows AS " + " UNION ALL BY NAME ".join(flows))
            connection.execute(_PKT_TEMP_VIEW_SQL)
            connection.execute(
                "CREATE TEMP TABLE captures (capture_id VARCHAR, capture_path VARCHAR, capture_sha256 VARCHAR, "
                "packets BIGINT)"
            )
            connection.executemany("INSERT INTO captures VALUES (?, ?, ?, ?)", captures)
            if sandbox:
                connection.execute("SET enable_external_access = false")
                connection.execute("SET lock_configuration = true")
        except Exception:
            self._close(connection)
            raise
        return connection

    def _close(self, connection: Any) -> None:
        connection.close()
        spill = self._spill_dirs.pop(id(connection), None)
        if spill is not None:
            shutil.rmtree(spill, ignore_errors=True)

    @staticmethod
    def _with_deadline(connection: Any, timeout: float) -> _Deadline:
        return _Deadline(connection, timeout)

    def fetch(
        self, handles: Sequence[IndexHandle], sql: str, params: list[Any] | None = None, *, timeout: float
    ) -> list[tuple[Any, ...]]:
        """Run server-built SQL over ``handles`` and return every row."""
        import duckdb

        connection: Any = None
        deadline: _Deadline | None = None
        try:
            connection = self._connect(handles, ordered=False)
            deadline = self._with_deadline(connection, timeout)
            return list(connection.execute(sql, params or []).fetchall())
        except duckdb.Error as exc:
            if (deadline is not None and deadline.timed_out) or "interrupt" in str(exc).lower():
                raise CaptureIndexError("TimeoutError", f"Index query timed out after {timeout} seconds") from exc
            raise CaptureIndexError("QueryError", "Index query failed", str(exc)) from exc
        finally:
            if deadline is not None:
                deadline.cancel()
            if connection is not None:
                self._close(connection)

    def export_parquet(
        self, handles: Sequence[IndexHandle], where_sql: str, params: list[Any], name: str, *, timeout: float
    ) -> dict[str, Any]:
        """Write ``pkt``, ``flows`` and ``captures`` as Parquet under ``<index dir>/exports/<name>``.

        Only server-built SQL runs here: this connection keeps file access so
        COPY can write, which is why it never sees caller SQL.
        """
        import duckdb

        if not _EXPORT_NAME_RE.fullmatch(name) or name in {".", ".."}:
            raise CaptureIndexError("InvalidParameter", f"Invalid export name: {name!r}")
        exports = self._index_dir / "exports"
        exports.mkdir(parents=True, exist_ok=True, mode=0o700)
        exports_resolved = exports.resolve()
        final = exports / name
        if final.resolve().parent != exports_resolved:
            raise CaptureIndexError("InvalidParameter", "Export path must stay inside the exports directory")
        work = exports / f".{name}-{uuid.uuid4().hex}"
        work.mkdir(mode=0o700)
        connection: Any = None
        deadline: _Deadline | None = None
        try:
            connection = self._connect(handles, sandbox=False)
            deadline = self._with_deadline(connection, timeout)
            selected = f"SELECT * FROM pkt WHERE {where_sql}"  # nosec B608
            # Insertion order is preserved, so packets come out by capture, then frame, without a sort.
            statements = {
                "packets": (selected, params),
                "flows": (
                    "SELECT f.* FROM flows f SEMI JOIN (SELECT DISTINCT capture_id, transport, stream "  # nosec B608
                    f"FROM ({selected})) s ON f.capture_id = s.capture_id AND f.transport = s.transport "
                    "AND f.stream = s.stream ORDER BY f.capture_id, f.transport, f.stream",
                    params,
                ),
                "captures": ("SELECT * FROM captures ORDER BY capture_id", []),
            }
            files: dict[str, Any] = {}
            for table, (select, arguments) in statements.items():
                target = work / f"{table}.parquet"
                written = connection.execute(
                    f"COPY ({select}) TO {_sql_string(str(target))} (FORMAT parquet, COMPRESSION zstd)", arguments
                ).fetchone()
                files[table] = {
                    "path": str(final / target.name),
                    "rows": int(written[0]) if written else 0,
                    "bytes": target.stat().st_size,
                }
            if deadline is not None:
                deadline.cancel()
                deadline = None
            self._close(connection)
            connection = None
            with self._file_lock:
                if final.is_symlink():
                    final.unlink()
                elif final.exists():
                    shutil.rmtree(final)
                _replace_with_retry(work, final)
            return {"directory": str(final), "files": files}
        except duckdb.Error as exc:
            if (deadline is not None and deadline.timed_out) or "interrupt" in str(exc).lower():
                raise CaptureIndexError("TimeoutError", f"Parquet export timed out after {timeout} seconds") from exc
            raise CaptureIndexError("QueryError", "Parquet export failed", str(exc)) from exc
        finally:
            if deadline is not None:
                deadline.cancel()
            if connection is not None:
                self._close(connection)
            shutil.rmtree(work, ignore_errors=True)

    def stream_rows(
        self,
        handle: IndexHandle,
        fields: list[str],
        where_sql: str,
        params: list[Any],
        consumer: Callable[[list[str]], None],
        *,
        max_rows: int,
        timeout: float,
    ) -> dict[str, Any]:
        """Feed matching rows (tshark text, '' for absent) to ``consumer`` in capture order."""
        import duckdb

        select = ", ".join(f"COALESCE({_quote_ident(field)}, '')" for field in fields)
        # Identifiers are quoted and where_sql comes from filter_sql with bound params.
        sql = f"SELECT {select} FROM packets WHERE {where_sql}"  # nosec B608
        connection: Any = None
        deadline: _Deadline | None = None
        rows = 0
        try:
            connection = self._connect([handle])
            deadline = self._with_deadline(connection, timeout)
            cursor = connection.execute(sql, params)
            while batch := cursor.fetchmany(8192):
                for row in batch:
                    if rows >= max_rows:
                        return {
                            "success": False,
                            "rows": rows,
                            "error": {
                                "type": "LimitExceeded",
                                "message": f"Matching packet rows exceed the {max_rows} row limit",
                            },
                        }
                    consumer(list(row))
                    rows += 1
        except duckdb.Error as exc:
            if (deadline is not None and deadline.timed_out) or "interrupt" in str(exc).lower():
                return {
                    "success": False,
                    "rows": rows,
                    "error": {"type": "TimeoutError", "message": f"Index query timed out after {timeout} seconds"},
                }
            raise CaptureIndexError("QueryError", "Index query failed", str(exc)) from exc
        finally:
            if deadline is not None:
                deadline.cancel()
            if connection is not None:
                self._close(connection)
        return {"success": True, "rows": rows}

    def run_sql(self, handles: Sequence[IndexHandle], sql: str, *, max_rows: int, timeout: float) -> dict[str, Any]:
        """Run one read-only SELECT inside the sandbox."""
        import duckdb

        connection: Any = None
        deadline: _Deadline | None = None
        try:
            try:
                connection = self._connect(handles)
            except duckdb.Error as exc:
                raise CaptureIndexError("QueryError", "Index query failed", str(exc)) from exc
            try:
                statements = connection.extract_statements(sql)
            except duckdb.Error as exc:
                raise CaptureIndexError("InvalidParameter", "SQL could not be parsed", str(exc)) from exc
            if len(statements) != 1:
                raise CaptureIndexError("InvalidParameter", "Provide exactly one SQL statement")
            if statements[0].type != duckdb.StatementType.SELECT:
                raise CaptureIndexError("InvalidParameter", "Only SELECT queries are allowed against the capture index")
            deadline = self._with_deadline(connection, timeout)
            started = time.monotonic()
            try:
                cursor = connection.execute(sql)
                columns = [column[0] for column in cursor.description or []]
                fetched = cursor.fetchmany(max_rows + 1)
            except duckdb.Error as exc:
                if deadline.timed_out or "interrupt" in str(exc).lower():
                    raise CaptureIndexError("TimeoutError", f"Index query timed out after {timeout} seconds") from exc
                raise CaptureIndexError("QueryError", "SQL query failed", str(exc)) from exc
            clip_state = {"clipped": False}
            bounded_rows = [[_bounded_json_value(value, clip_state) for value in row] for row in fetched[:max_rows]]
            return {
                "columns": columns,
                "rows": bounded_rows,
                "row_count": min(len(fetched), max_rows),
                "truncated": (len(fetched) > max_rows) or clip_state["clipped"],
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            }
        finally:
            if deadline is not None:
                deadline.cancel()
            if connection is not None:
                self._close(connection)
