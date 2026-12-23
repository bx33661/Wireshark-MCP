"""An MCPServer subclass that keeps the advertised tool surface small and stable.

Every request a client sends carries the full ``tools/list`` payload in its
prompt prefix, and every tool result stays in the conversation prefix for the
rest of the session. Two things therefore matter more than they look:

* **Prefix size.** MCPServer derives an ``outputSchema`` from each tool's ``-> str``
  annotation. For this server that schema is always ``{"result": {"type":
  "string"}}`` — it tells a model nothing, and because declaring it obliges the
  server to also emit ``structuredContent``, every result is sent *twice*.
  Pydantic also stamps a ``title`` onto the schema and onto every property
  (``"title": "Pcap File"`` beside ``pcap_file``). Dropping both roughly halves
  the payload.
* **Prefix stability.** A tool list that changes between restarts invalidates
  the client's cached prefix. Registration order is therefore fixed (see
  ``ToolRegistry.register``) and nothing here may introduce ordering that
  depends on set iteration, dict insertion, or ``PYTHONHASHSEED``.

Both fixes are applied at single choke points so they cannot drift as tools are
added: ``add_tool`` for the schema, ``call_tool`` for the result ceiling.
"""

from __future__ import annotations

import json
import logging
import os
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, InputRequiredResult, TextContent

from .tool_annotations import annotations_for
from .tools.envelope import error_response
from .tools.formatting import format_leading_lines, smart_truncate, split_paginated_body

if TYPE_CHECKING:
    from collections.abc import Callable

    from mcp.server.mcpserver.context import Context
    from mcp.types import Icon, ToolAnnotations
    from starlette.applications import Starlette

logger = logging.getLogger("wireshark_mcp")

MAX_RESULT_CHARS_ENV = "WIRESHARK_MCP_MAX_RESULT_CHARS"
# 2x the smart_truncate default, so output that already bounds itself is untouched.
DEFAULT_MAX_RESULT_CHARS = 8000
MIN_MAX_RESULT_CHARS = 512


def _resolve_max_result_chars() -> int:
    """Read the result ceiling from the environment, falling back to the default."""
    raw = os.environ.get(MAX_RESULT_CHARS_ENV, "").strip()
    if not raw:
        return DEFAULT_MAX_RESULT_CHARS
    try:
        value = int(raw)
    except ValueError:
        logger.warning("Ignoring non-integer %s=%r", MAX_RESULT_CHARS_ENV, raw)
        return DEFAULT_MAX_RESULT_CHARS
    if value < MIN_MAX_RESULT_CHARS:
        logger.warning("Clamping %s=%r to minimum %d", MAX_RESULT_CHARS_ENV, raw, MIN_MAX_RESULT_CHARS)
        return MIN_MAX_RESULT_CHARS
    return value


def strip_schema_titles(node: Any) -> Any:
    """Recursively drop ``title`` keys from a JSON Schema.

    Pydantic generates a title for the argument model and for every property;
    neither carries information the field name does not already give.
    """
    if isinstance(node, dict):
        return {key: strip_schema_titles(value) for key, value in node.items() if key != "title"}
    if isinstance(node, list):
        return [strip_schema_titles(item) for item in node]
    return node


def cap_result_text(text: str, max_chars: int) -> str:
    """Bound a tool result, truncating inside the envelope rather than around it.

    Tools return a JSON envelope (``{"success": true, "data": ...}``). Truncating
    that string directly would produce invalid JSON.

    Crucially, structured data types (list, dict) MUST maintain their types even when
    capped to respect the result contract:
    - If ``data`` is a list, the number of records is reduced (Top-K) and pagination/truncation
      metadata is added.
    - If ``data`` is a dict containing collection lists (e.g. ``groups``, ``records``),
      those lists are trimmed while keeping the dict structure and keys intact.
    - If ``data`` is free-form text, it is trimmed mid-way and marked with ``truncated: true``.
    """
    if len(text) <= max_chars:
        return text

    if max_chars <= 0:
        return ""

    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return smart_truncate(text, max_chars)

    if not isinstance(payload, dict):
        if isinstance(payload, list):
            low, high = 0, len(payload)
            best_list: list[Any] = []
            while low <= high:
                mid = (low + high) // 2
                cand = json.dumps(payload[:mid], ensure_ascii=False, separators=(",", ":"))
                if len(cand) <= max_chars:
                    best_list = payload[:mid]
                    low = mid + 1
                else:
                    high = mid - 1
            return json.dumps(best_list, ensure_ascii=False, separators=(",", ":"))
        return smart_truncate(text, max_chars)

    # Payload is an envelope dict
    def mark_coverage_partial(env: dict[str, Any]) -> None:
        cov = env.get("coverage")
        if isinstance(cov, dict) and cov.get("status") == "complete":
            env["coverage"] = {**cov, "status": "partial"}

    def compact_value(val: Any, *, str_limit: int = 120, list_limit: int = 3) -> Any:
        if isinstance(val, str):
            return smart_truncate(val, str_limit) if len(val) > str_limit else val
        if isinstance(val, list):
            return [compact_value(x, str_limit=str_limit, list_limit=list_limit) for x in val[:list_limit]]
        if isinstance(val, dict):
            return {k: compact_value(v, str_limit=str_limit, list_limit=list_limit) for k, v in list(val.items())[:20]}
        return val

    if "data" in payload:
        data = payload["data"]

        # Case 1: data is a list
        if isinstance(data, list):

            def render_list(k: int) -> str:
                env = dict(payload)
                env["data"] = data[:k]
                env["truncated"] = True
                mark_coverage_partial(env)
                pag = dict(env.get("pagination") or {})
                original_total = pag.get("total")
                if original_total is None or not isinstance(original_total, (int, float)):
                    pag["total"] = len(data)
                else:
                    pag["total"] = int(original_total)
                offset = int(pag.get("offset", 0)) if isinstance(pag.get("offset"), (int, float)) else 0
                pag["returned"] = k
                if k < len(data):
                    pag["next_offset"] = offset + k
                    pag["has_more"] = True
                else:
                    pag["has_more"] = bool(pag.get("has_more", False))
                env["pagination"] = pag
                return json.dumps(env, ensure_ascii=False, separators=(",", ":"))

            if len(render_list(0)) <= max_chars:
                low, high = 0, len(data)
                best = render_list(0)
                while low <= high:
                    mid = (low + high) // 2
                    cand = render_list(mid)
                    if len(cand) <= max_chars:
                        best = cand
                        low = mid + 1
                    else:
                        high = mid - 1
                return best

            minimal_env = {"success": bool(payload.get("success", True)), "data": [], "truncated": True}
            cand = json.dumps(minimal_env, ensure_ascii=False, separators=(",", ":"))
            if len(cand) <= max_chars:
                return cand
            return smart_truncate(text, max_chars)

        # Case 2: data is a dict
        if isinstance(data, dict):
            list_keys = [k for k, v in data.items() if isinstance(v, list) and v]
            if list_keys:
                non_finding_lists = [k for k in list_keys if k != "findings"]
                pref = ["groups", "records", "packets", "items", "results", "rows"]
                if non_finding_lists:
                    target_key = next((k for k in pref if k in non_finding_lists), non_finding_lists[0])
                else:
                    target_key = "findings"
                items = data[target_key]
                has_origin_pag = isinstance(payload.get("pagination"), dict)

                def _apply_list_cap(base_data: dict[str, Any], k: int, subset: list[Any]) -> str:
                    env = dict(payload)
                    new_data = dict(base_data)
                    new_data[target_key] = subset
                    new_data["truncated"] = True
                    for count_key in (f"{target_key}_returned", "groups_returned", "returned"):
                        if count_key in new_data:
                            new_data[count_key] = k
                    env["data"] = new_data
                    env["truncated"] = True
                    mark_coverage_partial(env)
                    pag = dict(env.get("pagination") or {}) if has_origin_pag else {}
                    original_total = pag.get("total")
                    if original_total is None or not isinstance(original_total, (int, float)):
                        pag["total"] = len(items)
                    else:
                        pag["total"] = int(original_total)
                    pag["returned"] = k
                    if has_origin_pag:
                        offset = int(pag.get("offset", 0)) if isinstance(pag.get("offset"), (int, float)) else 0
                        if k < len(items):
                            pag["next_offset"] = offset + k
                            pag["has_more"] = True
                        else:
                            pag["has_more"] = bool(pag.get("has_more", False))
                    else:
                        pag["has_more"] = k < len(items)
                    env["pagination"] = pag
                    return json.dumps(env, ensure_ascii=False, separators=(",", ":"))

                def render_dict_list(k: int) -> str:
                    return _apply_list_cap(data, k, items[:k])

                if len(render_dict_list(0)) <= max_chars:
                    low, high = 0, len(items)
                    best_k = 0
                    best = render_dict_list(0)
                    while low <= high:
                        mid = (low + high) // 2
                        cand = render_dict_list(mid)
                        if len(cand) <= max_chars:
                            best_k = mid
                            best = cand
                            low = mid + 1
                        else:
                            high = mid - 1
                    if best_k == 0 and target_key == "findings" and items:
                        # Shrink sibling prose and nested evidence before losing the sole finding.
                        shrunk_data = {
                            k: (smart_truncate(v, 240) if isinstance(v, str) and len(v) > 240 else v)
                            for k, v in data.items()
                        }
                        for ev_limit in (3, 1, 0):
                            f0 = dict(items[0]) if isinstance(items[0], dict) else items[0]
                            if isinstance(f0, dict):
                                if isinstance(f0.get("evidence"), list):
                                    f0["evidence"] = f0["evidence"][:ev_limit]
                                if isinstance(f0.get("details"), dict):
                                    f0["details"] = compact_value(f0["details"], str_limit=120, list_limit=3)
                            cand_f = _apply_list_cap(shrunk_data, 1, [f0])
                            if len(cand_f) <= max_chars:
                                return cand_f
                    return best

            env = dict(payload)
            env["truncated"] = True
            mark_coverage_partial(env)
            env["data"] = {k: compact_value(v, str_limit=100, list_limit=3) for k, v in data.items()}
            cand = json.dumps(env, ensure_ascii=False, separators=(",", ":"))
            if len(cand) <= max_chars:
                return cand

            minimal_env = {"success": bool(payload.get("success", True)), "data": {}, "truncated": True}
            cand = json.dumps(minimal_env, ensure_ascii=False, separators=(",", ":"))
            if len(cand) <= max_chars:
                return cand
            return smart_truncate(text, max_chars)

        # Case 3: data is free-form string or primitive
        capped = dict(payload)
        capped["truncated"] = True
        mark_coverage_partial(capped)
        source = data if isinstance(data, str) else str(data)

        def render_text(preview_chars: int, *, preserve_fields: bool = True) -> str:
            envelope = (
                dict(capped) if preserve_fields else {"success": bool(capped.get("success", True)), "truncated": True}
            )
            envelope["data"] = smart_truncate(source, preview_chars)
            return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))

        preserve_fields = len(render_text(0)) <= max_chars

        # Line-oriented text (TSV rows, packet lists, stream dumps) must lose its
        # TAIL, never a hole in the middle: a caller pages with offset/limit, so a
        # contiguous prefix keeps the next page's start where the footer says it
        # is. Fall back to character truncation only when not even one data row
        # fits (e.g. a single multi-KB payload line), so the result is never "".
        if "\n" in source:
            body, base_offset, total_lines = split_paginated_body(source)
            body_line_count = body.count("\n") + 1
            max_candidate_lines = min(max(0, body_line_count - 1), max_chars)
            prefix_lines = body.split("\n", max_candidate_lines)[:max_candidate_lines]

            def render_lines(max_lines: int) -> str:
                envelope = (
                    dict(capped)
                    if preserve_fields
                    else {"success": bool(capped.get("success", True)), "truncated": True}
                )
                envelope["data"] = format_leading_lines(
                    prefix_lines,
                    body_line_count,
                    max_lines,
                    base_offset=base_offset,
                    total_lines=total_lines,
                    full_text=source,
                )
                return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))

            if max_candidate_lines >= 1:
                low, high = 1, max_candidate_lines
                best_k = 0
                best_lines = ""
                while low <= high:
                    mid = (low + high) // 2
                    cand = render_lines(mid)
                    if len(cand) <= max_chars:
                        best_k = mid
                        best_lines = cand
                        low = mid + 1
                    else:
                        high = mid - 1
                header_only_tsv = (
                    best_k == 1
                    and body_line_count >= 2
                    and "\t" in prefix_lines[0]
                    and not prefix_lines[0].startswith('"')
                )
                if best_k >= 1 and not header_only_tsv:
                    return best_lines

        low, high = 0, min(len(source), max_chars)
        best = render_text(0, preserve_fields=preserve_fields)
        while low <= high:
            mid = (low + high) // 2
            cand = render_text(mid, preserve_fields=preserve_fields)
            if len(cand) <= max_chars:
                best = cand
                low = mid + 1
            else:
                high = mid - 1
        return best

    # Envelope without "data" (e.g. error envelope)
    capped = dict(payload)
    capped["truncated"] = True
    if "error" in capped or capped.get("success") is False:
        err_obj = capped.get("error")
        err_msg = ""
        if isinstance(err_obj, dict):
            err = dict(err_obj)
            err_msg = str(err.get("message") or "")
            if "details" in err and len(json.dumps(err["details"])) > max_chars // 2:
                err["details"] = "... [truncated]"
            if "message" in err and len(err["message"]) > max_chars // 2:
                err["message"] = smart_truncate(err["message"], max_chars // 2)
            capped["error"] = err
        elif isinstance(err_obj, str):
            err_msg = err_obj
            capped["error"] = smart_truncate(err_obj, max_chars // 2)
        else:
            err_msg = str(capped.get("message") or "Tool execution error")

        cand = json.dumps(capped, ensure_ascii=False, separators=(",", ":"))
        if len(cand) <= max_chars:
            return cand

        # Progressively strip heavy metadata (scope, warnings, details, stderr)
        for field in ("scope", "warnings", "stderr", "details"):
            capped.pop(field, None)
        if isinstance(capped.get("error"), dict):
            capped["error"].pop("details", None)
            capped["error"].pop("type", None)

        cand = json.dumps(capped, ensure_ascii=False, separators=(",", ":"))
        if len(cand) <= max_chars:
            return cand

        # Minimal valid JSON error structure
        prefix = '{"success":false,"error":{"message":"'
        suffix = '"},"truncated":true}'
        avail_msg = max(0, max_chars - len(prefix) - len(suffix))
        trimmed_msg = smart_truncate(err_msg, avail_msg) if avail_msg > 0 else "..."
        minimal_cand = json.dumps(
            {"success": False, "error": {"message": trimmed_msg}, "truncated": True},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if len(minimal_cand) <= max_chars:
            return minimal_cand
        tiny = '{"error":"truncated"}'
        if len(tiny) <= max_chars:
            return tiny
        return smart_truncate(text, max_chars)

    # General dict fallback without "data"
    for field in ("scope", "warnings", "stderr", "details"):
        capped.pop(field, None)
    cand = json.dumps(capped, ensure_ascii=False, separators=(",", ":"))
    if len(cand) <= max_chars:
        return cand
    minimal_cand = json.dumps(
        {"success": bool(payload.get("success", True)), "truncated": True},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    if len(minimal_cand) <= max_chars:
        return minimal_cand
    return smart_truncate(text, max_chars)


_DEFAULT_LOOPBACK_HOSTS = ["127.0.0.1:*", "localhost:*", "[::1]:*", "127.0.0.1", "localhost", "[::1]"]
_DEFAULT_LOOPBACK_ORIGINS = [
    "http://127.0.0.1:*",
    "http://localhost:*",
    "http://[::1]:*",
    "http://127.0.0.1",
    "http://localhost",
    "http://[::1]",
]


def _strip_ipv6_brackets(host: str) -> str:
    """Strip surrounding square brackets from a bracketed IPv6 host literal."""
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def normalize_bind_host(host: str) -> str:
    """Normalize loopback spellings such as ``[::1]``, ``LOCALHOST.``, or ``0:0:0:0:0:0:0:1``."""
    stripped = _strip_ipv6_brackets(host.strip())
    if stripped.lower().rstrip(".") == "localhost":
        return "localhost"
    try:
        return str(ip_address(stripped))
    except ValueError:
        return stripped or host


def is_loopback_host(host: str) -> bool:
    """Return whether a bind host is unambiguously local-only."""
    stripped = _strip_ipv6_brackets(host.strip())
    if stripped.lower().rstrip(".") == "localhost":
        return True
    try:
        ip = ip_address(stripped)
        mapped = getattr(ip, "ipv4_mapped", None)
        return bool(ip.is_loopback or (mapped is not None and mapped.is_loopback))
    except ValueError:
        return False


def loopback_transport_security(host: str) -> TransportSecuritySettings | None:
    """Build DNS-rebinding and Origin protection settings for any loopback bind host."""
    if not is_loopback_host(host):
        return None

    allowed_hosts = list(_DEFAULT_LOOPBACK_HOSTS)
    allowed_origins = list(_DEFAULT_LOOPBACK_ORIGINS)
    norm = normalize_bind_host(host)
    if norm not in ("127.0.0.1", "localhost", "::1"):
        host_token = f"[{norm}]" if ":" in norm else norm
        allowed_hosts.extend([f"{host_token}:*", host_token])
        allowed_origins.extend([f"http://{host_token}:*", f"http://{host_token}"])

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


class WiresharkMCP(MCPServer):
    """MCPServer with a minimal tool schema and a hard ceiling on result size."""

    def __init__(
        self,
        *args: Any,
        max_result_chars: int | None = None,
        excluded_tools: frozenset[str] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._max_result_chars = max_result_chars if max_result_chars is not None else _resolve_max_result_chars()
        # Filtering here rather than at each call site means a profile cannot be
        # bypassed by a registration path that forgets to check it.
        self._excluded_tools = excluded_tools or frozenset()

    @property
    def max_result_chars(self) -> int:
        """Character ceiling applied to every tool result."""
        return self._max_result_chars

    @property
    def excluded_tools(self) -> frozenset[str]:
        """Tool names this server will not advertise."""
        return self._excluded_tools

    def sse_app(
        self,
        *,
        transport_security: TransportSecuritySettings | None = None,
        host: str = "127.0.0.1",
        **kwargs: Any,
    ) -> Starlette:
        """Apply loopback DNS-rebinding protection consistently regardless of loopback spelling."""
        normalized = normalize_bind_host(host)
        if transport_security is None:
            transport_security = loopback_transport_security(host)
        return super().sse_app(transport_security=transport_security, host=normalized, **kwargs)

    def streamable_http_app(
        self,
        *,
        transport_security: TransportSecuritySettings | None = None,
        host: str = "127.0.0.1",
        **kwargs: Any,
    ) -> Starlette:
        """Apply loopback DNS-rebinding protection consistently regardless of loopback spelling."""
        normalized = normalize_bind_host(host)
        if transport_security is None:
            transport_security = loopback_transport_security(host)
        return super().streamable_http_app(transport_security=transport_security, host=normalized, **kwargs)

    def add_tool(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: ToolAnnotations | None = None,
        icons: list[Icon] | None = None,
        meta: dict[str, Any] | None = None,
        structured_output: bool | None = None,
    ) -> None:
        """Register a tool without the auto-derived output schema or schema titles.

        Both registration paths land here — ``MCPServer.tool()`` delegates to
        ``add_tool`` — so a tool cannot opt out by accident. ``structured_output``
        is only forced when the caller left it unset; passing ``True`` explicitly
        still works, and an explicit ``annotations`` argument likewise wins over
        the default read/write policy.

        A tool excluded by the active profile is dropped here, before the manager
        sees it, so it is absent from ``tools/list`` and uncallable rather than
        merely hidden.
        """
        resolved_name = name or getattr(fn, "__name__", "")
        if resolved_name in self._excluded_tools:
            return

        if structured_output is None:
            structured_output = False

        # MCPServer.add_tool returns None; the manager hands back the Tool we need.
        tool = self._tool_manager.add_tool(
            fn,
            name=name,
            title=title,
            description=description,
            annotations=annotations,
            icons=icons,
            meta=meta,
            structured_output=structured_output,
        )
        tool.parameters = strip_schema_titles(tool.parameters)
        if annotations is None:
            # Resolved name, not fn.__name__ — the two differ for registry-renamed tools.
            tool.annotations = annotations_for(tool.name)

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[Any, Any] | None = None,
    ) -> CallToolResult | InputRequiredResult:
        tool = self._tool_manager.get_tool(name)
        accepted = tool.parameters.get("properties", {}) if tool else arguments
        unknown = [key for key in arguments if key not in accepted]
        result: CallToolResult | InputRequiredResult
        if unknown:
            # The SDK drops unknown arguments, so a misspelled filter would run unfiltered.
            message = f"Unknown arguments for {name}: {', '.join(unknown)}. Accepted: {', '.join(accepted) or 'none'}"
            result = CallToolResult(
                content=[TextContent(type="text", text=error_response(message, "InvalidParameter"))]
            )
        else:
            result = await super().call_tool(name, arguments, context)
        if isinstance(result, CallToolResult):
            # Check is_error on original content BEFORE capping
            is_error = bool(getattr(result, "is_error", False))
            if not is_error and isinstance(result.content, (list, tuple)):
                for block in result.content:
                    if isinstance(block, TextContent):
                        try:
                            parsed = json.loads(block.text)
                            if isinstance(parsed, dict) and parsed.get("success") is False:
                                is_error = True
                                break
                        except (json.JSONDecodeError, ValueError):
                            pass

            capped_content = self._cap_content(result.content, name)
            return result.model_copy(update={"content": capped_content, "is_error": is_error})
        return result

    def _cap_content(self, result: Any, tool_name: str) -> Any:
        """Apply the ceiling to text blocks, leaving other content shapes alone."""
        # Structured tools return (content, structured_data); cap only the text side.
        if isinstance(result, tuple) and len(result) == 2:
            return (self._cap_content(result[0], tool_name), result[1])

        if not isinstance(result, (list, tuple)):
            return result

        capped: list[Any] = []
        for block in result:
            if isinstance(block, TextContent):
                text = cap_result_text(block.text, self._max_result_chars)
                if text != block.text:
                    logger.debug("Capped %s result from %d to %d chars", tool_name, len(block.text), len(text))
                    block = block.model_copy(update={"text": text})
            capped.append(block)
        return capped
