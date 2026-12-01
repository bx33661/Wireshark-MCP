"""Pure, scope-aware configuration edits; callers decide when to persist them."""

from __future__ import annotations

import json
from typing import Any

import tomlkit
from tomlkit.exceptions import ParseError

from ._clients import _JSONC_CLIENTS, _OPENCODE_STYLE_CLIENTS, _SPECIAL_JSON_STRUCTURES
from ._config_gen import SERVER_NAME, _generate_opencode_config, generate_mcp_config


def _strip_jsonc(content: str) -> str:
    """Strip // comments, /* ... */ comments, and trailing commas outside JSON strings."""
    no_comments: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    escape = False
    while i < n:
        ch = content[i]
        if in_string:
            no_comments.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            no_comments.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = content[i + 1]
            if nxt == "/":
                newline = content.find("\n", i + 2)
                if newline == -1:
                    break
                i = newline
                continue
            if nxt == "*":
                end = content.find("*/", i + 2)
                if end == -1:
                    raise ValueError("unterminated JSONC block comment")
                no_comments.append(" ")
                i = end + 2
                continue
        no_comments.append(ch)
        i += 1

    cleaned = "".join(no_comments)
    out: list[str] = []
    in_string = False
    escape = False
    m = len(cleaned)
    for idx, ch in enumerate(cleaned):
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            continue
        if ch == ",":
            look = idx + 1
            while look < m and cleaned[look] in " \t\r\n":
                look += 1
            if look < m and cleaned[look] in "}]":
                continue
        out.append(ch)
    return "".join(out)


def _parse_json_object(content: str, *, allow_jsonc: bool = False) -> dict[str, Any]:
    """Parse JSON (or JSONC for supported clients) into a root dictionary."""
    try:
        text = _strip_jsonc(content) if allow_jsonc else content
        data = json.loads(text) if text.strip() else {}
    except ValueError as exc:
        raise ValueError("malformed JSON configuration; existing configuration left unchanged") from exc
    if not isinstance(data, dict):
        raise ValueError("Expected an object at the configuration root")
    return data


def server_path(client: str, *, scope: str = "global", toml: bool = False) -> tuple[str, ...]:
    if toml:
        return ("mcp_servers",)
    if scope == "project" and client in {"VS Code", "VS Code Insiders"}:
        return ("servers",)
    if client in _OPENCODE_STYLE_CLIENTS:
        return ("mcp",)
    return _SPECIAL_JSON_STRUCTURES.get(client, ("mcpServers",))


def server_map(config: dict[str, Any], client: str, *, scope: str = "global", toml: bool = False) -> dict[str, Any]:
    current = config
    for key in server_path(client, scope=scope, toml=toml):
        if key not in current:
            current[key] = {}
        if not isinstance(current[key], dict):
            raise ValueError(f"Expected an object/table at {key}; existing configuration left unchanged")
        current = current[key]
    return current


def parse_toml(content: str) -> tomlkit.TOMLDocument:
    try:
        return tomlkit.parse(content)
    except ParseError as exc:
        raise ValueError("malformed TOML configuration; existing configuration left unchanged") from exc


def has_entry(content: str, client: str, *, scope: str = "global", toml: bool = False) -> bool:
    data = parse_toml(content).unwrap() if toml else _parse_json_object(content, allow_jsonc=client in _JSONC_CLIENTS)
    return SERVER_NAME in server_map(data, client, scope=scope, toml=toml)


def _launch_entry(existing: Any, client: str) -> dict[str, Any]:
    if existing is not None and not isinstance(existing, dict):
        raise ValueError(f"Expected an object/table for {SERVER_NAME}")
    old = existing or {}
    generated = _generate_opencode_config() if client in _OPENCODE_STYLE_CLIENTS else generate_mcp_config()
    env_key = "environment" if client in _OPENCODE_STYLE_CLIENTS else "env"
    old_env = old.get(env_key, {})
    if not isinstance(old_env, dict):
        raise ValueError(f"Expected an object/table for {SERVER_NAME}.{env_key}")
    # Keep user options (timeouts, enablement, allowed directories, custom env),
    # while replacing the launch/transport fields owned by this local installer.
    entry = {
        key: value
        for key, value in old.items()
        if key not in {"command", "args", "env", "environment", "url", "serverUrl", "headers", "type"}
    }
    entry.update(generated)
    entry[env_key] = {**old_env, **generated.get(env_key, {})}
    return entry


def render_update(content: str, client: str, *, action: str, scope: str = "global", toml: bool = False) -> str:
    document = parse_toml(content) if toml else None
    if document is not None:
        data = document.unwrap()
    else:
        data = _parse_json_object(content, allow_jsonc=client in _JSONC_CLIENTS)
    servers = server_map(data, client, scope=scope, toml=toml)
    present = SERVER_NAME in servers
    if action in {"update", "uninstall"} and not present:
        return content
    if action == "uninstall":
        del servers[SERVER_NAME]
    else:
        entry = _launch_entry(servers.get(SERVER_NAME), client)
        if servers.get(SERVER_NAME) == entry:
            return content
        servers[SERVER_NAME] = entry
    if document is not None:
        tables = document.setdefault("mcp_servers", tomlkit.table())
        if action == "uninstall":
            del tables[SERVER_NAME]
        else:
            tables[SERVER_NAME] = servers[SERVER_NAME]
        result = tomlkit.dumps(document)
        parse_toml(result)
        return result
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
