import argparse
import asyncio
import logging
import os
import sys
from collections.abc import Sequence
from typing import Any, Literal, cast

from . import __version__
from .index.store import CaptureIndexStore
from .mcp_app import WiresharkMCP, is_loopback_host, normalize_bind_host
from .profiles import DEFAULT_PROFILE, PROFILE_NAMES, excluded_tools, profile_description
from .prompts import register_prompts
from .resources import register_resources
from .tools.advanced import register_advanced_tools
from .tools.agents import register_agent_tools
from .tools.case import register_case_tools
from .tools.extract import register_extract_tools
from .tools.index import register_index_tools
from .tools.registry import ToolRegistry, register_open_file_tool
from .tools.stats import register_stats_tools
from .tools.utility import register_utility_tools
from .tshark.client import WiresharkSuiteClient

logger = logging.getLogger("wireshark_mcp")
LogLevelName = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LOG_LEVELS: tuple[LogLevelName, ...] = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
TRANSPORTS = ("stdio", "sse", "streamable-http")
SERVER_INSTRUCTIONS = (
    "Analyze packet captures with the advertised Wireshark tools. Start with "
    "wireshark_open_file for unfamiliar captures, or call wireshark_aggregate / "
    "wireshark_extract_fields directly when the target protocol or host is known; "
    "prefer wireshark_aggregate over shell pipelines or paginated extraction for "
    "capture-wide totals and distributions. wireshark_quick_analysis already runs "
    "protocol hierarchy and expert info, so do not repeat wireshark_stats_expert_info "
    "or wireshark_stats_protocol_hierarchy right after it. Treat open_file "
    "recommendations as optional per-question picks, not a checklist. Only build "
    "wireshark_index for large captures (~20 MB+ or ~50k+ frames), multi-capture "
    "sets, or 4+ capture-wide aggregations on one file."
)


class _HelpFormatter(argparse.RawDescriptionHelpFormatter, argparse.ArgumentDefaultsHelpFormatter):
    """Help formatter that keeps examples readable while showing defaults."""


def _configure_windows_event_loop() -> None:
    """Keep the asyncio policy compatible with subprocess-heavy workloads."""
    if sys.platform != "win32":
        return

    policy_cls = getattr(asyncio, "WindowsProactorEventLoopPolicy", None)
    if policy_cls is None:
        return

    if not isinstance(asyncio.get_event_loop_policy(), policy_cls):
        asyncio.set_event_loop_policy(policy_cls())


def _build_server(*, host: str, port: int, log_level: LogLevelName, profile: str = DEFAULT_PROFILE) -> WiresharkMCP:
    """Build and configure the MCP server with a stable tool surface."""
    # Read allowed directories from environment
    allowed_dirs_env = os.environ.get("WIRESHARK_MCP_ALLOWED_DIRS", "")
    allowed_dirs = [d.strip() for d in allowed_dirs_env.split(",") if d.strip()] or None

    mcp = WiresharkMCP(
        "Wireshark MCP",
        instructions=SERVER_INSTRUCTIONS,
        version=__version__,
        dependencies=["tshark"],
        log_level=log_level,
        excluded_tools=excluded_tools(profile),
    )
    client = WiresharkSuiteClient(allowed_dirs=allowed_dirs)

    # ── Core tools (always registered) ──────────────────────────────────
    register_utility_tools(mcp, client)
    index_store = CaptureIndexStore(client)
    register_stats_tools(mcp, client, index_store)
    register_index_tools(mcp, client, index_store)
    register_extract_tools(mcp, client, index_store)
    register_agent_tools(mcp, client)
    register_advanced_tools(mcp, client)
    register_case_tools(mcp, client)

    # ── Analysis tools + protocol-aware recommendations ────────────────
    # Register the full analysis tool catalog once — the tool surface is static.
    registry = ToolRegistry(mcp, client)
    registry.register()

    # Register the entry-point tool that recommends the most relevant tools
    register_open_file_tool(mcp, client, registry)

    # ── Resources and Prompts ───────────────────────────────────────────
    register_resources(mcp, client)
    register_prompts(mcp, write_tools_enabled=profile == "full")

    if profile != DEFAULT_PROFILE:
        logger.info("Tool profile %r: %s", profile, profile_description(profile))

    return mcp


def _add_server_arguments(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    """Add server runtime options to a parser."""
    suppressed = argparse.SUPPRESS
    parser.add_argument(
        "--transport",
        choices=TRANSPORTS,
        default=suppressed if suppress_defaults else "stdio",
        help="MCP transport to use",
    )
    parser.add_argument(
        "--host",
        default=suppressed if suppress_defaults else "127.0.0.1",
        help="Bind address for SSE and Streamable HTTP transports",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=suppressed if suppress_defaults else 8080,
        help="Bind port for SSE and Streamable HTTP transports",
    )
    parser.add_argument(
        "--mount-path",
        default=suppressed if suppress_defaults else "/",
        help="Mount path for SSE transport",
    )
    parser.add_argument(
        "--log-level",
        choices=LOG_LEVELS,
        default=suppressed if suppress_defaults else "WARNING",
        help="Logging level",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILE_NAMES,
        default=suppressed if suppress_defaults else DEFAULT_PROFILE,
        help=(
            "Tool surface to advertise. "
            "full: every tool. "
            "analysis: no live capture or file-writing tools. "
            "core: analysis minus decryption, dissection overrides, and low-level views."
        ),
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=suppressed if suppress_defaults else False,
        help="Allow unauthenticated SSE/HTTP to bind beyond loopback (unsafe without a trusted proxy)",
    )


_is_loopback_host = is_loopback_host


def _add_client_selector_argument(parser: argparse.ArgumentParser) -> None:
    """Add repeatable client filters to a parser."""
    parser.add_argument(
        "--client",
        action="append",
        dest="clients",
        metavar="NAME",
        help="Limit the action to one or more MCP clients (repeatable)",
    )


def _add_text_or_json_format_argument(parser: argparse.ArgumentParser, *, help_text: str) -> None:
    """Add a text/json output format selector to a parser."""
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["text", "json"],
        default="text",
        help=help_text,
    )


def _build_parser() -> argparse.ArgumentParser:
    """Create the CLI parser for server and installer workflows."""
    parser = argparse.ArgumentParser(
        prog="wireshark-mcp",
        description="Wireshark MCP server with packet-analysis tools and MCP client auto-configuration.",
        epilog=(
            "Examples:\n"
            "  wireshark-mcp\n"
            "  wireshark-mcp serve --transport sse --host 0.0.0.0 --port 8080\n"
            "  wireshark-mcp install --client cursor --client codex\n"
            "  wireshark-mcp update\n"
            "  wireshark-mcp doctor --format json\n"
            "  wireshark-mcp clients --format json\n"
            "  wireshark-mcp config --format codex-toml"
        ),
        formatter_class=_HelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_server_arguments(parser)

    # Backward-compatible legacy flags. Keep them hidden so the help focuses on subcommands.
    parser.add_argument("--install", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--config", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--doctor", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--clients", action="store_true", dest="legacy_list_clients", help=argparse.SUPPRESS)
    parser.add_argument("--client", action="append", dest="legacy_clients", metavar="NAME", help=argparse.SUPPRESS)
    parser.add_argument(
        "--format",
        dest="legacy_output_format",
        choices=["text", "json"],
        default="text",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--config-format",
        dest="legacy_config_format",
        choices=["json", "codex-toml"],
        default="json",
        help=argparse.SUPPRESS,
    )

    subparsers = parser.add_subparsers(dest="command", metavar="command")

    serve_parser = subparsers.add_parser("serve", help="Start the MCP server", formatter_class=_HelpFormatter)
    _add_server_arguments(serve_parser, suppress_defaults=True)

    install_parser = subparsers.add_parser(
        "install",
        help="Install wireshark-mcp into detected MCP clients",
        formatter_class=_HelpFormatter,
    )
    _add_client_selector_argument(install_parser)

    update_parser = subparsers.add_parser(
        "update",
        help="Re-write the config for clients that already have wireshark-mcp installed",
        formatter_class=_HelpFormatter,
    )
    _add_client_selector_argument(update_parser)

    uninstall_parser = subparsers.add_parser(
        "uninstall",
        help="Remove wireshark-mcp from detected MCP clients",
        formatter_class=_HelpFormatter,
    )
    _add_client_selector_argument(uninstall_parser)

    for client_parser in (install_parser, update_parser, uninstall_parser):
        client_parser.add_argument(
            "--scope", choices=["global", "project"], default="global", help="Client configuration scope"
        )
        client_parser.add_argument("--project-dir", help="Existing project directory; requires --scope project")
        client_parser.add_argument(
            "--dry-run", action="store_true", help="Preview changes without writing files or backups"
        )
        _add_text_or_json_format_argument(client_parser, help_text="Installation result format")

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Show Wireshark tool and MCP client diagnostics",
        formatter_class=_HelpFormatter,
    )
    _add_client_selector_argument(doctor_parser)
    _add_text_or_json_format_argument(doctor_parser, help_text="Diagnostics output format")

    config_parser = subparsers.add_parser(
        "config",
        help="Print manual configuration snippets",
        formatter_class=_HelpFormatter,
    )
    config_parser.add_argument(
        "--format",
        dest="config_format",
        choices=["json", "codex-toml"],
        default="json",
        help="Manual configuration output format",
    )

    clients_parser = subparsers.add_parser(
        "clients",
        help="List supported MCP clients and detection paths",
        formatter_class=_HelpFormatter,
    )
    _add_client_selector_argument(clients_parser)
    _add_text_or_json_format_argument(clients_parser, help_text="Client listing output format")

    return parser


def _resolve_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    """Resolve subcommands and legacy flags into a single action."""
    legacy_actions = {
        "install": args.install,
        "uninstall": args.uninstall,
        "config": args.config,
        "doctor": args.doctor,
        "clients": args.legacy_list_clients,
    }
    selected_legacy = [name for name, enabled in legacy_actions.items() if enabled]

    if args.command and selected_legacy:
        parser.error("Do not mix subcommands with legacy flags like --install or --doctor.")

    if len(selected_legacy) > 1:
        parser.error("Choose only one legacy action flag at a time.")

    if args.command:
        return cast("str", args.command)

    if selected_legacy:
        return selected_legacy[0]

    return "serve"


def main(argv: Sequence[str] | None = None) -> None:
    """Entry point for the application script."""
    from .installer import run_install

    parser = _build_parser()
    args = parser.parse_args(argv)
    command = _resolve_command(args, parser)

    if command in {"install", "update", "uninstall", "config", "doctor", "clients"}:
        selected_clients = getattr(args, "clients", None) if args.command else args.legacy_clients
        config_format = getattr(args, "config_format", args.legacy_config_format)
        output_format = getattr(args, "output_format", args.legacy_output_format)
        installer_options: dict[str, Any] = {}
        if command in {"install", "update", "uninstall"}:
            if getattr(args, "scope", "global") != "global":
                installer_options["scope"] = args.scope
            if getattr(args, "project_dir", None) is not None:
                installer_options["project_dir"] = args.project_dir
            if getattr(args, "dry_run", False):
                installer_options["dry_run"] = True
        run_install(
            install=command == "install",
            update=command == "update",
            uninstall=command == "uninstall",
            config=command == "config",
            doctor=command == "doctor",
            list_clients=command == "clients",
            selected_clients=selected_clients,
            config_format=config_format,
            output_format=output_format,
            **installer_options,
        )
        return

    # Configure logging
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    bind_host = normalize_bind_host(args.host)

    if args.transport != "stdio" and not _is_loopback_host(bind_host):
        if not args.allow_insecure_http:
            parser.error(
                "Refusing to expose an unauthenticated MCP transport beyond loopback. "
                "Bind to 127.0.0.1/::1 or pass --allow-insecure-http behind a trusted authenticated TLS proxy."
            )
        logger.warning(
            "SECURITY: exposing unauthenticated %s on non-loopback host %s; use a trusted authenticated TLS proxy",
            args.transport,
            bind_host,
        )

    mcp = _build_server(
        host=bind_host,
        port=args.port,
        log_level=args.log_level,
        profile=getattr(args, "profile", DEFAULT_PROFILE),
    )
    _configure_windows_event_loop()

    if args.transport == "sse":
        logger.info("Starting SSE transport on http://%s:%d%s", bind_host, args.port, args.mount_path)
        mount_path = "/" + args.mount_path.strip("/") if args.mount_path.strip("/") else ""
        mcp.run(
            transport="sse",
            host=bind_host,
            port=args.port,
            sse_path=f"{mount_path}/sse",
            message_path=f"{mount_path}/messages/",
        )
    elif args.transport == "streamable-http":
        logger.info("Starting Streamable HTTP transport on http://%s:%d", bind_host, args.port)
        mcp.run(transport="streamable-http", host=bind_host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
