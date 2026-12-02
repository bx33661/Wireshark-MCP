# Deployment Scenarios

## Local desktop or CLI client

Use stdio and let the installer write an isolated Python path:

```sh
wireshark-mcp install
```

Run `wireshark-mcp clients` first when you want to inspect detected targets. In managed environments, generate the configuration with `wireshark-mcp config` and review it before changing client files.

For read-only offline analysis with the smallest tool surface:

```sh
wireshark-mcp serve --profile core
```

## SSH or a remote analysis host

Run Streamable HTTP on remote loopback:

```sh
wireshark-mcp serve --transport streamable-http --host 127.0.0.1 --port 8080
```

Forward it from the client machine:

```sh
ssh -L 8080:127.0.0.1:8080 user@analysis-host
```

Configure the client with the remote MCP URL `http://127.0.0.1:8080/mcp`.
The `wireshark-mcp config` command emits local stdio configuration, not remote URLs.

Keep the service on loopback unless TLS and authentication are supplied by a
trusted reverse proxy. The server does not add authentication to HTTP or SSE transports,
and 3.0 refuses a non-loopback bind unless `--allow-insecure-http` is supplied.

## Containers

For local desktop or CLI analysis, prefer native `brew`, `pip`, or `uvx` over stdio—there is no host-to-container path translation and live interface capture works natively. Use the container image for remote Streamable HTTP analysis hosts, Kubernetes or automated pipelines, or isolating untrusted PCAP analysis.

Pull the official multi-platform image from GitHub Container Registry:

```sh
docker pull ghcr.io/bx33661/wireshark-mcp:4.1.0
```

Mount captures read-only (`WIRESHARK_MCP_ALLOWED_DIRS=/captures,/results` is enabled by default in the image):

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/captures:/captures:ro" \
  -v "$PWD/results:/results" \
  ghcr.io/bx33661/wireshark-mcp:4.1.0
```

The image defaults to Streamable HTTP on port 8080 with the `analysis` profile
and runs as a non-root user (`uid=10001`). Both read and write paths are confined
to `/captures,/results` out of the box; pass `-e WIRESHARK_MCP_ALLOWED_DIRS=...`
only when you want to override that scope (for example, `/captures` only in strict
read-only mode). Append `serve` arguments to override the server flags.

Prefer offline PCAP analysis. Live capture needs an explicit interface and
container-capability policy. Omit the writable results mount, set
`-e WIRESHARK_MCP_ALLOWED_DIRS=/captures`, and use the `core` profile if no
file-creating tool is needed.

`wireshark_case` stores cases under the first writable allowed root, so here
they land in `/results/.wireshark-mcp-cases` rather than the read-only
`/captures` mount. Set `WIRESHARK_MCP_CASE_DIR` to pick another directory inside
an allowed root.

The image includes the optional `[index]` extra and keeps indexes in `/index`
(`WIRESHARK_MCP_INDEX_DIR`). Give that path its own volume so indexes outlive
the container:

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/captures:/captures:ro" \
  -v "$PWD/results:/results" \
  -v wireshark-index:/index \
  ghcr.io/bx33661/wireshark-mcp:4.1.0
```

When overriding `WIRESHARK_MCP_ALLOWED_DIRS`, ensure it names existing
directories if file-creating tools are enabled, because the same roots constrain
both reads and writes. See the
[3.0 security migration guide](security-hardening-v3.md) before upgrading an
automation that exports, captures, merges, or edits files.

## WSL

Install Wireshark CLI tools and `wireshark-mcp` inside the same distribution.
Use Linux paths. If a Windows client cannot reliably launch a WSL stdio command,
run Streamable HTTP inside WSL and connect through localhost.

## CI and automation

Non-interactive use must declare scope:

```sh
wireshark-mcp clients --client cursor --format json
wireshark-mcp config
wireshark-mcp install --client cursor
wireshark-mcp doctor --format json
wireshark-mcp clients --format json
```

`doctor` and `clients` provide JSON output. Review the generated config before
running `install` in a managed image.

## Recovery

Before modifying an existing config file, the installer creates an exclusive
same-directory `*.wireshark-mcp-*.bak` copy of the original bytes (not deleted
automatically; note that backups may retain other servers' credentials, see
[installation guide](installation.md)). Copy the backup over `path` to restore
the full file, or run:

```sh
wireshark-mcp uninstall --client cursor
```

`update` only rewrites clients that already contain a `wireshark-mcp` entry.
