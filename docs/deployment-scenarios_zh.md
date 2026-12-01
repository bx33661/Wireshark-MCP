# 部署场景

## 本地桌面或 CLI 客户端

默认使用 stdio：

```sh
wireshark-mcp install
```

需要先确认识别到了哪些客户端时，运行 `wireshark-mcp clients`。受管环境可以用
`wireshark-mcp config` 生成配置，审核后再修改客户端文件。

只做离线只读分析，并希望使用最小工具面时：

```sh
wireshark-mcp serve --profile core
```

## SSH 或远程分析主机

在远端仅监听回环地址：

```sh
wireshark-mcp serve --transport streamable-http --host 127.0.0.1 --port 8080
```

客户端机器建立转发：

```sh
ssh -L 8080:127.0.0.1:8080 user@analysis-host
```

随后在客户端中配置远程 MCP 地址 `http://127.0.0.1:8080/mcp`。
`wireshark-mcp config` 只生成本地 stdio 配置，不生成远程 URL。

除非可信反向代理提供 TLS 和认证，否则不要直接监听公网地址。HTTP 与 SSE
传输本身不附带认证机制；3.0 在没有 `--allow-insecure-http` 时会拒绝监听非回环地址。

## 容器

从 GitHub Container Registry 拉取官方多平台镜像：

```sh
docker pull ghcr.io/bx33661/wireshark-mcp:4.1.0
```

只读挂载抓包并限制允许访问的目录：

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/captures:/captures:ro" \
  -v "$PWD/results:/results" \
  -e WIRESHARK_MCP_ALLOWED_DIRS=/captures,/results \
  ghcr.io/bx33661/wireshark-mcp:4.1.0
```

镜像默认以非 root 用户运行，通过 8080 端口提供 Streamable HTTP，并使用
`analysis` profile。需要修改启动方式时，可在镜像名后追加 `serve` 参数。

默认优先离线 PCAP 分析。实时抓包需要显式配置网卡和容器 capability。
不需要任何写文件工具时，移除 results 挂载并使用 `core` profile。

`wireshark_case` 把案卷存放在第一个可写的允许目录下，所以上例中案卷写到
`/results/.wireshark-mcp-cases`，不会落到只读的 `/captures`。如需换位置，把
`WIRESHARK_MCP_CASE_DIR` 设为某个允许目录内的路径。

镜像已包含可选的 `[index]` 扩展，索引存放在 `/index`（`WIRESHARK_MCP_INDEX_DIR`）。
给这个路径单独挂一个卷，让索引在容器退出后保留：

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/captures:/captures:ro" \
  -v "$PWD/results:/results" \
  -v wireshark-index:/index \
  -e WIRESHARK_MCP_ALLOWED_DIRS=/captures,/results \
  ghcr.io/bx33661/wireshark-mcp:4.1.0
```

写文件工具只有在 `WIRESHARK_MCP_ALLOWED_DIRS` 指向现有目录后才可运行；一旦配置，
读取路径也会受同一组根目录约束。依赖导出、抓包、合并或编辑文件的自动化在升级前，
请阅读 [3.0 安全迁移指南](security-hardening-v3_zh.md)。

## WSL

在同一个 WSL 发行版中安装 Wireshark CLI 和 `wireshark-mcp`，配置使用 Linux
路径。如果 Windows 客户端启动 WSL stdio 不稳定，可在 WSL 内运行
Streamable HTTP，再通过 localhost 连接。

## CI 和自动化

非交互环境必须明确范围：

```sh
wireshark-mcp clients --client cursor --format json
wireshark-mcp config
wireshark-mcp install --client cursor
wireshark-mcp doctor --format json
wireshark-mcp clients --format json
```

`doctor` 和 `clients` 支持 JSON 输出。受管镜像执行 `install` 前，应先审核生成的配置。

## 恢复

修改已有配置文件前，安装器会在同目录创建独占的 `*.wireshark-mcp-*.bak`
文件保存修改前的完整字节（不会自动删除，且可能保留其他服务的凭据，详见
[安装指南](installation_zh.md)）。恢复整份文件可将对应备份覆盖回 `path`；
若仅移除本服务配置，请运行：

```sh
wireshark-mcp uninstall --client cursor
```

`update` 只会重写已经存在 `wireshark-mcp` 配置的客户端。
