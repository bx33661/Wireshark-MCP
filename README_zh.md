<div align="center">
<!-- mcp-name: io.github.bx33661/wireshark-mcp -->

<img src="Logo.png" width="150" alt="Wireshark MCP" style="margin-top: 20px; margin-bottom: 20px;">

<h1>Wireshark MCP</h1>

**给你的 AI 助手一个数据包分析器。**

*丢入一个 `.pcap` 文件，用自然语言提问 — 获得基于真实 `tshark` 数据的回答。*

<p style="margin-top: 15px;">
  <a href="https://github.com/bx33661/Wireshark-MCP/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/bx33661/Wireshark-MCP/ci.yml?style=flat-square&logo=github&label=CI" alt="CI">
  </a>
  <a href="https://github.com/bx33661/Wireshark-MCP/releases/latest">
    <img src="https://img.shields.io/github/v/release/bx33661/Wireshark-MCP?style=flat-square&logo=github&color=24292f" alt="GitHub Release">
  </a>
  <a href="https://pypi.org/project/wireshark-mcp/">
    <img src="https://img.shields.io/pypi/v/wireshark-mcp?style=flat-square&logo=pypi&color=0066cc" alt="PyPI">
  </a>
  <a href="https://pypi.org/project/wireshark-mcp/">
    <img src="https://img.shields.io/pypi/pyversions/wireshark-mcp?style=flat-square&logo=python" alt="Python">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-green.svg?style=flat-square" alt="MIT License">
  </a>
  <a href="https://github.com/reacher-z/Awesome-REA"><img src="https://raw.githubusercontent.com/reacher-z/Awesome-REA/main/assets/featured-by-awesome-rea-inline.svg" alt="Featured by Awesome REA" width="184" height="20"></a>
</p>

<p>
  <a href="README.md"><b>English</b></a> •
  <a href="README_zh.md"><b>中文</b></a> •
  <a href="docs/README_zh.md"><b>文档</b></a> •
  <a href="CHANGELOG.md"><b>更新日志</b></a> •
  <a href="ROADMAP_zh.md"><b>路线图</b></a> •
  <a href="CONTRIBUTING.md"><b>Contributing</b></a>
</p>
</div>

---

## 这是什么？

一个 [MCP 服务器](https://modelcontextprotocol.io/introduction)，将 `tshark`（及可选的 Wireshark 套件工具）封装为结构化分析接口。支持 Claude Desktop、Claude Code、Cursor、VS Code 等 18+ MCP 客户端。

```
你：    "找出这个抓包中所有访问可疑域名的 DNS 查询。"
Claude: [调用 wireshark_extract_dns_queries → wireshark_detect_dns_tunnel]
        "发现重复的高熵 DNS 查询，行为与隧道流量一致：..."
```

### 4.1 新特性

- **层级感知的入口引导与检测器校准。** `wireshark_open_file` 保留协议层次计数与主导负载协议（对 DoIP/UDS 等未预设协议引导直接取字段而非跑泛化攻击清单），按运行时可用性门控 `geoip`/`yara`，在 `wireshark_detect_exfiltration` 中如实展示 RFC1918 内网大流量，零样本下不再给出 `confirmed` 阴性结论，并区分单会话已解析 UDP 应用流与洪泛攻击。
- **单遍 TCP 健康检查与更干净的返回信封。** `wireshark_analyze_tcp_health` 由 9 次进程合为单遍扫描（补充无 SYN、单向流与超 MSS 分段检查），`wireshark_quick_analysis` 直接输出 `-z expert` 频次，`TSharkClient` 自动剥离宿主机全局启动 `stderr` 噪声。
- **索引 schema v2、extcap 后端与全面加固。** 抓包索引升级至 RFC-4180 引号 TSV（`SCHEMA_VERSION = 2`），新增 `WIRESHARK_MCP_CAPTURE_BACKEND=tshark` 支持 extcap 接口，按行结果改为连续前缀裁剪，强化路径/偏好/安装器/插件隔离与跨平台适配。完整说明见 [4.1.0 更新日志](changelog/4.1.0.md)。

### 4.0 新特性

- **抓包索引。** 安装可选的 `[index]` 扩展后，`wireshark_index` 把抓包一次性解析进本地 DuckDB 文件。之后的 `wireshark_aggregate` 和 `wireshark_extract_fields` 直接读索引，结果与 tshark 完全一致：1 GB 上快 408 倍，10 GB 上 tshark 路径中途停止的问题也能答出。它还提供只读 SQL、多抓包集合、首次出现时间线、抓包/时间窗 diff 和 Parquet 导出。见 [抓包索引](docs/capture-index_zh.md)。
- **统一的发现模型。** 所有检测工具都返回 `data.findings`，带稳定 id、证据锚点、可复核的原生 `tshark` 命令和候选 ATT&CK 技术。
- **调查案卷。** `wireshark_case` 把抓包、记录的结果、发现和分析者结论保存在 JSON 案卷中，长时间调查在上下文重置后也能继续。见 [发现与案卷](docs/findings-and-cases_zh.md)。

从 3.x 升级无需修改配置。如果脚本解析过 `wireshark_detect_beaconing`、`wireshark_detect_exfiltration`、`wireshark_detect_protocol_anomalies`、`wireshark_detect_arp_spoofing`、`wireshark_yara_scan` 或 `wireshark_quick_analysis` 的纯文本输出，请改为读取 JSON 结果。完整说明见 [4.0.0 更新日志](changelog/4.0.0.md)。

---

## 安装

### Claude Code / Codex 插件路线

前置条件：安装 `uv` 和 Wireshark CLI（`tshark`）。插件包含本项目与两个 Skills，客户端通过 `uv` 准备 Python 依赖并启动 stdio 服务；不自动安装 Wireshark 或抓包驱动。

在包含本轮插件清单的仓库根目录执行，选择你的客户端：

```sh
# Codex
codex plugin marketplace add .
codex plugin add wireshark-mcp@wireshark-mcp

# Claude Code
claude plugin marketplace add .
claude plugin install wireshark-mcp@wireshark-mcp
```

本地安装、旧版重装、环境变量及发布后的 GitHub 入口见 [插件分发指南](docs/plugin-installation_zh.md)。插件路线与下面的传统客户端配置路线二选一，避免重复注册。

### 传统 Python 包路线

**前置条件：** Python 3.10+ 和 [Wireshark](https://www.wireshark.org/)（`tshark` 需在 PATH 中）。

Wireshark MCP 基于稳定版 MCP Python SDK 2.x（`mcp>=2.2.0,<3`）。

```sh
pip install wireshark-mcp
wireshark-mcp install   # 从检测到的 MCP 客户端中选择并配置
```

脚本/无交互终端中须显式指定客户端；可以先预览，再安装到当前项目：

```sh
wireshark-mcp install --client codex --scope project --dry-run
wireshark-mcp install --client codex --scope project
```

默认 `--scope global`；`--client` 可重复，明确批量操作可用 `--client all`。重启客户端以加载配置。安装、更新、卸载、备份与退出码见 [安装指南](docs/installation_zh.md)。

可选扩展在基础安装之上增加功能：`index`（面向大抓包的 DuckDB 抓包索引）、`geoip`（GeoIP 富化）、`yara`（YARA 扫描），或一次装全的 `all`：

```sh
pip install 'wireshark-mcp[index]'
```

容器镜像和插件路线默认包含 `[index]` 扩展（`geoip` 和 `yara` 仍为可选）。所有设置、扩展和上限见 [配置参考](docs/configuration_zh.md)。

项目同时提供 MCP 与完整 TShark CLI 分析 Skill，见 [Skill 发现与使用指南](docs/skills_zh.md)。

如有问题运行 `wireshark-mcp doctor` 诊断。手动配置或平台特定说明见 [docs/manual-configuration_zh.md](docs/manual-configuration_zh.md)。

---

## 快速开始

将 AI 客户端指向一个 `.pcap` 文件，尝试：

```
使用 Wireshark MCP 工具分析 capture.pcap。
先用 wireshark_open_file 打开，然后运行 wireshark_quick_analysis。
涉及全量计数或分布时使用 wireshark_aggregate。
将发现写入 report.md。
```

面对大抓包（约 20 MB 或 5 万帧以上）、同一文件 4 次以上全包聚合，或多个相关抓包时，先建索引并把调查记在案卷里（小抓包仅查 1–3 次直接调 `wireshark_aggregate` 更快）：

```
用 wireshark_index 为 big.pcapng 建索引，然后用 wireshark_aggregate 和
wireshark_index action="timeline" 找出 10.0.0.5 首次出现的时间。
用 wireshark_case 建立案卷，记录你依赖的每个检测结果，
并用 wireshark_get_packet_details 验证每个结论。
```

---

## 工具

54 个工具，每个都由真实 `tshark` 输出支撑，按类别组织：

| 类别 | 亮点 | 数量 |
|------|------|:----:|
| **入口与工作流** | `wireshark_open_file`、`wireshark_quick_analysis`、`wireshark_case`（持久化调查案卷） | 3 |
| **数据包分析** | 数据包列表、详情、字节、上下文、流追踪、搜索、文件信息 | 8 |
| **数据提取** | HTTP 请求、DNS 查询、任意字段提取、对象导出 | 4 |
| **统计** | 聚合/分组/去重计数/Top-K/时间分桶、协议层次、端点、会话、I/O 图、专家信息、服务响应时间、流图 | 8 |
| **安全与异常** | 凭据扫描、端口扫描、DNS 隧道、DoS、信标、外泄、协议异常、YARA | 8 |
| **协议分析** | `wireshark_analyze_protocol`（25 种协议，含 BLE 配对分析、广播设备清单、扫描者检测、带句柄语义的 ATT/GATT 时间线、连接生命周期）、TCP 健康、ARP 欺骗 | 3 |
| **解密与解析** | TLS/WPA 解密、解密校验、decode-as、协议偏好设置 | 5 |
| **取证与富化** | TLS 指纹、文件特征扫描、GeoIP | 3 |
| **文件操作、抓包与套件** | 实时抓包、接口列表、合并、过滤保存、editcap 裁剪/分割/去重/时移、帧提取、text2pcap、能力查询 | 11 |
| **抓包索引**（可选 `[index]` 扩展） | `wireshark_index`：一次 tshark 解析写入本地 DuckDB 文件；`wireshark_aggregate` 和 `wireshark_extract_fields` 复用它。支持只读 SQL、多抓包集合、首次出现时间线、抓包/时间窗 diff 和 Parquet 导出 | 1 |

25 种协议由一个工具覆盖，而不是 25 个工具各覆盖一种：`wireshark_analyze_protocol` 接受 `protocol` 参数（`tls_handshakes`、`mqtt`、`modbus`、`s7comm`、`zigbee`、`wifi`、`rtp`、`kerberos` 等），并为其套用正确的字段与显示过滤器。字段名正是关键——`s7comm.param.item.dbnum` 不该由调用方去猜，而猜错时返回的空结果看起来和"干净的流量"没有区别。

服务器仅需 `tshark` 即可启动。可选工具（`capinfos`、`mergecap`、`editcap`、`dumpcap`、`text2pcap`）自动检测，存在时启用额外功能。

### 上下文开销

工具列表会随客户端的每一次请求进入 prompt 前缀，因此它的体积是每请求的固定成本。默认表面约为 23 KB——其中参数 schema 约 9 KB、描述约 5 KB、读写 annotations 约 3 KB；并且它在重启之间逐字节一致，客户端可以缓存该前缀，而不必每个会话重新读取。

如果你的客户端从不实时抓包、也不写入 pcap，可以用 `--profile` 暴露更小的表面：

| Profile | 工具数 | 载荷 | 移除的内容 |
|---------|:-----:|:----:|-----------|
| `full`（默认） | 54 | ~23 KB | 无 |
| `analysis` | 42 | ~18 KB | 实时抓包、接口列表、以及全部由调用方指定路径的写文件工具 |
| `core` | 34 | ~15 KB | 以上全部，再加解密、解析覆写与底层视图 |

```bash
wireshark-mcp serve --profile core
```

运行时 prompts 和协议推荐会遵循当前 profile。静态指南可能介绍仅限 `full` 的流程，但打开抓包时，服务器不会推荐已被当前 profile 移除的工具。

工具结果同样有上限，因为一条结果会在会话余下的全部轮次里一直留在上下文中。超过 8000 字符的输出会被截断：结构化列表/字典按条目裁剪，按行输出保留连续前缀以便用 `offset` / `limit` / `display_filter` 无缺口翻页，单行长文本则保留首尾并标注截断位置。调整上限：

```bash
export WIRESHARK_MCP_MAX_RESULT_CHARS=16000
```

每个工具都声明了自己是只读还是写入，因此客户端可以自动放行 41 个只读分析工具，同时仍然对会创建文件的 12 个工具（实时抓包、合并、过滤保存、editcap、text2pcap、帧提取、对象导出、调查案卷）进行确认。`wireshark_index` 标记为非破坏性：它只写服务器自己的索引缓存。

自 3.0 起，这些工具在 `WIRESHARK_MCP_ALLOWED_DIRS` 未指向现有目录时一律失败关闭。HTTP/SSE 默认也只能监听回环地址；只有放在可信、带认证的 TLS 反向代理后，才应显式传入 `--allow-insecure-http`。迁移说明见 [3.0 安全加固指南](docs/security-hardening-v3_zh.md)。

---

## 文档

| 主题 | 链接 |
|------|------|
| 文档索引 | [docs/README_zh.md](docs/README_zh.md) |
| 配置参考（扩展、环境变量、上限） | [docs/configuration_zh.md](docs/configuration_zh.md) |
| 全量聚合指南 | [docs/aggregation_zh.md](docs/aggregation_zh.md) |
| 抓包索引（DuckDB） | [docs/capture-index_zh.md](docs/capture-index_zh.md) |
| 发现与调查案卷 | [docs/findings-and-cases_zh.md](docs/findings-and-cases_zh.md) |
| 安装、更新与卸载 | [docs/installation_zh.md](docs/installation_zh.md) |
| 平台配置（macOS/Linux/Windows） | [docs/platform-validation_zh.md](docs/platform-validation_zh.md) |
| 手动客户端配置 | [docs/manual-configuration_zh.md](docs/manual-configuration_zh.md) |
| 部署场景 | [docs/deployment-scenarios_zh.md](docs/deployment-scenarios_zh.md) |
| 3.0 安全迁移 | [docs/security-hardening-v3_zh.md](docs/security-hardening-v3_zh.md) |
| Prompt 模板 | [docs/prompt-engineering_zh.md](docs/prompt-engineering_zh.md) |
| 架构说明 | [docs/architecture_zh.md](docs/architecture_zh.md) |
| 发布清单 | [docs/release-checklist.md](docs/release-checklist.md) |
| 贡献指南 | [CONTRIBUTING.md](CONTRIBUTING.md) |
| 更新日志 | [CHANGELOG.md](CHANGELOG.md) |
| 功能路线图 | [ROADMAP_zh.md](ROADMAP_zh.md) |
| 安全策略 | [SECURITY.md](SECURITY.md) |

---

## 开发

```sh
uv sync --group dev --extra index
uv run python -m pytest
uv run python -m ruff check src/ tests/
```

完整指南见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

<div align="center">
<sub><a href="LICENSE">MIT License</a> · <a href="https://github.com/bx33661/Wireshark-MCP/issues">报告 Bug</a></sub>
</div>
