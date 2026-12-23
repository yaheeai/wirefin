<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/wirefin-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/wirefin-lockup-light.svg">
    <img alt="Wirefin" src="assets/brand/wirefin-lockup-light.svg" height="56">
  </picture>
</p>

用 Rust + GPUI 原生构建的会话链优先网络抓包、全协议深度拆包与 AI/MCP 排障工具。它不以一维包表为中心，而是把数据包重组为**会话链**，按 DNS → TCP → TLS/TLCP → L7 协议事务展示双向时序与括号关联线，并标出延迟热点、重传、协议报错与中断断口。

## 核心能力

- **9 大企业级 L7 协议深度拆包**：HTTP/1.1（chunked / gzip / JSON / Form / Multipart）、HTTP/2（完整 RFC 7541 HPACK）、gRPC / Protobuf（无 `.proto` 启发式字段解码）、WebSocket、Redis（RESP2/RESP3）、MySQL、PostgreSQL（Simple + Extended Query）、Kafka（v0–v12 帧与关联）、Oracle TNS（含嵌套描述符与 ORA 报错）。
- **TLS 1.2/1.3 与国密 TLCP 解密二次拆包**：支持 `SSLKEYLOGFILE`、PCAPNG DSB 内嵌密钥、国密 SM2 静态密钥 / SM4-CBC/GCM 解密，解密明文自动进入 9 大 L7 协议解析器。
- **会话链与双视图工作台**：左栏平铺 / 按服务 / 按进程分组 + 前置 DNS 关联；中栏「报文 / 事务」双视图 + 轻量括号轨道线 + 隐藏纯 ACK；右栏 L7→L1 树、结构化载荷查看器与原始帧 / 重组流 / 解密明文多源 Hex 联动；支持任意拖拽分屏与悬浮 AI 窗口。
- **双模式 MCP 服务（16 个工具）**：
  - **免启动 `stdio` 模式**（零端口按需拉起，支持文件分析 + 4 个无头实时抓包工具 `list_interfaces / capture_live / start_capture / stop_capture`）；
  - **本地回环实时 `HTTP` 模式**（严格仅绑定 `127.0.0.1` / `::1`，含 `Host`/`Origin` DNS Rebinding 防护与可选 Bearer Token，实时同步桌面抓包与解密明文）；
  - **一键客户端接入**：内置支持 DeepSeek Harness (DSH)、Claude Code、Cursor、Codex、Gemini CLI、Antigravity 与 Claude Desktop，附 [scripts/install-mcp.sh](scripts/install-mcp.sh)。
- **内置自主下钻 AI 助手**：支持 OpenAI / Anthropic / Gemini / Responses 4 种 API 协议及本机已安装 CLI Agent，流式思维链展示，并可自主调用本地只读取证工具深入定位根因。

## 文档

- [桌面端 UI 设计与工程规范](docs/UI_DESIGN_SPEC.md)
- [技术架构与分阶段实施方案](docs/IMPLEMENTATION_PLAN.md)
- [协议解析扩展指南](CONTRIBUTING_PROTOCOLS.md)

## 目录结构

```text
crates/
  wirefin-core       统一领域模型、筛选与选区状态机
  wirefin-protocol   L1–L7 零拷贝解析、TCP 重组、HPACK/HTTP2、9 大 L7 协议与统一事务模型
  wirefin-analyzer   .pcap / .pcapng（含 DSB 密钥）读写、会话链聚合、阶段切分与断口诊断
  wirefin-capture    跨平台抓包抽象（macOS 原生 libpcap + libproc 进程归因）
  wirefin-ai         敏感凭据脱敏、多轮流式 HTTP/CLI 运行器、通用工具下钻协议与持久化
  wirefin-mcp        双模式 MCP Server（stdio + 仅回环 Streamable HTTP，16 工具）与跨客户端安装器
apps/
  wirefin-desktop    GPUI 原生桌面端（可拖拽分屏工作台 + 悬浮 AI 助手 + 系统设置）
  wirefin-cli        命令行工具（inspect / txs / search / expert / follow / interfaces / capture / mcp）
scripts/
  install-mcp.sh     一键链接 wirefin CLI 并向本机 AI 客户端注册 MCP
docs/                UI 设计规范与实施方案
fixtures/            内置确定性演示抓包样本（demo.pcapng）
```

## 本地构建与运行

需要 Rust `1.100+`（Edition 2024，`unsafe_code = "forbid"`）。若本机同时安装了 Homebrew Rust 与 `rustup`，请显式指定 `rustup` stable 工具链：

```bash
export RUSTC="$(rustup which --toolchain stable rustc)"
export CARGO="$(rustup which --toolchain stable cargo)"
export RUSTDOC="$(rustup which --toolchain stable rustdoc)"

# 全量测试
"$CARGO" test --workspace

# 编译 Release 客户端与 CLI
"$CARGO" build --release -p wirefin-desktop -p wirefin-cli

# 启动桌面端
./target/release/wirefin-desktop
```

## CLI 与 MCP 常用命令

```bash
# 查看离线抓包文件的会话链、协议分布或 JSON
wirefin inspect fixtures/demo.pcapng [--protocol http] [--errors] [--json]

# 提取 9 大协议解码事务（含 JSON/SQL/Protobuf/报错与耗时）
wirefin txs fixtures/demo.pcapng --flow 2 [--json]

# 全抓包深度检索 URL / SQL / Redis Key / Kafka Topic / ORA 报错 / JSON
wirefin search fixtures/demo.pcapng "orders" [--json]

# 全量网络与 L7 协议专家异常诊断排行
wirefin expert fixtures/demo.pcapng [--severity error] [--json]

# 追踪单条会话重组流（json / text / hex）
wirefin follow fixtures/demo.pcapng 2 --format json

# 列出可用网卡 & macOS 原生实时抓包（需 BPF 权限 / ChmodBPF）
wirefin interfaces
wirefin capture --iface en0 --duration 10 --out live.pcapng

# MCP 双模式启动与一键安装
wirefin mcp --stdio [--file fixtures/demo.pcapng]
wirefin mcp --http 127.0.0.1:17890 [--token <secret>]
./scripts/install-mcp.sh --both     # 同时注册 wirefin (stdio) 与 wirefin-live (http)
wirefin mcp status
```

## 桌面端快捷键

| 分类 | macOS | Windows / Linux | 作用 |
| :--- | :--- | :--- | :--- |
| 文件与捕获 | `⌘O` | `Ctrl+O` | 打开抓包文件（`.pcap / .pcapng`） |
| 文件与捕获 | `⌘R` | `Ctrl+R` | 开始 / 停止实时抓包 |
| 文件与捕获 | `⌘I` | `Ctrl+I` | 选择网卡与 BPF 过滤 |
| 文件与捕获 | `⌘⇧E` / `⌘⌥E` | `Ctrl+Shift+E` / `Ctrl+Alt+E` | 导出当前会话 / 导出已筛选会话 |
| 文件与捕获 | `⌘⇧W` | `Ctrl+Shift+W` | 清空当前捕获 |
| 视图与导航 | `⌘F` / `/` | `Ctrl+F` / `/` | 聚焦过滤与 Display Filter 搜索 |
| 视图与导航 | `P` | `P` | 置顶 / 取消置顶当前会话 |
| 视图与导航 | `⌘⇧S` / `⌘⇧D` | `Ctrl+Shift+S` / `Ctrl+Shift+D` | 折叠/展开全部阶段 / 切换时间轴格式 |
| 视图与导航 | `⌘⇧T` / `T` | `Ctrl+Shift+T` / `T` | 切换深浅色主题 |
| 视图与导航 | `⌘⇧0` | `Ctrl+Shift+0` | 重置工作区布局 |
| 深度分析 | `⌘⇧F` / `⌘⇧X` | `Ctrl+Shift+F` / `Ctrl+Shift+X` | 追踪流（Follow Stream）/ 专家异常信息 |
| 深度分析 | `⌘⇧G` / `⌘⇧L` | `Ctrl+Shift+G` / `Ctrl+Shift+L` | 协议与端点统计 / TCP 趋势图 |
| 深度分析 | `⌘⇧K` / `⌘⇧M` | `Ctrl+Shift+K` / `Ctrl+Shift+M` | 导入解密密钥（TLS/TLCP）/ MCP 服务设置 |
| AI 与系统 | `⌘⇧A` / `A` | `Ctrl+Shift+A` / `A` | 显示 / 收起 AI 助手面板 |
| AI 与系统 | `⌘⌥A` | `Ctrl+Alt+A` | 切换 AI 悬浮 / 停靠窗口 |
| AI 与系统 | `Enter` / `⇧Enter` | `Enter` / `Shift+Enter` | AI 对话框发送消息 / 换行 |
| AI 与系统 | `⌘,` / `⌘/` | `Ctrl+,` / `Ctrl+/` | 打开系统设置 / 键盘快捷键一览 |
| AI 与系统 | `Esc` | `Esc` | 关闭菜单 / 下拉 / 弹窗 / 清除 Hex 锁定 / 收起包详情 |

单键快捷键（`/`、`P`、`T`、`A`）在输入框聚焦时自动暂停；`Esc` 与带 `⌘`/`Ctrl` 修饰键的快捷键全局有效。

## 里程碑进度

- [x] M1：Rust Workspace 骨架、GPUI 原生窗口、Apple HIG 规范与双端 CI（`.github/workflows/ci.yml`）
- [x] M2：`L1–L7` 零拷贝解析、TCP 流重组、9 大 L7 协议（HTTP/1.1/2、gRPC/Protobuf、WebSocket、Redis、MySQL、PostgreSQL、Kafka、Oracle TNS）与 TLS/TLCP 解密二次拆包
- [x] M3：GPUI 桌面分析工作台（分组/过滤/Display Filter、双视图时序与括号关联线、结构化载荷与多源 Hex、专家诊断与统计图表、拖拽分屏）
- [x] M4：macOS 原生 `libpcap` + `libproc` 进程级实时抓包、桌面端一键抓包与 ChmodBPF 持久化授权（Windows Npcap 后端规划中）
- [x] M5：双模式 MCP Server（16 工具、仅回环 HTTP + 免启动 stdio、无头抓包与跨客户端一键安装）、多轮自主下钻流式 AI 助手与安全脱敏
- [ ] M6：500k 包性能压测、Windows Npcap 抓包后端与跨平台 `.dmg` / `.msi` 自动发布

## 许可

Apache-2.0，见 [LICENSE](LICENSE)。
