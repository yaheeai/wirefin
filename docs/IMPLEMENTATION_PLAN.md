# Wirefin 技术架构与分阶段实施方案

> **项目路径**：`/Users/xiaozhu/Documents/开发/wirefin`  
> **参考原型**：[wirefin-prototype.html](file:///Users/xiaozhu/Documents/开发/wirefin/prototype/wirefin-prototype.html)（v7 定稿）  
> **目标平台**：macOS（Apple Silicon / Intel）与 Windows（x64 / ARM64），核心层天然兼容 Linux  
> **技术栈**：Rust Workspace（Core-First） + GPUI & `gpui-component` + `rmcp`（Headless MCP）

---

## 1. 产品目标与核心设计原则

Wirefin 的目标不是复刻 Wireshark 的 2000+ 冷门协议解析器，而是**重塑网络抓包与排障的交互范式**：

1. **以「会话链 + 双向时序」替代「一维平铺包表」**：自动将散落数据包归拢成按时间排序的请求/响应链，中栏按协议阶段（`DNS Lookup` → `TCP Handshake` → `TLS Handshake` → `HTTP #1..N`）层级展开，明确呈现 **原始绝对时间戳 + 相对耗时偏移**、垂直方向图标（`↓` 发出 / `↑` 收到）、请求/响应配对高亮，以及显性标出的**链路中断断口**。
2. **极度克制的单色工业视觉**：90% 中性灰黑/白底 + 10% 语义状态提示，支持深/浅双色主题；单包详情默认收起，点击具体包才按 **`L7 → L4 → L3 → L2 → L1`** 自顶向下递进封装树展开，底部常驻单色 Hex + ASCII 联动视图。
3. **原生桌面交互效率**：左栏外露快捷星标一键加入 AI 上下文；左栏 Flow 与中栏 Packet 均配备原生右键菜单（置顶 Pin、加入 AI、聚焦/屏蔽 Host、复制 cURL / Raw Hex / Markdown 摘要、单独导出 `.pcapng`）。
4. **AI Native 与 Headless MCP**：内置 AI 面板支持 **3 档上下文范围（Current / Attached / All Flows）**，同时支持主流 LLM API、本地离线 Ollama 与 **本地 Agent CLI（Claude Code / Codex / Gemini CLI）**；独立 `wirefin mcp --stdio` **不依赖 GUI 打开即可工作**，桌面端开启时自动桥接实时流量。

---

## 2. 总体架构与 Workspace 结构

采用 **Core-First（核心零 UI 依赖、多端复用）** 架构，保证桌面端、CLI、无头 MCP Server 100% 共享同一套抓包、解析、流重组与诊断引擎。

```mermaid
flowchart TB
  subgraph UI["展示与入口层 (Apps)"]
    GUI["apps/wirefin-desktop\n(Rust + GPUI + gpui-component)"]
    CLI["apps/wirefin-cli\n(CLI & wirefin mcp --stdio)"]
  end

  subgraph AI["AI 与协议桥接层"]
    AIEngine["crates/wirefin-ai\n(Agent CLI Runner / LLM API / Redactor)"]
    MCP["crates/wirefin-mcp\n(rmcp Stdio Server + IPC GUI Bridge)"]
  end

  subgraph Core["核心分析引擎层 (零 UI 依赖)"]
    Analyzer["crates/wirefin-analyzer\n(流追踪 / 事务配对 / 时序切分 / 中断诊断 / pcapng)"]
    Protocol["crates/wirefin-protocol\n(零拷贝 L1-L7 解析器 & 字段字节映射)"]
    Model["crates/wirefin-core\n(统一领域模型 / 环形存储 / 过滤索引)"]
  end

  subgraph Capture["跨平台采集层"]
    Cap["crates/wirefin-capture\n(macOS BPF+libproc / Win Npcap+IPHelper / Replay)"]
  end

  GUI --> AIEngine
  GUI --> Analyzer
  GUI --> Cap
  GUI -. "Local IPC Socket\n(Auto Bridge)" .- MCP
  CLI --> MCP
  CLI --> Analyzer
  AIEngine --> MCP
  MCP --> Analyzer
  MCP --> Cap
  Analyzer --> Protocol
  Analyzer --> Model
  Protocol --> Model
  Cap --> Model
```

### 目录规划

```text
/Users/xiaozhu/Documents/开发/wirefin/
├── Cargo.toml                      # Rust Workspace 根配置与统一依赖版本锁
├── prototype/
│   └── wirefin-prototype.html      # 交互原型蓝图 (v7 定稿)
├── docs/
│   ├── IMPLEMENTATION_PLAN.md      # 本实施方案
│   └── CONTRIBUTING_PROTOCOLS.md   # 社区新增协议解析器开发指南
├── fixtures/                       # 确定性测试 .pcapng 样本集（供单元测试与演示）
├── crates/
│   ├── wirefin-core/               # 统一数据结构、错误定义、内存存储与索引
│   ├── wirefin-protocol/           # 纯 Rust 零拷贝协议解析（带精确字节范围）
│   ├── wirefin-analyzer/           # 流聚合、TCP 状态机、事务配对、中断诊断、pcapng IO
│   ├── wirefin-capture/            # PacketSource trait、macOS/Windows 采集与进程映射
│   ├── wirefin-ai/                 # LLM API 客户端、Agent CLI 调度器、敏感头脱敏、Keyring
│   └── wirefin-mcp/                # 基于 rmcp 的独立 Headless MCP Server + IPC Bridge
├── apps/
│   ├── wirefin-desktop/            # GPUI + gpui-component 原生桌面应用
│   └── wirefin-cli/                # 统一 CLI 二进制（mcp / inspect / capture）
└── .github/workflows/
    ├── ci.yml                      # macOS + Windows 双端编译与测试校验
    └── release.yml                 # 自动打包 macOS .dmg 与 Windows .msi/.exe
```

---

## 3. 核心数据模型与解析引擎设计

### 3.1 统一领域模型（`wirefin-core`）

核心模型从第一天起原生兼容**本机实时进程抓包**与**外部离线 `.pcapng` 文件**：

```rust
pub struct RawPacket {
    pub id: PacketId,
    pub timestamp_ns: u64,               // 原始纳秒级时间戳（绝对时钟基准）
    pub link_type: LinkType,             // Ethernet / Null(macOS lo0) / RawIP
    pub wire_len: u32,
    pub data: Bytes,                     // 零拷贝共享字节切片
    pub process: Option<ProcessInfo>,    // 实时抓包或 Wirefin 扩展 pcapng 有值；外部包为 None
    pub iface: Option<String>,
}

pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

pub enum Direction {
    Outbound,        // ↓ 本机发出 (L7 -> Wire)
    Inbound,         // ↑ 远端收到 (Wire -> L7)
    Retransmission,  // ↻ TCP 超时/快速重传或 DNS 重试
    Error,           // ✕ RST / TLS Fatal Alert / ICMP Unreachable
}

/// 严格按 L7 -> L4 -> L3 -> L2 -> L1 顺序组织的递进协议层，精确绑定原始字节偏移
pub struct LayerNode {
    pub level: LayerLevel,               // L7 | L4 | L3 | L2 | L1
    pub title: String,                   // 如 "HTTP/1.1 (Request)", "TCP (59210 -> 3000)"
    pub byte_range: Range<usize>,        // 用于右侧 Hex 联动高亮
    pub fields: Vec<FieldSpan>,
}

pub struct FieldSpan {
    pub name: String,
    pub value: String,
    pub byte_range: Range<usize>,
}
```

### 3.2 零拷贝协议解析栈（`wirefin-protocol`）

- 底层 `L2`–`L4` 基于 **`etherparse`** 实现零分配切片解析，记录每一层与关键字段的精确 `Range<usize>` 偏移量；针对 macOS `lo0` 回环网卡特别处理 `DLT_NULL`（4 字节协议族头）。
- 应用层 `L7` 首期内置并按模块化 trait（`ProtocolDissector`）组织，方便社区提 PR 扩展：
  - **DNS**（UDP/TCP 53）：提取 TxID、Flags、QNAME、Answer IP/TTL、RCODE；
  - **TLS 1.2 / 1.3**：解析 ClientHello（SNI、ALPN、Supported Versions）、ServerHello（Cipher Suite）、Alert（Level + Description 如 `40: handshake_failure`）；预留 `SSLKEYLOGFILE` 被动解密钩子；
  - **HTTP/1.1**：解析 Request Line、Headers、Status Line、JSON/文本 Body 摘要，支持直接生成 `Copy as cURL`；
  - **WebSocket / HTTP/2（二期）**：帧级识别与流复用展示。
- 所有解析器按封装顺序从外向内解析后，**输出给 UI 与 MCP 时统一翻转为自顶向下 `L7 → L4 → L3 → L2 → L1`**，实现递进展示与 Hex 精准双向联动。

### 3.3 会话链、事务配对与中断诊断（`wirefin-analyzer`）

1. **五元组归拢（`FlowChain`）**：按 `(Proto, ClientIP:Port, ServerIP:Port)` 聚合同一条连接的全部数据包，并在 DNS 查出 IP 后将紧随其后的 TCP/TLS 会话按域名关联（或独立成 DNS Flow）。
2. **阶段切分（`FlowStage`）**：自动识别并分组为 `DNS Lookup`、`TCP Handshake`、`TLS Handshake`、`HTTP #1 / #2 ...`（支持 Keep-Alive 多请求拆成独立事务阶段），精确计算每阶段起止时间与耗时。
3. **请求/响应配对（`pair_id`）**：
   - TCP 握手：`SYN ↔ SYN,ACK ↔ ACK`；
   - DNS：按 `Transaction ID` 自动配对查询与应答；
   - HTTP/1.1：按流内顺序严格配对 `Request ↔ Response`，实现悬停联动高亮与右栏 `↔ #N` 一键跳转。
4. **中断断口检测（`BreakEvent`）**：在以下场景自动于对应阶段末尾生成显性断口节点：
   - **TCP 握手拒绝**：发出 `SYN` 后收到 `RST, ACK`；
   - **传输中异常断连**：已发出 HTTP 请求但未收到完整响应前收到 `RST` / `FIN`；
   - **DNS / TCP 无响应超时**：连续重发且超过阈值（如 1.5s–2s）无回包；
   - **TLS 握手失败**：收到 `Alert (Fatal)`。
5. **`.pcap` / `.pcapng` 读写与进程保留**：使用纯 Rust 解析/写出标准 `.pcap` 与 `.pcapng`；导出时将 `ProcessInfo` 写入 `.pcapng` Custom Block（PEN 扩展块），既保持 Wireshark 100% 兼容打开，又让 Wirefin 离线重新打开时完整保留 App 进程归属。

---

## 4. 跨平台实时抓包与权限架构（macOS & Windows）

> **核心原则**：GUI 主进程**永远以普通用户权限运行**，不以 `sudo` 或管理员身份启动界面，避免拖拽文件、钥匙串、桌面集成与安全隐患。

| 能力 | **macOS（首期实机验证）** | **Windows（同期抽象 + CI 编译验证）** |
| :--- | :--- | :--- |
| **底层抓包驱动** | 系统内置 `libpcap` + `/dev/bpf*` | 运行时动态探测 **Npcap**（`wpcap.dll`），缺失时弹出一步引导而非崩溃 |
| **零门槛权限策略** | 检测 `/dev/bpf0` 可读性；不可读时提供一键安装轻量 `ChmodBPF` LaunchDaemon（一次授权，后续启动免密） | 安装 Npcap 时选择非管理员可抓包模式，或按需拉起最小特权 `wirefin-capture-helper` |
| **进程归属映射** | `libproc`（`proc_listpids` + `proc_pidfdinfo`）建立本地端口 → `(PID, AppName)` 热点缓存，新连接首包到达时即时查表补齐 | Windows IP Helper API（`GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`） |
| **高吞吐与零空转** | 独立采集线程写无锁/有界通道（`crossbeam-channel`），解析后写入内存环形缓冲（默认上限 500k 包），UI 每 **60–80ms 批合并触发一次 `cx.notify()`**，暂停或无流量时 **0% CPU** | 与 macOS 共享完全同一套缓冲与节流管道 |

---

## 5. AI 引擎与独立 Headless MCP 设计

### 5.1 独立无头 MCP Server（`wirefin-mcp`）

基于官方 Rust SDK **`rmcp`**，打包进单二进制命令 `wirefin mcp --stdio`：

- **独立运行（无需打开 GUI）**：Claude Code / Cursor / Codex 配置 `command: "wirefin", args: ["mcp", "--stdio"]` 后即可直接分析任意本地 `.pcap`/`.pcapng`，或在已授权权限下执行有界短时实时抓包；
- **GUI 自动桥接**：`wirefin mcp` 启动时自动探测本地 IPC Socket（macOS `/tmp/wirefin-<uid>.sock` / Windows Named Pipe `\\.\pipe\wirefin-<user>`）。若桌面端正在运行，自动注入实时捕获会话与当前屏幕焦点。

**暴露的核心 MCP Tools（摘要先行、按需钻取、防 Token 爆炸）：**

| Tool 名称 | 作用 | 返回粒度 |
| :--- | :--- | :--- |
| `open_capture(path)` | 离线加载 `.pcap` / `.pcapng` 文件 | 文件统计摘要（流数量、异常数、时间范围） |
| `capture_live(iface, duration_sec, bpf)` | 无头模式执行有界短时抓包 | 捕获统计与异常流列表 |
| `list_flows(filter, severity, process, limit)` | 按条件列出或搜索会话链 | 轻量索引（ID、时间、目标、协议、耗时、状态） |
| `get_flow_timeline(flow_id)` | 获取某条会话链的完整阶段、包时序与中断点 | 结构化 JSON（~200–400 tokens，不含原始 Hex） |
| `get_packet_layers(flow_id, packet_no)` | 读取单包 `L7 → L1` 字段树与脱敏后的可读 Payload | 完整协议头与关键载荷 |
| `get_packet_hex(flow_id, packet_no, offset, len)` | 按需读取指定字节区间的十六进制 | 仅用于排查自定义二进制协议 |
| `compare_flows(flow_ids[])` | 并排输出多条链的阶段耗时、握手差异与异常点 | 跨连接对比摘要 |

### 5.2 AI 双引擎与敏感数据脱敏（`wirefin-ai`）

1. **三档上下文注入**：
   - `Current`：自动注入当前 Flow 摘要（~220 tokens），若选中具体包则附带 `@pkt` 焦点；
   - `Attached (N)`：通过左栏快捷星标或右键菜单 `Add to AI Context` 挂载多条 Flow / 多个 Packet；
   - `All Flows`：只注全局索引摘要，由 AI 通过 MCP Tools 按需下钻。
2. **双执行引擎（独立分区，不混装）**：
   - **Built-in Agent 模型（LLM Providers）**：驱动 Wirefin 内置 AI 面板，采用**「协议驱动两级下拉 + Master-Detail 服务商工作台」**（参考 `t8y2/motty` 的模型管理交互并规避其已知状态坑）：
     - **顶置默认模型 Combobox**：带实时搜索过滤、最多显示 7 行可滚动，每行采用「模型主名 / 弱化服务商副标」双层排版，避免平铺长列表与重复前缀；
     - **Add / Edit Provider 两级下拉**：先选**厂商预设（Provider Preset）**（OpenAI、Anthropic、Gemini、DeepSeek、Qwen/DashScope、Moonshot/Kimi、OpenRouter、Ollama、LM Studio、`Custom`），自动填充推荐 `Base URL` 与默认**协议格式（Protocol / API Format）**（`OpenAI Chat Completions` / `OpenAI Responses` / `Anthropic Messages` / `Google Gemini GenerateContent` / `Ollama Native`）；协议字段唯一决定序列化、流式解析、Tool Calling 格式与鉴权头；
     - **表单联动与探测管理**：右侧详情区支持 `API Key`（OS Keychain / `keyring` 存储，本地无鉴权协议允许留空）、`Base URL` 实际请求终点预览、动态拉取模型列表 + `All` / `In use` 筛选 Pill + 搜索框、以及可随时取消的 **单模型 / 批量 `Probe all` 连通性探测**；
     - **状态一致性守卫**：探测取消与状态回写统一基于「当前实际展示的服务商 ID」而非裸 `selected_id`；新增/切换/删除服务商时统一走 `inspect_provider()` 重置模型搜索与筛选 Pill；高阶参数采用底部单一可折叠区域做渐进式披露。
   - **Local Agent CLI Runner（独立平级分区）**：与 Built-in LLM Provider 概念和列表解耦，自动探测本机 `claude`、`codex`、`gemini`、`opencode` 等可执行文件，按 CLI adapter 动态发现可用模型目录（不写死模型 ID，默认模型统一显示本地化「CLI 默认模型」文案而非裸 `default`），通过临时只读 `--mcp-config` 挂载 `wirefin mcp --stdio` 子进程流式返回分析结果。
3. **默认脱敏器（Secret Redactor）**：发送至云端 LLM 前，自动遮蔽 `Authorization`、`Cookie`、`Set-Cookie`、`X-Api-Key`、JWT / Bearer Token 等敏感字段（可在设置中按需关闭）。

---

## 6. GPUI 桌面端架构与组件落地（`apps/wirefin-desktop`）

基于 **`gpui` + `gpui-component`** 构建，把所有依赖封装在薄适配层中，降低上游版本升级成本：

| 界面区域 | 复用 `gpui-component` | 自研轻量 GPUI 视图 |
| :--- | :--- | :--- |
| **顶栏 & 菜单栏** | `TitleBar`、`PopupMenu`、`Button`、`Input` | 数据源切换胶囊（`Live` / `.pcapng`）、采集状态指示点 |
| **主三栏 + AI 四栏** | `Resizable` 拖拽分栏、`Scrollable` | 右栏 Packet Drawer 与 AI Pane 按需动态挂载/收起 |
| **左栏 Flow 列表** | 虚拟列表（`UniformList`） | 紧凑两行 Flow 项、悬停星标 Add-to-AI、Pinned 置顶分区、原生右键菜单 |
| **中栏层级时序流** | `UniformList`（将展开后的阶段头 + 包行 + 断口行扁平化为虚拟行数组，保持 120fps） | 原始时间戳 + 相对偏移列、垂直 `↓`/`↑` 图标、行内甘特时序条、配对高亮、单行虚线断口、包右键菜单 |
| **右栏单包详情** | `Tabs`、垂直分屏 | **`L7 → L1` 递进缩进封装树** + 底部常驻单色 **Hex + ASCII 双向联动面板** |
| **AI 面板 & Settings** | `Modal`、`Tabs`、`Select`、`TextInput` | 3 档上下文胶囊条、工具调用轨迹展示、多提供商 & Agent CLI 配置页 |

---

## 7. 分阶段实施路线图（M1 – M6）

> [!IMPORTANT]
> 采用**「核心先行、每阶段可运行可验收」**的节奏，确保不陷入长时间无法验证的深水区。

### Milestone 1：Workspace 骨架 + 首个 GPUI 原生窗口与双端 CI
- **范围**：
  - 在 `/Users/xiaozhu/Documents/开发/wirefin` 初始化 Git 与 Rust Workspace（6 个核心 crate + 2 个 app）。
  - 锁定当前兼容的 `gpui` 与 `gpui-component` 版本，跑通本地 macOS 编译启动。
  - 实现极简深/浅双主题 Token、顶栏菜单骨架、可拖拽三栏布局与快捷键绑定（`/`、`T`、`A`、`⌘,`、`Esc`）。
  - 配置 `.github/workflows/ci.yml`，从第一天起在 `macos-latest` 与 `windows-latest` 上校验核心与桌面端编译。
- **验收标准**：`cargo run -p wirefin-desktop` 弹出 Wirefin 原生深/浅色三栏窗口；`cargo test --workspace` 通过。

### Milestone 2：协议解析引擎 + 会话分析器 + 测试样本集
- **范围**：
  - 实现 `wirefin-core` 领域模型与列式内存存储。
  - 实现 `wirefin-protocol`：`L1 Frame` / `L2 Ethernet & Loopback` / `L3 IPv4/IPv6/ARP` / `L4 TCP/UDP/ICMP` / `L7 DNS/TLS/HTTP1.1`，所有字段精确带字节偏移并按 `L7 → L1` 输出。
  - 实现 `wirefin-analyzer`：`.pcap` & `.pcapng` 读写、五元组会话聚合、TCP 状态机与重传检测、阶段切分、Request/Response 配对、4 类典型中断断口生成。
  - 编写 `fixtures/` 样本生成器，产出覆盖正常 HTTP、Keep-Alive 第 2 笔 RST、DNS 超时、TCP 端口拒绝、TLS Alert 40、跨境重传的真实 `.pcapng` 测试文件。
- **验收标准**：`cargo test -p wirefin-protocol -p wirefin-analyzer` 全绿；CLI `wirefin inspect fixtures/demo.pcapng` 输出完整层级时序与断口诊断。

### Milestone 3：GPUI 核心交互完整落地（离线 `.pcapng` 完全可用）
- **范围**：
  - 将 M2 引擎接入 GPUI，以 v7 原型为信息架构基准，按真实桌面交互规范精细打磨落地（不照搬原型初稿逻辑）：
    - 左栏：按时间/应用/异常排序、协议与关键词过滤、Pin 置顶区、左栏右键菜单、隐藏/恢复 Host；
    - 中栏：层级阶段折叠、**原始时间戳 + 相对偏移**、垂直 `↓`/`↑`/`↻`/`✕` 图标、行内甘特时序条、配对高亮、中断断口、包右键菜单（含 `Copy as cURL`、`Copy Raw Hex`、单流导出 `.pcapng`）；
    - 右栏：默认收起，点击包展开 **`L7 → L1` 递进封装树（`Top` / `L7–L4` / `All`）** + 底部固定单色 **Hex + ASCII 双向联动高亮**；
    - 顶栏菜单与 Settings 窗口骨架打通（主题、时间格式、打开文件对话框）。
- **验收标准**：在桌面端直接打开任意真实 `tcpdump` / Wireshark `.pcapng` 文件流畅分析，所有交互与 v7 原型一致。

### Milestone 4：本机进程级实时抓包（macOS + Windows）
- **范围**：
  - 实现 `wirefin-capture` 统一 `PacketSource` 与后台 60–80ms 节流批推送管道。
  - **macOS**：接入 `pcap`（BPF）+ `libproc` 进程 PID/名称实时映射 + `/dev/bpf*` 权限检测与一键引导；实现 `ReplaySource` 用于压测。
  - **Windows**：实现 Npcap 动态检测与引导 + IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) 进程映射，并通过 Windows CI 编译与单测。
  - 支持将实时捕获的会话连同 `ProcessInfo` 扩展块导出为标准 `.pcapng`。
- **验收标准**：在 Mac 上点击 `Start` 实时看到 Chrome / Node / curl 等进程的流量链与阶段时序，高吞吐下 UI 流畅、暂停后空闲 CPU ≈ 0%。

### Milestone 5：Headless MCP Server + AI 对话面板与 Agent CLI 引擎
- **范围**：
  - 实现 `wirefin-mcp`（基于 `rmcp`）与 `wirefin mcp --stdio` 独立无头命令 + 本地 IPC GUI 自动桥接。
  - 实现 `wirefin-ai`：Cloud/Local LLM API 适配器（Anthropic / OpenAI / Gemini / DeepSeek / Qwen / Kimi / OpenRouter / Ollama）、**本地 Agent CLI 调度器**（Claude Code / Codex / Gemini CLI / OpenCode 自动挂载 Wirefin MCP）、敏感 Header 脱敏器、`keyring` 密钥存储。
  - 在 GPUI 中接入可停靠 AI 对话侧栏（`Current` / `Attached` / `All Flows` 3 档上下文 + 左栏星标 & 右键挂载 + 工具调用轨迹展示）。
- **验收标准**：
  1. 关闭桌面端，直接在终端或 Claude Code/Cursor 中通过 `wirefin mcp --stdio` 成功分析 `.pcapng` 文件；
  2. 打开桌面端，在 AI 面板切换 3 档上下文并用本地 Agent CLI 或 API 成功完成单流与跨流对比分析。

### Milestone 6：开源发布、性能基准与跨平台打包
- **范围**：
  - 性能压测：500k 包内存占用与 120fps 滚动基准优化。
  - 完善中英文 `README.md`、开源协议（建议 Apache-2.0 / MIT 双许可或 Apache-2.0）、`CONTRIBUTING_PROTOCOLS.md` 协议扩展模板。
  - 配置 `release.yml` 自动产出 macOS 通用 `.dmg` 与 Windows `.msi` / 便携 `.zip` 及独立 `wirefin` CLI/MCP 二进制。

---

## 8. 关键技术风险与提前规避措施

> [!WARNING]
> 以下 4 个工程风险将在 M1 和 M4 启动时第一时间验证并处理：

1. **macOS 下 GPUI 编译 Metal Shader 的工具链要求**：本机目前检测到已安装 `CommandLineTools`；部分 `gpui` 版本在 macOS 编译时需要完整 Xcode 的 `metal` 编译器（`xcrun metal`）。**应对**：M1 第一步立即验证最小 `gpui` 编译，若缺少 `metal` 编译器则明确提示安装 Xcode 或启用预编译 shader 特性，绝不拖到后期。
2. **`gpui` 与 `gpui-component` 前 1.0 版本耦合**：**应对**：在 Workspace 根 `Cargo.toml` 精确锁定兼容版本，并在 `apps/wirefin-desktop/src/ui_kit/` 封装一层极薄的控件与主题抽象，将框架变更隔离在局部。
3. **Windows Npcap SDK 链接与运行时缺失**：**应对**：Windows 构建通过 `wpcap` delay-load（延迟加载）避免用户未装 Npcap 时双击闪退，允许零驱动直接打开 `.pcapng`，仅在点击实时抓包时友好引导安装 Npcap。
4. **短生命周期进程（如 `curl`）PID 反查竞态**：`curl` 发完包几十毫秒就退出，延迟查表可能查不到 PID。**应对**：在抓包线程看到新五元组首包（`SYN` 或首个 UDP 包）时立即触发毫秒级 `libproc`/IPHelper 快照反查并缓存到该 `FlowChain`，最大程度捕获短命进程归属。

---

## 确认与下一步

请审阅这份实施方案（同步保存在 `/Users/xiaozhu/Documents/开发/wirefin/docs/IMPLEMENTATION_PLAN.md`）。如果你确认没有需要调整的地方，我将立刻执行 **Milestone 1**：初始化 `/Users/xiaozhu/Documents/开发/wirefin` 的 Git 仓库与 Rust Workspace 骨架，并验证本机 `gpui` + `gpui-component` 编译，跑通 Wirefin 的第一个原生桌面窗口！

---

## 9. Wireshark 核心排障功能复刻路线图（2026-12-20 新增）

原则：**精选复刻高频排障能力**，保持 Wirefin「会话链（`FlowChain`）+ 阶段时序（`TIMEFLOW`）+ 异常高亮 + AI 排障」的轻快定位，不做全量数千种冷门协议解剖器或 Lua 插件体系。

### 第一档：高价值、低成本（优先落地）
- [x] **Follow TCP / HTTP Stream（追踪流）**：按时序拼接单条 `FlowChain` 双向载荷，蓝/绿区分 `Client → Server` 与 `Server → Client`，支持文本 / Hex 切换与一键复制；入口位于会话右键菜单与 `TIMEFLOW` 顶栏。
- [x] **轻量 Display Filter（显示过滤表达式）**：在现有 `FLOWS` 搜索框支持常用 Wireshark 语法（`ip.addr ==`、`ip.src ==`、`ip.dst ==`、`tcp.port ==`、`udp.port ==`、`tcp.flags.reset == 1`、`tcp.analysis.retransmission`、`frame.len >`、`http.status >=`），带语法合法/错误边框提示。
- [x] **Expert Information（专家信息汇总）**：跨所有会话聚合 `RST`、断口、重传、高延迟（`Δt >= 100ms`）、TLS/DNS/HTTP 错误，提供可点击直达故障包的汇总面板。

### 第二档：中成本、大文件效率跃升
- [x] **Endpoints / Protocol Hierarchy（统计摘要）**：展示各协议包数/字节占比、Top 通信 IP/端口及异常率。
- [x] **右键 `Copy as ...` 与按筛选导出**：补充 `Copy Payload Text`、`Copy Hex Stream`、`Copy Field Value` 及「导出当前筛选结果（.pcapng）」。
- [x] **单流 TCP 趋势图（RTT / Window / 吞吐）**：基于 `rel_ns`、`delta_prev_ns`、`wire_len` 与 TCP 字段绘制轻量抖动/阻塞曲线。

### 第三档：高成本、按需启动
- [x] **TLS / 国密解密（导入 `SSLKEYLOGFILE`）**（支持按流覆盖 / 顶部 `工具 → TLS密钥` 默认密钥、原生文件选择器、`ClientHello` 匹配、跨 TCP 分片重组、`Follow Stream` 与报文详情明文卡片；纯 Rust 覆盖 TLS 1.3 `AES-128/256-GCM` / `ChaCha20-Poly1305` / `TLS_SM4_GCM_SM3`、TLS 1.2 `AES-128/256-GCM` / `ChaCha20-Poly1305` 及 TLCP `ECC_SM4_GCM_SM3` / `ECC_SM4_CBC_SM3`）
- [x] **捕获过滤器（BPF 表达式）**

### 明确不复刻
- 数千种冷门协议解剖器（只深耕 `Ethernet / IPv4 / IPv6 / TCP / UDP / DNS / HTTP / TLS / QUIC`）。
- Lua 脚本插件体系与老式 Qt 多窗口堆叠布局。
