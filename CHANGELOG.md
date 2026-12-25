# Changelog / 更新日志

All notable changes to **Wirefin** are documented in this file.  
本文件记录 **Wirefin** 每个正式版本的主要功能新增、问题修复与体验改进。

---

## [v0.1.7] - 2026-12-25

### Features / 新增功能
- **路由与网络控制面全协议深度拆包（Routing & Control Plane Dissection）**：
  - **OSPFv2 / OSPFv3**（IP Proto 89）：完整解析 Hello（掩码、Hello/Dead 间隔、DR/BDR、活跃邻居）、DBD（Interface MTU、Init/More/Master 标志、DD Seq）、LSR、LSU（LSA 类型分布）、LSAck 及 `Area 0.0.0.0 (Backbone)` 标注。
  - **BGP-4**（TCP 179 + 端口无关 16×`0xFF` 识别）：支持单包多条合并报文、OPEN（含 Cap 65 4 字节 ASN 与 MP-BGP AFI/SAFI/GR/RR）、UPDATE（撤销/通告 CIDR、`ORIGIN`、`AS_PATH`、`NEXT_HOP`、`MED`、`LOCAL_PREF`、`COMMUNITY`、`MP_REACH/UNREACH`）、KEEPALIVE、ROUTE-REFRESH，以及 **NOTIFICATION 红标告警**（`BGP NOTIF` + RFC 错误码/子码语义）。
  - **IS-IS**（IEEE 802.3 LLC `FE:FE:03` + NLPID `0x83`）：打通无 IP 头的 L2/OSI 帧入流，解析 LAN/P2P IIH、L1/L2 LSP（含 Overload / Purge 告警）、CSNP/PSNP 与 Area/Dynamic Hostname/IPv4·IPv6 可达性/认证（脱敏）/P2P 三次握手等 TLV。
  - **BFD、VRRP、EIGRP、GRE、IPsec (ESP/AH)、PIM、LLDP、STP/RSTP、ICMP/ICMPv6、IGMP、ARP**：全部升级为独立协议识别与深度拆包，不再笼统归类为 `OTHER`；支持 BFD `Down` 红标告警、VRRP `Priority 0` 主备切换告警、专家信息新增「路由」分类，以及 L2 MAC 流向与无 `:0` 端口后缀的干净帧概览展示。
- **Wireshark 级 L1–L7 拆包与音视频闭环（Wireshark-Grade L1–L7 & SDP → RTP/PS）**：
  - **L1–L4 & DNS 全维度补齐**：L1 `Protocols in Frame` / 截断告警；L2 EtherType 语义名、VLAN PCP/DEI、45+ MAC OUI 厂商与完整 ARP；IPv4 `DF`/`MF`/Fragment Offset/DSCP·ECN 与 RFC 1071 校验和验证；IPv6 Traffic Class/Flow Label/扩展头；TCP `ECE`/`CWR` 与完整 Options（MSS/WScale/SACK/Timestamps）；DNS `SRV`/`NAPTR`/`CNAME`/`TXT`/`MX`/`SOA`/`EDNS0 OPT` 与 `RCODE` 名称。
  - **TCP 流内衍生分析、TLS 取证与 SDP → RTP/RTCP/GB28181 PS 关联**：自动计算 `Relative Seq/Ack`、`Calculated Window`、`Bytes in Flight`、`Initial RTT (iRTT)`、`ACKs Frame #N`、重传/乱序与 L7 `Request in Frame` / `Response Time`；纯 Rust MD5 **JA3 指纹**与 X.509 服务端证书摘要（含过期告警）；从 SIP/SDP 自动关联 UDP RTP/RTCP 与 RFC 4571 `TCP/RTP/AVP` 国标 PS/H.264 媒体流，统计 RFC 3550 丢包率与抖动并在流列表跨流联动高亮。
- **混合式 Tab 条件胶囊搜索框与完整 Wireshark 语法（Hybrid Filter Chips & Search Bar）**：
  - 输入任意完整条件后按 **`Tab`** 自动生成可删除胶囊（`Shift+Tab` 强制 `OR`，空框 `Backspace` 退回编辑），智能为互斥协议（如 `arp` + `icmp`、`ospf` + `bgp`）默认切换 **`OR`**、不同维度默认 **`AND`** 且支持单击随时切换；100% 兼容原生 Wireshark 表达式。
  - 补齐递归下降 **括号分组**、英文关键字别名（`and`/`or`/`not`/`eq`/`ne`/`gt`/`ge`/`lt`/`le`）、集合匹配 `in { ... }` 及 `ipv6` / `duration` / `frame.number` / `payload contains` 维度。
  - 右侧静态 `规则生效` 改为可点击的 **「搜索」按钮**（编辑草稿与生效过滤分离，不中途闪烁清空流列表），新增实时抓包上下文补全（自动提取真实 IP/端口/域名/Call-ID/SSRC/JA3）、持久化「最近搜索」与 5 个一键排障模板。

### Improvements & Fixes / 体验优化与修复
- **详情页整体展示重构**：JSON / 载荷框改为有界高度（`220px` ↔ `460px`）+ 真实可拖拽滚动条 + 一键折叠；移除协议层内嵌滚动条并改为「核心与异常字段直出 + 次要字段一键展开/收起」，支持在 **设置 → 视图** 中配置默认展开或收起，并在 Hex 命中折叠字段时自动展开高亮；Hex 面板改为小帧自适应高度 + 一键折叠，消除底部空白浪费。
- **左栏协议筛选防拥挤 & 视图设置精简**：左栏快捷筛选栏升级为固定 5 槽（`全部 | 异常 | HTTP | HTTPS | 更多 ▾`），「更多」下拉按实时流计数动态收纳所有已捕获协议；移除「设置 → 视图」中的旧版冗余样本卡片。
- **AI 助手交互优化**：思考过程与工具执行改为无框轻量披露样式并在回答开始/完成后自动折叠，压缩底部输入框高度一半，每条回答下方新增复制按钮与相对时间戳。
- **CI / Release 稳定性**：修复 Windows CI `updater` 单测与 Gitea Push Mirror 重复触发同 Tag Release 工作流的问题（新增 `concurrency` 并发去重），并修正 `v0.1.6` 打包时应用内版本号未递增的问题。

---

## [v0.1.5] - 2026-12-24

### Features / 新增功能
- **全面支持端口无关的 SIP / SDP 协议解析与会话关联（#2）**：
  - **Port-Agnostic SIP (RFC 3261) & SDP (RFC 4566 + GB/T 28181)**：基于报文内容识别而非固定端口，原生支持 **UDP/5088**、UDP/5060 等任意端口、TCP 流重组（含 `Content-Length` 分帧与 RFC 5626 CRLF 心跳跳过）及 TLS / 国密 TLCP 解密明文二次解析。
  - **完整协议与载荷解码**：解析全部标准 SIP 方法与 `1xx`–`6xx` 响应、头部折行与 RFC 3261 短头名（`v`/`f`/`t`/`i`/`m`/`c`/`l` 等），支持独立 `L7 SDP` 协议层（点击 `m=`/`a=rtpmap`/`y=` 直接联动高亮 Hex）与结构化 SDP JSON（多路音视频媒体、RFC 3551 静态负载、`rtpmap`/`fmtp`/ICE/方向，以及国标 GB/T 28181 `y=` SSRC、`f=` 格式、`Application/MANSCDP+xml` 与 `multipart/mixed`）。
  - **事务配对、跨流关联与异常告警**：按 `Call-ID` + `CSeq` + `Via branch` 配对双向请求与临时/最终响应（`100 → 180 → 200`）并计算 RTT；支持 UDP SIP 重传与超时断口检测、区分正常 Digest 鉴权挑战（`401`/`407`）与 `4xx`/`408`/`5xx`/`6xx` 异常；桌面端流列表新增**跨流 `Call-ID` 会话联动高亮**与右键「按 Call-ID 筛选会话」。
  - **搜索、过滤、AI 与 MCP/CLI 全链路同步**：显示过滤支持 `sip`、`sips`、`sdp`、`sip.method`、`sip.status`、`sip.call_id` 及自动补全（修复输入裸协议名遮蔽子字段的问题），支持直接粘贴 `Call-ID` 自由检索；新增 `SIP` 快捷筛选胶囊与 BPF 预设；AI 脱敏新增 SDP SRTP `a=crypto:... inline:<key>` 与内联 Digest `response` 掩码；全部 16 个 MCP 工具与 CLI 原生支持 UDP/TCP SIP 事务取证与跨流 `Call-ID` 关联。

### Fixes & Security Hardening / 修复与安全加固
- **跨平台安全与可靠性增强**：MCP 随机 Bearer Token 切换至操作系统级 CSPRNG（`getrandom`）；桌面端设置（`settings.json`）与 AI 会话文件改用原子临时文件 + 私密权限 `0o600` 落盘；修复 AI 服务商「测试连接」并发重入与过期结果覆写；完善 DSH 旧版无标记配置卸载与 MCP/CLI 实时抓包异常透传。
- **Follow Stream 与 Windows CI 修复**：修复多层 L7（`SDP + SIP`）报文在追踪流文本模式下仅截取内层载荷的问题；修复 Windows CI 单元测试 `cli_detect` 模拟可执行文件未带 `.exe` 后缀的断言失败。

---

## [v0.1.4] - 2026-12-24

### Desktop & OS Integration / 桌面端与系统集成修复
- **全平台右键打开 & 拖放 `.pcap/.pcapng` 修复**：接入 Windows/Linux 启动参数与 macOS `application:openURLs:`（含 UTF-8 路径解码与冷启动竞态修复）；修复 Windows 安装后提权触发 UIPI 拦截拖放（`runasoriginaluser`）以及 GPUI 键盘模态吞掉拖放的问题，新增全窗口拖放提示层与 macOS UTI / Windows `OpenWithProgids` 注册。
- **搜索栏中文过滤崩溃修复**：修复过滤表达式输入中文（如 `host contains 中文`）时 UTF-8 字节切片 Panic；移除重复 `Root` 包装，补齐悬浮 AI 拖出窗外松手与 `Esc` 兜底，并将 AI「测试连接」改为后台异步执行不再阻塞主线程。
- **自动更新器加固**：支持自动读取 GitHub Release `digest` 与 `SHA256SUMS.txt` 执行真实 SHA-256 校验；修复 `"darwin"` 误匹配 Windows 资产的问题；修复取消下载竞态及 Linux 打开安装包后误退出应用的问题。
- **实时抓包错误上报与状态清理**：抓包启动失败或网卡中途断开时立即停止并在界面提示错误；切换抓包文件/重抓时彻底清理旧流密钥与置顶状态；Linux `.deb` 补齐 `libxcb*`、`libxkbcommon-x11-0` 与 `curl` 运行依赖。

### Capture, Protocol & Analyzer / 抓包与协议深度引擎修复
- **Linux `any` / VPN TUN / VLAN / TSO 全链路修复**：新增 `DLT_LINUX_SLL` (113)、`DLT_LINUX_SLL2` (276)、`DLT_LOOP` (108)、`DLT_RAW` (12) 及 802.1Q/802.1ad VLAN 帧解析；支持 Windows 回环 IPv6（`AF_INET6=23`）与 IPv6 扩展头；修复网卡 TSO/GSO 卸载（IPv4 `Total Length=0` / IPv6 `Payload Length=0`）导致出站 TCP 载荷丢失的问题。
- **畸形包防崩溃与安全加固**：修复 5 字节 PostgreSQL `D`/`C` 越界 Panic、Oracle TNS 非 ASCII 错误码 UTF-8 切片 Panic 与嵌套描述符无限递归栈溢出；修复 macOS `ChmodBPF` 提权安装 `/tmp` TOCTOU 隐患。
- **协议解析与 PCAPNG 导出精度提升**：`.pcapng` 导出保留原始 `LinkType`（支持多接口 IDB）并将 DSB 密钥块写入包前，支持 `SPB`、二进制时间精度与 `if_tsoffset`；修复 MySQL 空字符串首列行误截断、HTTP/1.1 `100 Continue`/`HEAD` 配对错位、HTTP/2 动态表过早淘汰、Kafka `ApiVersions` v3+ 头偏移以及国密 TLCP 1.1 阶段归类。

### AI Assistant, MCP Server & CLI / AI 助手、MCP 与 CLI 修复
- **Windows AI & MCP 全面兼容**：修复 Windows 下 `ai_settings.json` 无法读写（补齐 `APPDATA`/`USERPROFILE`）、npm `.cmd` CLI 传多行参数失败、MCP 安装写入 `\\?\` 路径前缀问题；HTTP AI 请求体改由私密临时文件传递，突破命令行长度上限并避免进程列表泄露载荷。
- **AI 工具调用与脱敏修复**：修复 `<wirefin_tool>` 含 `/` 属性解析死循环、对齐内置 AI 提示词与 MCP 参数名并补全参数别名；补强 JSON 引号内 `Bearer` / `Authorization` / 内联 JWT 与流标题脱敏；修复流式响应中途吞错与取消挂死。
- **MCP 协议与安装器加固**：HTTP MCP 改为并发工作线程、修复 `Origin` 校验绕过与 `127.0.0.2` 误拒、支持标准 `ping` 与 stdio 批处理、JSON 解析器支持 UTF-16 Emoji 代理对并消除 O(N²) 验 UTF-8；修复 Codex `config.toml` / DSH 安装器边界与 `install-mcp.sh` 自循环软链删毁二进制的隐患；修复 `wirefin search`、`wirefin inspect --limit` 与 `wirefin mcp --http ::1`。

### Compliance & Release Automation / 合规与发版流水线
- 新增 [THIRD_PARTY_NOTICES.md](https://github.com/yaheeai/wirefin/blob/main/THIRD_PARTY_NOTICES.md) 并随全平台安装包分发；完善中英双语 README 的 Windows Npcap / SmartScreen、Linux `setcap`、零遥测与 AI 脱敏边界及合法使用声明；发布工作流自动提取 `CHANGELOG.md` 写入 GitHub Releases 正文。

---

## [v0.1.3] - 2026-12-24

### Fixes / 问题修复
- **Windows 标题栏右侧按钮点击失效**：为顶栏工具按钮与容器显式设置鼠标事件遮挡，修复 Windows `TitleBar` 拖拽区域（`WindowControlArea::Drag`）吞掉 AI、主题、设置、GitHub 按钮点击的问题。
- **Windows Titlebar Toolbar Clicks**: Occluded toolbar buttons and titlebar action containers from `WindowControlArea::Drag` so clicks on Windows fire reliably.

### Improvements / 体验改进
- **Windows 安装向导 Npcap 智能引导**：Inno Setup 安装程序仅在检测到本机未安装 Npcap（`wpcap.dll`）时，才在完成页勾选提供一键跳转下载 Npcap，避免重复打扰已装驱动用户。
- **Smart Npcap Prompt in Windows Installer**: Inno Setup now shows a post-install link to download Npcap only when `wpcap.dll` is absent on the machine.

---

## [v0.1.2] - 2026-12-24

### Features / 新增功能
- **Wireshark 级全平台网卡友好名称与主 IP 展示**：
  - **macOS**：直接解析系统 `NetworkInterfaces.plist` 与内核接口前缀，清晰呈现 `Wi-Fi: en0`、`Tunnel (System Services, VPN): utun0`、`Apple Wireless Direct Link: awdl0` 等名称。
  - **Windows**：通过注册表读取真实网络连接名与硬件描述（如 `WLAN`、`以太网`），与 Npcap 驱动动态加载协同工作。
  - **Linux**：自动识别无线接口、容器网桥与 VPN 隧道。
  - 三端统一在网卡列表（桌面端 / CLI / MCP）展示过滤链路本地噪音后的主 IPv4/IPv6 地址。
- **全新「关于与更新」设置页 & 顶栏 GitHub 入口**：
  - 设置侧栏底部新增可点击「关于」入口（有新版本时带绿色角标），集成版本/平台/构建信息一键复制、更新源配置、自动检查更新开关及开源社区链接；顶栏右上角新增 GitHub 仓库快捷图标。
- **Windows 原生体验与 Npcap 实时抓包**：
  - 实现 Windows 动态加载 Npcap（`<System32>\Npcap\wpcap.dll` + 回退路径），无需 WinPcap 兼容模式即可实时抓全网卡流量。
  - 启用 GUI 子系统并隐藏后台子进程窗口，彻底消除 Windows 启动时的黑色控制台窗口。

### Fixes / 问题修复
- **自动更新检查与 macOS 无感升级**：新增启动后 2 秒立即检查与每 4 小时后台静默检查；加固 macOS 就地 DMG 原子覆盖流程，杜绝升级时弹出 Finder 拖拽窗口。
- **权限弹窗排版**：修复 Windows 网卡权限提示文案过长溢出的问题，并新增「下载 Npcap」快捷按钮。

---

## [v0.1.1] - 2026-12-24

### Features / 新增功能
- **全平台原生安装包**：新增 macOS `.dmg`、Windows 一键安装向导 `setup.exe`（Inno Setup，支持 `PATH` 与 `.pcap/.pcapng` 文件关联）以及 Linux `.deb` 安装包。
- **无感自更新能力**：实现 macOS / Windows 桌面端自动下载、SHA-256 校验与就地重启覆盖升级。
- **合规与精简**：新增 Apache-2.0 `NOTICE` 版权声明，精简未使用的品牌高分辨率源文件。

### Fixes / 问题修复
- **CI/Release Runner 兼容**：恢复 GitHub Actions macOS 工作流至 `macos-latest`，解决 Runner 标签不受支持导致的构建取消问题。

---

## [v0.1.0] - 2026-12-23

### Highlights / 首个开源版本亮点
- **高性能 Rust + GPUI 原生桌面工作台**：三栏实时取证视图（流列表 / TIMEFLOW 报文流 / 协议树与专家诊断），支持深浅色主题与中英双语切换。
- **深度多协议解析**：内置 Ethernet、IPv4/IPv6、TCP/UDP、DNS、TLS/QUIC、HTTP/1.1 & HTTP/2 (HPACK)、WebSocket、gRPC、MySQL、PostgreSQL、Redis、Kafka、Oracle TNS 等深度取证能力，支持 TCP 流重组。
- **AI 分析助手 & 双模式 MCP**：支持桌面端多轮工具调用自主下钻分析，提供仅本地回环 HTTP 与免启动 `stdio` 双模式 MCP Server，支持跨客户端一键安装与无头抓包。
- **全平台发布矩阵**：覆盖 macOS (`arm64` / `x86_64`)、Windows (`x86_64`) 与 Linux (`x86_64` / `arm64`)，支持跨平台原生文件框、剪贴板与 `libpcap` 实时抓包。
