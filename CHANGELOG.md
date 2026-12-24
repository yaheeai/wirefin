# Changelog / 更新日志

All notable changes to **Wirefin** are documented in this file.  
本文件记录 **Wirefin** 每个正式版本的主要功能新增、问题修复与体验改进。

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
