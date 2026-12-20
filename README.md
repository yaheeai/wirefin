# Wirefin

用 Rust 重写的网络抓包与排障工具。它不以一维包表为中心，而是把数据包归拢成**会话链**，按 DNS → TCP → TLS → HTTP 的阶段顺序展示双向时序，并标出请求/响应的配对与中断断口。

## 文档

- [技术架构与分阶段实施方案](docs/IMPLEMENTATION_PLAN.md)
- [协议解析扩展指南](CONTRIBUTING_PROTOCOLS.md)
- [交互原型 v7](prototype/wirefin-prototype.html)

## 目录结构

```text
crates/
  wirefin-core       统一领域模型、筛选与选区状态机
  wirefin-protocol   L1–L7 零拷贝协议解析（精确字节偏移，L7 → L1 输出）
  wirefin-analyzer   .pcap / .pcapng 读写、会话链聚合、阶段切分与断口诊断
  wirefin-capture    跨平台抓包抽象（macOS 原生 libpcap + libproc 进程归因）
  wirefin-ai         脱敏摘要器、Motty 风格配置、JSON 持久化、HTTP/CLI 请求构造
  wirefin-mcp        无头 MCP Server（stdio JSON-RPC 2.0，6 个分析工具）
apps/
  wirefin-desktop    GPUI 原生桌面端（三栏布局 + AI 侧栏 + 状态栏 + 设置工作台）
  wirefin-cli        命令行工具（inspect / gen-fixture / interfaces / capture / mcp）
docs/                实施方案与设计文档
fixtures/            内置演示抓包样本（demo.pcapng）
prototype/           交互原型
```

## 本地运行

需要 Rust 1.100 或更新的稳定工具链（GPUI 0.3.0 依赖该版本稳定 API）。如果系统同时装了 Homebrew Rust 与 `rustup`，建议显式指定 `rustup` 工具链：

```bash
export RUSTC="$(rustup which --toolchain stable rustc)"
export CARGO="$(rustup which --toolchain stable cargo)"
export RUSTDOC="$(rustup which --toolchain stable rustdoc)"

# 桌面端
"$CARGO" run -p wirefin-desktop

# 全部测试
"$CARGO" test --workspace
```

### CLI 与 MCP 常用命令

```bash
# 查看离线抓包文件的分层时序与断口诊断
"$CARGO" run -p wirefin-cli -- inspect fixtures/demo.pcapng

# 列出可用网卡
"$CARGO" run -p wirefin-cli -- interfaces

# macOS 实时抓包（需要 BPF 权限，如 sudo 或 ChmodBPF）
"$CARGO" run -p wirefin-cli -- capture --iface en0 --duration 10 --out pcapng/live.pcapng

# 启动 Headless MCP Server（stdio JSON-RPC 2.0）
"$CARGO" run -p wirefin-cli -- mcp --stdio --file fixtures/demo.pcapng
```

## 桌面端快捷键

| 按键 | 作用 |
| :--- | :--- |
| `/` | 聚焦左栏搜索框 |
| `P` | 置顶 / 取消置顶当前会话 |
| `T` | 切换深色 / 浅色主题 |
| `A` | 显示 / 收起 AI 助手面板 |
| `⌘,`（macOS）/ `Ctrl+,` | 打开设置工作台 |
| `Esc` | 按优先级关闭菜单 / 弹窗 / Hex 锁定 / 包详情抽屉 |

单键快捷键在输入框聚焦时不会触发，避免干扰输入。

## 当前进度

- [x] M1：Rust Workspace 骨架、GPUI 原生窗口、双端 CI（`.github/workflows/ci.yml`）
- [x] M2：`L1–L7` 协议解析引擎、会话分析器、断口诊断与 `fixtures/demo.pcapng`
- [x] M3：GPUI 离线分析主界面（过滤/排序/置顶、甘特时序、配对跳转、`L7→L1` 树 + Hex/ASCII 联动、raw hex / cURL 导出辅助）
- [~] M4：macOS 原生 `libpcap` + `libproc` 进程级抓包（CLI 已实测通过；桌面端实时抓包入口与 Windows Npcap 后端待补齐）
- [~] M5：Headless MCP Server（6 工具）、脱敏摘要、可编辑设置工作台、JSON 持久化（`~/.config/wirefin/ai_settings.json`）、HTTP 请求构造与无 Shell CLI 运行器已就绪（桌面端实时流式对话与 `keyring` 待接入）
- [ ] M6：500k 包性能压测与跨平台 `.dmg` / `.msi` 自动发布

## 许可

Apache-2.0，见 [LICENSE](LICENSE)。
