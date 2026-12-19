# Wirefin

用 Rust 重写的网络抓包与排障工具。它不以一维包表为中心，而是把数据包归拢成**会话链**，按 DNS → TCP → TLS → HTTP 的阶段顺序展示双向时序，并标出请求/响应的配对与中断断口。

> 当前进度：**Milestone 1 — Workspace 骨架与首个 GPUI 原生窗口**。抓包、协议解析、AI 与 MCP 尚未接入；桌面端目前只展示三栏空状态与主题切换。

## 文档

- [技术架构与分阶段实施方案](docs/IMPLEMENTATION_PLAN.md)
- [交互原型 v7](prototype/wirefin-prototype.html)

## 目录结构

```text
crates/
  wirefin-core       统一领域模型与内存存储（占位）
  wirefin-protocol   L1–L7 协议解析（占位）
  wirefin-analyzer   流聚合、事务配对与中断诊断（占位）
  wirefin-capture    跨平台抓包与回放数据源（占位）
  wirefin-ai         LLM / Agent CLI 适配与脱敏（占位）
  wirefin-mcp        Headless MCP Server 与 GUI 桥接（占位）
apps/
  wirefin-desktop    GPUI 原生桌面端
  wirefin-cli        命令行入口（骨架）
docs/                实施方案与设计文档
prototype/           交互原型
```

## 本地运行

需要 Rust 1.100 或更新的稳定工具链（GPUI 0.3.0 使用了该版本起才稳定的 API）。

```bash
# 桌面端
cargo run -p wirefin-desktop

# 命令行
cargo run -p wirefin-cli -- --version

# 全部测试
cargo test --workspace
```

桌面端骨架的快捷键：

| 按键 | 作用 |
| :--- | :--- |
| `/` | 聚焦左栏搜索框 |
| `T` | 切换深色 / 浅色主题 |
| `A` | 显示 / 收起 AI 面板占位 |
| `⌘,`（macOS）/ `Ctrl+,` | 打开设置浮层 |
| `Esc` | 关闭设置浮层 |

单键快捷键在输入框聚焦时不会触发，避免干扰输入。

界面回归验证可开启 GPUI Kit 的测试驱动（仅 debug 构建生效，正式构建不含）：

```bash
cargo build -p wirefin-desktop --features gpui-kit/driver
GPUI_KIT_DRIVER=socket:/tmp/wirefin-driver.sock ./target/debug/wirefin-desktop

# 另一个终端里逐行发送命令，每条命令返回一行 JSON
printf 'windows\nkey t\nscreenshot /tmp/wirefin.png\nquit\n' | nc -U /tmp/wirefin-driver.sock
```

## 状态

- [x] M1：Rust Workspace 骨架、GPUI 首个原生窗口、双端 CI 配置
- [ ] M2：协议解析引擎、会话分析器与测试样本集
- [ ] M3：GPUI 核心交互（离线 `.pcapng` 可用）
- [ ] M4：本机进程级实时抓包（macOS + Windows）
- [ ] M5：Headless MCP Server、AI 对话面板与 Agent CLI 引擎
- [ ] M6：开源发布、性能基准与跨平台打包

## 许可

Apache-2.0，见 [LICENSE](LICENSE)。
