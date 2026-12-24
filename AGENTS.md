---
description: Wirefin workspace rules covering Git auto-commit with bilingual summaries, Rust toolchain & release builds, macOS HIG desktop UI standards, and ROI-based Neon/Helium delegation.
---

# Wirefin Project Rules / Wirefin 项目开发规范

## 1. Git Workflow / Git 自动提交规范

- **Auto-Commit Every Change**：每次改动并验证通过后，自动执行 `git add` 与 `git commit`（不等待用户再次提醒），保持工作树干净。
- **Bilingual Commit Messages**：所有 commit 摘要与要点尽量使用**中英双语**格式，例如：
  - `feat(desktop): <English summary> / <中文摘要>`
  - `fix(capture): <English summary> / <中文摘要>`
- **Release Notes Discipline**：每次打新版本 Tag（`vX.Y.Z`）之前，**必须先在根目录 `CHANGELOG.md` 补充对应的 `## [vX.Y.Z]` 中英双语更新日志**；GitHub Release 工作流会通过 `scripts/extract-release-notes.sh` 自动提取该章节作为 Release 正文，并同步展示在桌面端「检查更新」弹窗中。

## 2. Rust Toolchain & Build Verification / 工具链与编译验证

- 本项目要求 Rust `1.100+`（Edition 2024，`unsafe_code = "forbid"`）。当本机同时安装了 Homebrew Rust 与 `rustup` 时，必须显式使用 `rustup` stable 工具链运行 `cargo`、`RUSTC` 和 `RUSTDOC`：
  ```bash
  export RUSTC="$(rustup which --toolchain stable rustc)"
  export RUSTDOC="$(rustup which --toolchain stable rustdoc)"
  export CARGO="$(rustup which --toolchain stable cargo)"
  "$CARGO" test --workspace
  ```
- **Desktop Release Sync**：每次修改 `apps/wirefin-desktop` 后，除跑全量 `cargo test --workspace` 外，**必须同步编译 `--release`**（`"$CARGO" build --release -p wirefin-desktop`），确保 `target/release/wirefin-desktop` 始终为最新可直接运行的客户端二进制。

## 3. Desktop UI Design & Engineering Rules / 桌面端 UI 规范

- 以 `docs/UI_DESIGN_SPEC.md` 作为唯一视觉与交互事实来源，新增任何页面、面板、菜单或弹窗均须复用：
  - `apps/wirefin-desktop/src/ui_tokens.rs`（7 级整数 pt 字阶 `FONT_*`、同心倒角 `RADIUS_*`、4px 间距网格 `SPACE_*`、统一 `UiPalette` 与 `apply_wirefin_theme`）
  - `apps/wirefin-desktop/src/ui_kit/`（`modal`、`menu`、`button`、`badge`、`panel`、`icon`）
- **Hard Guardrails（单测自动拦截）**：
  - 禁止在业务视图和 `ui_kit/` 中出现 `.text_xs()` / `.text_sm()` / `.text_base()` / `.text_lg()`、裸 `.text_size(px(...))`、裸 `.rounded(px(...))`、裸 `hsla(...)` 或旧 `tokens::TEXT_*`。
  - 禁止使用 Emoji 或杂乱 Unicode 符号作为结构化控件图标；统一使用 `gpui_kit::assets::AllAssets` + `IconName` Lucide 矢量图标。
  - 提交前须确保 `ui_tokens::tests::desktop_views_comply_with_ui_design_spec` 通过。
- **Cross-Platform Menus & Highlight / 跨平台菜单与高亮**：
  - 顶层应用菜单统一定义在 `apps/wirefin-desktop/src/app_menus.rs`：**macOS** 放在 Apple 系统原生顶部菜单栏（`cx.set_menus`，窗内 TitleBar 不放冗余文本菜单）；**Windows / Linux** 在窗内 TitleBar 左侧通过 `AppMenuBar`（读取 `GlobalState::app_menus`）锚定渲染，严禁写死下拉菜单坐标。
  - 在 `bind_app_keys` 中，所有挂入应用菜单栏的动作必须先注册带 `cmd-`/`ctrl-` 修饰键的快捷键，再注册单键工作区快捷键（`a`/`t`/`/`），防止 macOS AppKit 拦截输入框内的字母输入。
  - GPUI 自绘菜单与右键菜单悬停高亮统一采用 **Apple 系统蓝底白字**（`pal.primary` 背景 + `pal.primary_fg` 纯白前景，含图标与右侧快捷键同步反白）；危险项采用红底白字。
  - 「文件」菜单仅保留打开与导出操作；清空捕获归入「捕获」菜单。
  - macOS 原生 `NSMenu` 通过 `validateMenuItem:` 调用 GPUI `is_action_available` 动态判定启用/置灰状态；所有依赖当前上下文状态的菜单动作必须在根视图按条件 `.when(..., |el| el.on_action(...))` 注册，并与 `AppMenuState` 的 `disabled` 保持 100% 一致，确保无意义的菜单项在 macOS 与 Windows/Linux 上均自动置灰。
- **Capture UX & i18n / 抓包交互与国际化**：
  - 首页已明确标注网卡名的按钮（如「开始抓包 (en0)」）及快速网卡行，权限就绪时点击直接启动抓包；顶栏通用菜单「捕获 → 开始实时抓包… (`⌘R`)」未指定端口，停止态点击应弹出网卡与 BPF 选择窗，运行态点击直接停止抓包。网卡状态统一展示为等宽对齐的 `UP` / `DOWN`。
  - 任何词条增改须同时维护 `apps/wirefin-desktop/locales/zh-CN.json` 与 `en-US.json` 的 100% 键一致（确保 `i18n::tests::locale_dictionaries_have_full_key_parity` 通过）。
- **GPUI Rounded-Container Clipping / 圆角容器内嵌倒角**：
  - GPUI 的 `overflow_hidden()` 仅按矩形裁切，不按父容器圆角裁切子元素背景。所有贴边着色的子元素（如 `modal_header_bar`、`modal_footer_bar`、设置侧栏、协议层标题栏、堆叠卡片首行及主题预览图）必须显式设置同心内圆角（`12px` 弹窗内用 `RADIUS_MODAL_INNER (11px)`，`8px` 卡片内用 `RADIUS_MD`，`6px` 容器内用 `RADIUS_SM`），杜绝顶角或底角露出方形白边。
- **Unified Packet Diagnostics / 报文诊断同源与精简展示**：
  - 中栏 TIMEFLOW 延迟/异常色标、右栏 Packet Inspector 提示与专家信息统一复用 `apps/wirefin-desktop/src/expert_info.rs` 的 `diagnose_packet`（延迟阈值：`<100ms` 正常、`100–500ms` 琥珀警告、`≥500ms` 红色错误）。
  - 详情页顶部诊断条保持固定单行高度 `CONTROL_H_MD (30px)` 与 `.truncate()`，禁止重复下方「Frame 概览」已展示的 `Δt` 和耗时占比文案。
- **Feature Surface Sync Checklist / 新功能关联面同步检查**：
  - 每次新增协议或功能时，必须同步检查并更新所有关联交互与文案面，不得遗漏：
    1. **搜索与过滤**：显示过滤框占位提示、过滤语法解析、交互式自动补全（`display_filter.rs`）、自由文本搜索（`wirefin-core/src/store.rs`）及 BPF 抓包预设按钮；
    2. **菜单与快捷键**：顶层应用菜单（`app_menus.rs`）、流/报文右键菜单、设置页快捷键一览（`render_shortcuts_page`）；
    3. **视图与弹窗**：协议徽章色（`ui_tokens.rs`）、事务方法色标、关联流标签、Follow Stream（文本/事务/空态文案）、专家信息空态与分类、载荷面板标题；
    4. **全链路与文案**：中英文词典（`zh-CN.json` / `en-US.json` / `zh-to-en.json`）、AI 脱敏与系统提示词、MCP 工具描述与过滤、CLI 帮助文档。

## 4. ROI-Based Model Split: Neon & Helium / 按性价比分工规范（避免 Subagent 冷启动浪费）

手动通过 `invoke_subagent` 启动新 subagent 存在约 25k+ token 的冷启动与重复读文件开销，因此不搞「一刀切全委派」，按实际 ROI 决定执行方式：

- **Neon 直接完成（默认，适用于已读上下文的耦合改动）**：
  - 所有需求拆解、架构与 UI 设计、根因排查、代码调研与 Diff 审查均由 **Gemini Neon** 完成；若委派只读调研 subagent（如 `research`），指定 `Model: "Gemini Neon (High)"`。
  - 凡 **Neon 已经将相关文件读入上下文** 的中小型改动（约 1–4 个文件、几百行以内）或针对大文件（如 `apps/wirefin-desktop/src/app.rs`）的强耦合增量修改，由 **Neon 直接落盘编辑**，避免重复读三遍文件和 25k 冷启动税。
- **委派给 Gemini Helium（适用于高隔离度 / 大体量 / 多轮试错任务）**：
  - 满足以下任一条件时，Neon 只定接口与验收标准（**不提前把目标细节文件全读进主会话**），通过 `invoke_subagent`（`TypeName: "self"`）委派给 **Gemini Helium** 落地：
    1. 从零新建独立大模块（如独立协议解析 / 加密算法模块）、大量样板代码或大批量单元测试；
    2. 跨多文件的批量机械替换或样式迁移；
    3. 预计需要多轮编译-报错-修复循环、容易撑爆主会话上下文的任务；
    4. 可并行拆分（fan-out）的多个互不耦合子任务。
  - 优先选用 `Model: "Gemini Helium (Medium)"`（响应快、不易在大文件编辑上触发流超时）；仅在复杂独立算法或类型体操模块（如密码学模块）上选用 `"Gemini Helium (High)"`。
- **Verification & Commit / 验收与提交**：
  - 委派给 Helium 的任务由 Helium 顺带跑完测试并回报摘要，最终由主 Agent（Neon）复核关键 Diff、确认 `cargo test --workspace` 与 `--release` 编译通过后执行双语自动提交。
