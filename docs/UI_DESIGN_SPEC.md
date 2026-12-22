# Wirefin 桌面端 UI 设计与开发规范

> **状态**：v1.0 已定稿（作为 Wirefin 桌面端唯一 UI 规范执行）  
> **适用范围**：`apps/wirefin-desktop`（Rust + `gpui-kit 1.0.0`）及后续所有新增页面、弹窗、菜单、组件  
> **对标基准**：Apple macOS Human Interface Guidelines (HIG) + 专业高密度桌面工具（Xcode、Console.app、Proxyman、Zed、Linear、TablePlus、Motty）  
> **文档目标**：建立**单一事实来源（Single Source of Truth）**，统一字体、字号、倒角、菜单/下拉框、间距、色彩、弹窗与代码组件契约，杜绝每新增一个模块就重新设计与拼装样式。

---

## 1. 设计原则与对标定位

Wirefin 是一款面向开发者的**高信息密度网络抓包与排障工作台**，界面同时承载两类截然不同的交互心智：
- **分析数据面**（FLOWS 列表、TIMEFLOW 时序流、Packet L7→L1 协议树、Hex/ASCII）：追求高密度、等宽对齐、低噪音、瞬时扫描（对标 **Proxyman / Zed / TablePlus**）。
- **系统与配置面**（菜单栏、工具栏、Settings 工作台、诊断 Modal、AI 侧栏）：追求原生呼吸感、清晰分区、可预测的几何比例与快捷键体验（对标 **Apple macOS HIG / Xcode / Linear / Motty**）。

### 五条硬性原则

1. **零魔法数字（Token-Only）**：所有字号、倒角、间距、控件高度、面板尺寸、语义色与阴影必须引用 `ui_tokens.rs` 常量或 `ui_kit/` 封装组件；严禁在业务视图中散落裸 `.text_xs()`、裸 `.rounded(px(...))` 或裸 `hsla(...)`。
2. **90% 中性灰阶 + 10% 语义提示**：主界面保持克制单色工业视觉，仅在状态（正常/重传/错误）、协议微标、焦点/选中态和 AI 入口处使用受控语义色。
3. **同心几何与锚点定位**：嵌套圆角严格遵守同心公式 $R_{\text{inner}} = \max(R_{\text{outer}} - P_{\text{inset}},\ 3\text{px})$；所有下拉菜单、选择器和右键菜单必须绑定触发器锚点或光标位置并自动防溢出翻转，严禁写死屏幕绝对坐标。
4. **矢量图标纪律**：统一使用 `gpui-kit` 内置 Lucide SVG 矢量图标（`gpui_kit::component::Icon` + `IconName`），严禁使用 Emoji 或杂乱 Unicode 符号（`⚙`、`☀`、`☾`、`◐`、`⚡` 等）作为结构化控件图标。
5. **优先复用框架能力，薄层封装隔离升级**：充分利用 `gpui-kit 1.0.0` 已提供的 `Root` 弹层栈、`TitleBar`、`PopupMenu` / `DropdownMenu` / `ContextMenu` / `NativeMenu`、`Popover`、`Select` / `Combobox`、`StatusBar`，并通过本地 `ui_kit/` 统一封装 Wirefin 风格，避免业务代码直接耦合底层细节。

---

## 2. 现有代码库 UI 现状审计

基于对当前桌面端（[app.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/app.rs) 共 10,613 行、[ui_tokens.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/ui_tokens.rs) 共 63 行、[main.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/main.rs)）的静态扫描，当前最突出的 6 类不统一问题如下：

| 维度 | 现状实测问题 | 带来的直接缺陷 |
| :--- | :--- | :--- |
| **字号体系** | 存在 **13 种字号写法混用**：`.text_xs()` (164×)、`TEXT_BODY=13.5px` (25×)、`TEXT_CAPTION=12px` (21×)、`.text_sm()` (18×)、`px(11.)` (11×)、`.text_base()` (9×)、`px(10.)` (6×)、`TEXT_SECTION=15px`、`TEXT_TITLE=16px`、`.text_lg()`、`11.5px`、`13px`、`20px` | 同一层级文字忽大忽小；非整数 `13.5px / 11.5px` 在非 Retina 屏发虚；`.text_xs()` 等工具类与 `tokens::*` 并行失控 |
| **倒角体系** | 出现 **16 种圆角值**：`0.75 / 1 / 2 / 3 / 4 / 5 / 6 / 7 / 8 / 10 / 12 / full`；`RADIUS_CARD=8px` 已定义但 **0 处使用** | 嵌套元素不满足同心圆角；Modal 内部靠 `rounded_t` + `rounded_bl` 补丁式修角 |
| **菜单位置与样式** | `render_menu_overlay` 将 `文件 / 工具 / 帮助` 菜单写死 `.top(px(40.)).left(px(148.) / 196. / 248.)`；菜单项 hover 用 `cx.theme().accent` 却未反白文字；右键菜单靠估算 `260×330` 翻转 | 切换中英文或跨 macOS/Windows 时下拉菜单必然与触发按钮错位；菜单项 hover 在亮/暗模式下存在对比度隐患 |
| **顶栏与图标** | 左侧菜单按钮 `h=26px`，右侧 AI/主题/设置按钮 `h=28px`；相邻主题与设置按钮宽度不同（`30px` vs `32px`）、字号不同（`.text_base()` vs `.text_lg()`），且大量使用 Unicode 符号（`☀ ☾ ⚙ ✦ ◐ 文 ⚡ ↻`） | 顶栏基线和点击热区不齐；Unicode 符号在不同系统字体下高度与粗细失控 |
| **弹窗与层叠** | 7 个 Modal 中有 5 个未调用 `.occlude()`，1 个缺失外边距 `.p_6()`；`main.rs` 未接入 `gpui_kit::component::Root` 弹层托管；AI 侧栏排在 Packet 抽屉左侧 | 点击穿透风险；弹窗内无法安全弹出二级下拉菜单；AI 侧栏隔断了 TIMEFLOW → Packet 的视觉连贯性 |
| **颜色与架构** | `app.rs` 中散落 **85 处裸 `hsla(...)`**，`UiPalette` 定义在 `app.rs` 末尾未并入 `ui_tokens.rs` | 改一套主题需在万行文件中逐处排查；新模块无法直接继承统一色板 |

---

## 3. 字体与排版规范（Typography）

### 3.1 字体族（Font Families）

| 类型 | 平台解析策略 | 适用范围 |
| :--- | :--- | :--- |
| **UI 正文字体（Sans）** | 沿用 GPUI 系统默认 `.SystemUIFont`（macOS 自动映射 **SF Pro + PingFang SC**；Windows 映射 **Segoe UI Variable + Microsoft YaHei UI**；Linux 映射系统无衬线） | 标题栏、菜单、导航、按钮、表单标签、弹窗正文、AI 对话正文、提示与空状态 |
| **技术等宽字体（Mono）** | 统一读取 `cx.theme().mono_font_family`（macOS: `SF Mono` / `Menlo` / `Monaco`；Windows: `Cascadia Mono` / `Consolas`；Linux: `JetBrains Mono` / `Noto Sans Mono`） | IP/端口/五元组、绝对/相对时间戳、$\Delta t$、帧号 `#N`、包长、Display Filter / BPF 表达式、协议字段名与值、Hex/ASCII、Payload、快捷键（`⌘,`）、状态栏数字 |

**规则**：
- 所有会动态刷新或纵向对齐的数值（耗时、帧号、包数、字节数、百分比）必须使用 **Mono**，避免实时抓包时列宽抖动。
- 禁止在单个视图中硬编码特定字体名（如写死 `"Menlo"` 或 `"Inter"`），防止跨平台缺字回退崩溃或中英文基线错位。

### 3.2 字号阶梯（7 级整数 pt 体系）

遵循 Apple macOS HIG（标准正文 `13pt`、最小可读线 `10pt`）并针对高密度开发者工具优化，**废除 `13.5px` / `11.5px` 半像素字号与 `.text_xs()/.text_sm()/.text_base()/.text_lg()` 裸调用**：

| Token 常量 | 字号 | 行高 | 推荐字重 | Apple HIG 对标 | 适用场景 |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `FONT_MICRO` | `10px` | `14px` | `Medium` / `Semibold` | Caption 2（最小可读线） | 协议微标（`TLS`/`HTTP`/`DNS`）、异常角标（`RST`/`RETRANS`）、键盘帽 `Kbd`、图表坐标轴刻度 |
| `FONT_CAPTION` | `11px` | `16px` | `Regular` / `Medium` / `Semibold` | Caption 1 / Subheadline | 底部状态栏、列表副行元数据、时间戳副行、字段注释、表头（`Semibold`）、表单辅助说明、分组标签 |
| `FONT_COMPACT` | `12px` | `17px` | `Regular` / `Medium` / `Semibold` | Callout / Compact UI | **分析数据区主力字号**：FLOWS 主行、TIMEFLOW 包摘要、L7→L1 协议树字段、Hex/ASCII 视图、顶栏与面板工具按钮、过滤补全项 |
| `FONT_BODY` | `13px` | `19px` | `Regular` / `Medium` | **Body（macOS 基准 13pt）** | **下拉菜单/右键菜单项**、选择器选项、Settings 导航与正文、表单输入与标签、Modal 正文、AI 对话正文 |
| `FONT_SUBHEAD` | `14px` | `20px` | `Semibold` | Headline | Settings 分区小标题、卡片标题、重要提示头 |
| `FONT_TITLE` | `16px` | `22px` | `Semibold` | Title 3 | Modal / Sheet 顶栏标题、空工作区主标题 |
| `FONT_PAGE_TITLE` | `20px` | `28px` | `Bold` | Title 1 | Settings 右侧页面大标题（如「AI 模型配置」）、欢迎页主标题 |

### 3.3 字重与截断纪律
- **仅允许 4 档字重**：`NORMAL (400)`、`MEDIUM (500)`、`SEMIBOLD (600)`、`BOLD (700)`；禁止使用 `THIN / LIGHT`（桌面端非 HiDPI 显示发虚）。
- **截断规则**：菜单项、FLOWS 列表行、TIMEFLOW 单行摘要、状态栏项、Badge 必须显式 `.truncate()` + `.min_w_0()`，禁止撑破父布局或换行错位。
- **长文本阅读**：AI 对话正文与 Settings 说明文字最大行宽控制在 `640px` 内，避免超宽弹窗中文本横跨整屏降低可读性。

---

## 4. 空间网格与布局骨架（Spacing & Layout）

### 4.1 4px 基准网格（8px 主节奏）

所有 `p` / `px` / `py` / `gap` 必须取自以下阶梯（禁止随意写出 `5px / 7px / 9px / 11px / 13px`）：

| Token 常量 | 数值 | 典型用途 |
| :--- | :---: | :--- |
| `SPACE_0_5` | `2px` | 分段控制器外框内边距、双行卡片内部紧凑行距 |
| `SPACE_1` | `4px` | 菜单容器内边距、工具栏图标按钮间距、图标与文字最小间距、触发器与弹层间隙 |
| `SPACE_1_5` | `6px` | 表单标签与输入框垂直间距、标签组/Chips 间距 |
| `SPACE_2` | `8px` | 默认控件间距、菜单项水平内边距、卡片内部次级分组间距 |
| `SPACE_3` | `12px` | 面板头水平内边距、卡片默认内边距、工具栏左右留白 |
| `SPACE_4` | `16px` | Modal 顶栏/底栏/内容区标准内边距、模块卡片之间间距 |
| `SPACE_5` | `20px` | Settings 表单大分区垂直间隔 |
| `SPACE_6` | `24px` | Modal 外层视口安全留白（`p_6`）、Settings 主内容区外边距 |

### 4.2 窗口与全局骨架尺寸

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ [● ● ●]  [W] Wirefin | File Capture View Tools Help   [✦ AI] [☀] [⚙]      │ ← TitleBar (34px)
├────────────────────────────────────────────────────────────────────────────┤
│ 显示过滤  [ tcp.flags.reset == 1                              ]  [规则生效] │ ← Display Filter Bar (36px)
├─────────────┬──────────────────────────────┬──────────────────┬────────────┤
│ FLOWS (32px)│ TIMEFLOW (32px)              │ PACKET (32px)    │ AI (32px)  │ ← Pane Headers (32px)
│             │                              │ L7 → L1 Tree     │ Context    │
│ 默认 300px  │ 弹性主区 flex_1              │ 默认 440px       │ 默认 340px │
│ (240..440)  │ (min 360px)                  │ (340..640)       │ (280..480) │
│             │                              │ ──────────────── │ ────────── │
│             │                              │ Hex / ASCII Dock │ Input Dock │
├─────────────┴──────────────────────────────┴──────────────────┴────────────┤
│ ● MCP 就绪 | ● en0 捕获中 | demo.pcapng        42 flows · 1280 pkts | 专家  │ ← StatusBar (24px)
└────────────────────────────────────────────────────────────────────────────┘
```

| 骨架区域 | 规范尺寸 | Token 常量 | 关键规则 |
| :--- | :---: | :--- | :--- |
| 默认启动窗口 | `1440 × 900` | `WINDOW_DEFAULT_W/H` | 居中启动 |
| 窗口最小尺寸 | `1040 × 640` | `WINDOW_MIN_W/H` | 保证主三栏同时展开不截断 |
| 顶部 TitleBar | 高 `34px` | `TITLE_BAR_H` | 对齐 `gpui_kit::component::TITLE_BAR_HEIGHT`；macOS 左侧留 `80px` 避让交通灯 `(9, 9)`，Windows/Linux 左侧 `12px` |
| Display Filter Bar | 单行高 `36px` | `FILTER_BAR_H` | 仅在非空工作区显示；输入框 `h=26px`；展开补全建议时自动下延且不遮挡列表 |
| 面板顶栏（Pane Header） | 高 `32px` | `PANE_HEADER_H` | 四栏严格等高，底边 `1px border_subtle`，左右内边距 `12px` |
| 拖拽分割线（Resize Handle） | 视觉 `1px`，热区 `5px` | `SPLIT_HANDLE_W` | 悬停 120ms 后显示 `primary` 细线反馈 |
| 四栏挂载顺序 | **FLOWS → TIMEFLOW → Packet → AI** | — | **修正现状**：Packet Inspector 紧邻 TIMEFLOW 右侧，AI 侧栏始终停靠窗口最右边缘 |
| 底部 StatusBar | 高 `24px` | `STATUS_BAR_H` | 统一使用 `FONT_CAPTION (11px)` + Mono；内部按钮高 `18px`，水平内边距 `6px` |

---

## 5. 倒角与同心几何规范（Corner Radius & Concentricity）

### 5.1 倒角阶梯（收拢为 8 个标准语义令牌）

彻底淘汰当前 `app.rs` 中混杂的 16 种圆角值：

| Token 常量 | 半径 | 适用元素 |
| :--- | :---: | :--- |
| `RADIUS_NONE` | `0px` | 贴边工作区面板、分隔线、全宽表格行 |
| `RADIUS_XS` | `3px` | 迷你可视化元素：甘特时间条、热力条、键盘帽 `Kbd`、迷你进度条 |
| `RADIUS_SM` | `4px` | 协议/异常徽章（Badge / Pill）、状态栏内点击项、行内微型标签 |
| `RADIUS_MD` | `6px` | **标准交互控件**：按钮、输入框、下拉触发器、分段控制子项、设置导航选中行、**菜单高亮行**、Tooltip |
| `RADIUS_LG` | `8px` | 信息卡片（Card / GroupBox）、Callout 提示框、代码/摘要块、AI 消息卡片、分段控制器外框 |
| `RADIUS_POPOVER` | `10px` | **所有浮动菜单与弹层**：下拉菜单、右键菜单、Popover、Combobox 选项列表 |
| `RADIUS_MODAL` | `12px` | **所有模态窗与 Sheet**（对齐 macOS Sheet 12pt 标准） |
| `RADIUS_FULL` | `9999px` | 状态指示圆点（`6px`）、开关 Switch 轨道与滑块、圆形头像/计数点 |

### 5.2 同心圆角公式与示例

嵌套圆角必须满足光学同心公式：

$$R_{\text{inner}} = \max(R_{\text{outer}} - P_{\text{inset}},\ 3\text{px})$$

| 外层容器 | 内边距 $P_{\text{inset}}$ | 内层子元素 | 核验结果 |
| :--- | :---: | :--- | :--- |
| 浮动菜单 / Popover (`10px`) | `4px` | 菜单选中项 (`6px`) | $10 - 4 = 6$（完全同心） |
| 分段控制器外框 (`8px`) | `2px` | 分段选中项 (`6px`) | $8 - 2 = 6$（完全同心） |
| 内容卡片 (`8px`) | `12px` | 卡片内按钮/输入框 (`6px`) | 视觉舒适收敛 |
| Modal 容器 (`12px` + `1px` 边框) | `0px`（GPUI `overflow_hidden()` 仅做矩形裁剪，不按圆角裁切子背景） | 贴边着色子区块（Header / Footer / Settings 左栏）显式设置 `RADIUS_MODAL_INNER (11px)` 对应方向内倒角 | 彻底消除顶角/底角露出的方形白边，与外边框严丝合缝 |
| Modal 容器 (`12px`) | `16px` | 内部内容卡片 (`8px`) | 层次清晰 |

---

## 6. 色彩、对比度与层级规范（Color & Elevation）

### 6.1 统一 `UiPalette` 语义令牌（移入 `ui_tokens.rs`）

业务代码严禁直接写 `hsla(...)`、`rgb(...)`，必须通过 `UiPalette::for_mode(dark)` 获取：

| 分组 | Token 字段 | 用途说明 |
| :--- | :--- | :--- |
| **背景 5 层** | `bg_workspace` | 主内容画布底色（TIMEFLOW / Packet 详情 / Modal 内容底） |
| | `bg_shell` | 应用框架底色（TitleBar / FilterBar / StatusBar / Settings 侧栏 / Modal 顶栏） |
| | `bg_surface` | 卡片、输入框、下拉菜单、右键菜单、Popover 浮层表面 |
| | `bg_elevated` | 卡片内嵌代码块、Hex 视图区、AI 摘要预览块 |
| | `bg_hover` / `bg_selected` | 交互悬停态与选中高亮态 |
| **边框 3 级** | `border_subtle` | 面板间分割线、表格行底线、菜单分隔线 |
| | `border_default` | 按钮、输入框、卡片常态外边框 |
| | `border_strong` | 浮动菜单、Popover、Modal 外轮廓与控件悬停边框 |
| **文字 4 级** | `fg_primary` | 主正文与标题（暗/亮模式对比度均 $\ge 7:1$） |
| | `fg_secondary` | 次级标签、未选中导航、辅助说明（对比度 $\ge 4.5:1$） |
| | `fg_muted` | 占位符、时间戳副行、快捷键提示（$\ge 3.5:1$） |
| | `fg_disabled` | 禁用态文字与图标（不通过容器半透明实现） |
| **语义态（三槽成对）** | `primary` / `primary_fg` / `primary_bg` / `primary_bd` | Apple 系统蓝：主按钮 CTA、输入框焦点、选中标识 |
| | `brand` | Wirefin 翡翠绿：品牌图标与实时捕获激活标识 |
| | `success` / `success_bg` / `success_bd` | 正常状态、2xx、规则生效、TLS 解密成功 |
| | `warning` / `warning_bg` / `warning_bd` | TCP 重传、高延迟、权限未就绪 |
| | `danger` / `danger_bg` / `danger_bd` | RST 断连、Fatal Alert、5xx、破坏性操作 |
| | `ai` / `ai_bg` / `ai_bd` | AI 入口、AI 挂载与智能诊断专属强调色 |
| **协议微标** | `proto_colors(proto, dark)` | 返回 `(fg, bg, border)`，仅限 `FONT_MICRO` 小号徽章使用 |

### 6.2 Z-Index 与阴影层级

| 层级 | 成员 | 阴影与边框 | 遮挡规则 |
| :---: | :--- | :--- | :--- |
| **Z0** | 主工作区四栏、TitleBar、FilterBar、StatusBar | 无阴影，`1px border_subtle` | 正常文档流 |
| **Z1** | 粘性列表头、行内悬浮预览（如迷你滚动条气泡） | `shadow_xs` + `1px border_default` | 不拦截主操作 |
| **Z2** | 下拉菜单、右键菜单、Popover、Combobox 浮层 | `shadow_md` + `1px border_strong` | 由 `Root` 托管，点击外部自动关闭 |
| **Z3** | Modal / Sheet（Settings、Follow Stream 等 7 类弹窗） | `modal_backdrop(dark)` + `shadow_lg` + `1px border_strong` | 强制 `.occlude()`，防止事件穿透 |
| **Z4** | Modal 内部打开的二级 Dropdown / Select / Tooltip | `shadow_md` + `1px border_strong` | 经由 `Root` 渲染在 Z3 之上，绝不被 Modal 裁剪 |
| **Z5** | 全局 Toast / 操作反馈条 | `shadow_md` + `1px border_default` | 2.5s 自动淡出，不抢焦点 |

---

## 7. 菜单、下拉菜单与弹出层核心规范（重点）

菜单与下拉框是桌面专业软件精致度的核心分水岭。本节统一规定 **4 类菜单的选型、精确尺寸、内部排版与定位算法**。

### 7.1 四类菜单选型与位置规则

| 菜单类型 | 触发方式 | 锚点与弹出位置 | 推荐底层实现 |
| :--- | :--- | :--- | :--- |
| **1. 应用主菜单（App Menu Bar）** | macOS：系统顶部原生菜单栏；Windows / Linux：窗内 TitleBar 左侧菜单栏 | **macOS**：通过 `cx.set_menus(...)` 注册完整原生系统菜单（`Wirefin / File / Capture / View / Tools / Help`），窗内 TitleBar 保持 Apple 原生软件极简干净；**Windows / Linux**：窗内 TitleBar 左侧渲染 `AppMenuBar` / 锚定下拉菜单（对齐触发按钮左下角向下 `4px`，严禁写死 `left(px(148.))`） | macOS 原生 `cx.set_menus` + 非 macOS `AppMenuBar` / 锚定 `AnchoredMenu` |
| **2. 工具栏下拉菜单（Pull-Down Menu）** | 工具栏动作按钮（右侧带 `ChevronDown 12px`） | 左侧按钮锚定触发器 **`BottomLeft` + `4px` 竖向间隙**；靠近窗口右侧的按钮锚定 **`BottomRight` + `4px`** | `DropdownMenu` / `Popover` |
| **3. 表单选择器与搜索下拉（Select / Combobox）** | 表单下拉触发框（如主题、语言、AI 服务商、协议格式、模型选择） | 正下方 `4px` 对齐触发器左边缘；**最小宽度 = 触发器宽度**；下方空间 `< min(弹层高, 240px)` 时自动向上翻转至触发器上方 `4px`；选项 `> 8` 个强制带搜索框（Combobox，最多展示 7 行可滚） | `gpui_kit::component::select` / `combobox` |
| **4. 右键上下文菜单（Context Menu）** | FLOWS 列表行、TIMEFLOW 包行、协议树字段右键 | 以鼠标点击点 `(x, y)` 向右下方偏移 `(2px, 2px)` 展开；触碰右边缘自动向左对齐，触碰底边缘自动向上翻转（安全边距 `8px`） | 优先 `NativeMenu`（可突破窗口边界）或 `ContextMenu` |

### 7.2 菜单与下拉框精确尺寸规格

| 规格项 | 标准值 | Token 常量 | 设计说明 |
| :--- | :---: | :--- | :--- |
| 容器圆角 | `10px` | `RADIUS_POPOVER` | 与菜单项 `6px` 严格同心 |
| 容器内边距 | `4px` | `MENU_PADDING` | 四周统一 `4px` |
| 容器宽度 | 常规 `min 180px / max 320px`；极简 `min 140px`；Combobox `max 380px` | `MENU_MIN_W` / `MENU_MAX_W` | 按最长文案自适应，超长截断 |
| 容器最大高度 | `min(360px, 60% viewport_h)` | `MENU_MAX_H` | 超过自动出现内部滚动条 |
| 触发器与菜单间距 | `4px` | `MENU_OFFSET` | 不紧贴也不脱节 |
| 视口安全边距 | `8px` | `VIEWPORT_MARGIN` | 菜单任何一边距离窗口边缘不少于 `8px` |
| 菜单项高度（单行） | **`26px`** | `MENU_ITEM_H` | 兼顾 macOS 原生 `22–24pt` 节奏与自绘精准点击 |
| 菜单项高度（双行） | `40px` | `MENU_ITEM_H_TWO_LINE` | 仅限模型选择器等「主名 + 服务商/描述副标」场景 |
| 菜单项圆角 | `6px` | `RADIUS_MD` | 同心圆角（`10 - 4 = 6`） |
| 菜单项水平内边距 | `8px` | `MENU_ITEM_PX` | 与输入触发器内文本保持垂直对齐 |
| 菜单项字号 | **`13px` Regular** | `FONT_BODY` | 对齐 Apple HIG macOS `13pt` 菜单标准 |
| 左侧图标/勾选槽 | 固定宽 `16px` + 间距 `8px`（图标 `14px`） | `MENU_ICON_SLOT_W` | **同菜单内任一项含图标/勾选时，其余项保留同等左槽宽，确保全部文字左边缘对齐成一条直线** |
| 右侧快捷键列 | 右对齐，距标签最小 `24px`，`11px Mono`，`fg_muted` | `MENU_SHORTCUT_GAP` | macOS 修饰键固定顺序 `⌃⌥⇧⌘`；Windows 映射 `Ctrl+Alt+Shift+` |
| 分组分隔线 | 高 `1px`，`my(4px)`，`mx(8px)`，`border_subtle` | `MENU_SEP_MY` | 严禁首尾分隔线或连续双分隔线 |
| 分组标题 | 高 `22px`，`11px Semibold`，`fg_muted` | `MENU_GROUP_H` | 超过 8 项的长菜单必须分组 |

### 7.3 菜单交互状态与行为规范

- **悬停与选中态（全应用唯一约定）**：
  - GPUI 自绘下拉/右键菜单统一采用 **Apple 原生高亮蓝底白字**：常态透明背景 + `fg_primary` 文字 → 悬停/键盘焦点态切换为 **`primary` 蓝底 + `primary_fg` 纯白文字**，左侧图标与右侧快捷键（`primary_fg` 85% 透明）**必须同步反白**，保证深/浅主题下的最高可读性；当前已选项在左侧图标槽显示 `Check (14px)` 图标（常态 `primary`，悬停随项反白为 `primary_fg`）。
  - 若使用 `NativeMenu`，同样遵循系统原生高亮蓝底白字。
- **破坏性操作（Delete / Clear / Reset）**：置于菜单最底部，上方强制加分隔线；常态 `fg_danger`，悬停 **`danger` 红底 + `primary_fg` 纯白文字**。
- **禁用态**：使用 `fg_disabled`，无 hover 背景，不响应点击；**保留可见而非隐藏**，维持用户肌肉记忆。
- **键盘与关闭规则**：打开菜单后支持 `↑` / `↓` 移动高亮、`Enter` / `Space` 执行、`→` / `←` 展开/收起子菜单、`Esc` 关闭；点击菜单外区域、窗口失焦或执行任意项时立即关闭。

### 7.4 菜单信息架构（新功能归属约定）

新增功能按以下固定归属挂载，不再随意往 `File` 或工具栏堆按钮：

- **File（文件）**：打开捕获 (`⌘O`)、导出当前会话 (`⇧⌘E`)、导出筛选结果。
- **Capture（捕获）**：开始/停止实时抓包 (`⌘R`)、网卡与 BPF 过滤 (`⌘I`)、清空当前捕获。
- **View（视图）**：折叠/展开全部阶段、时间显示模式、AI 助手侧栏 (`A`)、主题切换 (`T`)、重置分栏布局。
- **Tools（工具）**：专家信息（Expert Info）、协议与端点统计、单流 TCP 趋势、TLS/国密密钥管理（`SSLKEYLOGFILE`）、MCP Server。
- **Help（帮助）**：快捷键速查 (`⌘/`)、检查更新、关于 Wirefin。
- **Flow 右键菜单（4 组）**：
  1. 追踪与解密：Follow Stream、TCP 趋势图、本流 TLS/TLCP 密钥
  2. 组织与 AI：置顶/取消置顶 (`P`)、添加到 AI 上下文、让 AI 诊断此流
  3. 快速过滤：仅看此 Host、隐藏此 Host
  4. 复制与导出：复制载荷文本、复制 Hex 流、导出本流 `.pcapng`、导出筛选结果
- **Packet 右键菜单（4 组，后续补齐）**：
  1. 检查：展开详情、跳转到配对包 (`#N`)
  2. AI：添加此包到 AI 上下文、让 AI 解析此包
  3. 复制：复制摘要、复制为 cURL（仅 HTTP 请求）、复制 Raw Hex
  4. 导出：导出单包 `.pcapng`

---

## 8. 核心基础组件规格（Controls, Icons & Modals）

### 8.1 矢量图标规范

- **统一来源**：`gpui_kit::component::Icon` + `gpui_kit::assets::IconName`（Lucide 线性图标）。
  - **资源包注意点**：当前 [main.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/main.rs) 注册的是精简包 `gpui_kit::assets::Assets`（约 100 个常用组件图标，含 `Sun / Moon / Settings / Close / Palette / Globe / RefreshCw / Bot / Network / SquareTerminal / ChevronDown / Check / Copy / Search / Play / Pause / Square / ArrowUp / ArrowDown` 等）；若需使用全量 Lucide 图标（如 `Sparkles / Keyboard / Plug / Pin`），须在 `main.rs` 切换为 `gpui_kit::assets::AllAssets`（或使用 `icon_assets!` 按需打包），避免图标渲染为空白。
- **4 档标准尺寸**：
  - `ICON_XS = 12px`：行内折叠箭头、下拉小箭头 `ChevronDown`、徽章内小图标
  - `ICON_SM = 14px`：按钮图标、菜单左槽图标、顶栏工具图标、表单前缀图标
  - `ICON_MD = 16px`：Settings 侧栏导航图标、Modal 标题图标、关闭按钮图标
  - `ICON_LG = 20px`：欢迎页入口卡片图标、空状态主图标
- **现有 Unicode 符号替换对照表**：
  - 主题切换 `"☀"/"☾"` → `IconName::Sun` / `IconName::Moon` (`14px`，默认 `Assets` 已内置)
  - 设置按钮 `"⚙"` → `IconName::Settings` (`14px`，默认 `Assets` 已内置)
  - AI 入口 `"✦"` → `IconName::Bot`（默认 `Assets`）或 `IconName::Sparkles`（需 `AllAssets`）(`14px`)
  - 关闭按钮 `"✕"` → `IconName::Close` (`14px`，默认 `Assets` 已内置)
  - Settings 侧栏 `"◐ / 文 / ⌘ / ✦ / ⚡ / ↻"` → `Palette / Globe / SquareTerminal (或 Keyboard) / Bot (或 Sparkles) / Network (或 Plug) / RefreshCw` (`16px`)

### 8.2 按钮、输入框与分段控制器

| 控件 | 尺寸档位 | 高度 | 水平内边距 | 圆角 | 字号 | 适用场景 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Button** | `XS` | `22px` | `6px` | `RADIUS_SM (4px)` | `11px` | 面板头迷你动作、行内操作（加载更多/清空过滤芯片） |
| | `SM`（默认工作区） | `26px` | `10px` | `RADIUS_MD (6px)` | `12px` | 顶栏按钮、显示过滤栏、AI 侧栏、Modal 次级工具条 |
| | `MD`（默认表单） | `30px` | `12px` | `RADIUS_MD (6px)` | `13px` | Modal 底栏确认/取消、Settings 表单操作按钮 |
| **Icon Button** | 紧凑 / 标准 / 弹窗关闭 | `22×22` / `26×26` / `28×28` | 居中 | `RADIUS_MD (6px)` | — | 严格正方形，相邻图标按钮同高同宽 |
| **Input / Select** | 紧凑（工作区） | `26px` | `8px` | `RADIUS_MD (6px)` | `12px` | 显示过滤栏、面板搜索框、AI 输入区 |
| | 标准（表单） | `30px` | `10px` | `RADIUS_MD (6px)` | `13px` | Settings、TLS 密钥、BPF 过滤、模型表单 |
| **Segmented Control** | 紧凑 / 标准 | `26px` / `30px` | 外框 `2px` | 外 `8px` / 内 `6px` | `12px` / `13px` | AI Scope 切换、Text/Hex 切换、作用域切换 |

**按钮变体使用纪律**：
- `Primary`：同一 Modal / 面板视图中最多 1 个主 CTA。
- `Secondary`：常态 `bg_surface` + `1px border_default`，悬停 `bg_hover` + `border_strong`。
- `Ghost`：无边框透明底，悬停 `bg_hover`，用于高频轻动作（工具栏/面板头）。
- `Danger`：仅用于清空、删除、强制停止等高风险操作。

### 8.3 模态窗 / Sheet 规范（统一 `ModalShell`）

- **四档尺寸阶梯**（所有窗口同时附加最大视口约束 `max_w = 92%`、`max_h = 88%`）：
  - `MODAL_COMPACT`：`560 × 480`（网卡与 BPF 选择、TLS 密钥导入、短确认表单）
  - `MODAL_STANDARD`：`820 × 580`（Follow Stream、Expert Info、TCP 趋势图）
  - `MODAL_SETTINGS`：`920 × 640`（Settings 双栏工作台，左侧固定宽 `196px`）
  - `MODAL_WIDE`：`960 × 660`（协议与端点多维统计）
- **结构硬规**：
  1. 背景蒙层统一使用 `modal_backdrop(dark)`（暗色 `a=0.48` / 亮色 `a=0.22`），**必须带 `.occlude()` 和外边距 `p(SPACE_6)`**，点击蒙层关闭当前弹窗。
  2. 容器统一 `rounded(RADIUS_MODAL)` + `overflow_hidden()` + `border_strong` + `shadow_lg()`。
  3. **Header**：固定高度 `MODAL_HEADER_H = 48px`，左右内边距 `16px`，`bg_shell`，底边 `1px border_subtle`；左标题 `FONT_TITLE (16px Semibold)`，**不加冗余营销/说明副标题**；右侧 `28×28` 图标关闭按钮。
  4. **Footer（需要确认/提交的弹窗）**：固定高度 `52px`，左右内边距 `16px`，顶边 `1px border_subtle`；严格遵循 macOS 顺序——**取消在左，主确认按钮在最右侧**。
  5. **Esc 统一优先级**：`菜单/下拉浮层` > `顶层 Modal` > `锁定 Hex 选区` > `Packet 详情抽屉`。

### 8.4 分析业务区高密度规格

| 业务区域 | 关键几何与排版参数 |
| :--- | :--- |
| **FLOWS 列表** | 单卡固定双行高 `50px`，`px(10)` `py(6)`；左侧 `6px` 状态点；主行 `12px Medium`（左）+ 耗时 `11px Mono`（右）；副行 `11px Mono fg_muted`（左）+ 异常微标 `10px Semibold`（右）；悬停右侧浮现 `22×22` 置顶图标 |
| **TIMEFLOW 时序流** | 阶段头高 `28px`（`bg_shell`）；包行高 `26px`（单行锁死列宽，不换行）：`绝对时间 + 相对偏移 (104px)` / `方向图标 (24px)` / `#帧号 (42px)` / `摘要 (flex_1)` / `甘特与热力条 (116px)` / `字节数 (58px)`；断口行左 `2px` 虚线 `danger` + `danger_bg` |
| **Packet Inspector** | 严格自顶向下 **`L7 → L4 → L3 → L2 → L1`**；每层递进缩进 `12px` + `1px border_subtle` 引导线；层头 `26px`（`12px Semibold`），字段行 `22px`（键 `12px fg_secondary`，值 `12px Mono fg_primary`）；底部 Hex/ASCII 固定区 `12px Mono`，每行 16 字节，选中字段高亮使用单一 `primary_bg` + `primary_bd` |
| **AI 侧栏** | 停靠窗口最右侧（默认 `340px`）；顶栏含 3 档 Scope 分段器（`Current` / `Attached` / `All`）；消息气泡 `RADIUS_LG (8px)` `p(12)`；底部输入框上方放模型/Agent CLI 快速切换 Combobox |

---

## 9. 跨平台适配规范（macOS 优先，Windows 协同）

| 维度 | macOS（首要基准） | Windows（协同一致） |
| :--- | :--- | :--- |
| **窗口标题栏** | 左侧留空 `80px` 给系统红黄绿灯，右对齐工作区动作 | 左侧 `12px` 起排应用图标与菜单，右侧留给最小化/最大化/关闭控件 |
| **应用菜单** | 仅注册系统顶部原生菜单栏 `cx.set_menus`，窗内 TitleBar 不重复放置文本菜单 | 标题栏左侧集成窗内菜单栏（与 macOS 菜单项 100% 同构，锚定触发器定位） |
| **快捷键显示** | 符号化 `⌘O`、`⌘,`、`⇧⌘E`（修饰键顺序 `⌃⌥⇧⌘`） | 文本化 `Ctrl+O`、`Ctrl+,`、`Ctrl+Shift+E`（由 `ui_kit::shortcut_label` 自动转换） |
| **弹窗按钮顺序** | 取消在左、主操作在右 | 保持与 macOS 一致（遵循 Zed / Linear / VS Code 现代开发工具统一惯例） |
| **字体回退** | `SF Pro` / `PingFang SC` + `SF Mono` | `Segoe UI Variable` / `Microsoft YaHei UI` + `Cascadia Mono` |

---

## 10. 工程化落地与开发规范（Rust / GPUI 契约）

### 10.1 模块架构规划（消除万行 `app.rs` 重复样式）

后续所有 UI 开发遵循 **`ui_tokens`（纯常量与色板） → `ui_kit`（标准化基础组件） → `views`（业务视图）** 三层结构，禁止业务视图绕过 `ui_kit` 手搓弹窗、菜单或按钮：

```text
apps/wirefin-desktop/src/
├── ui_tokens.rs          # 唯一设计 Token 源（字体、倒角、间距、高度、弹窗档位、UiPalette、proto_colors）
├── ui_kit/               # Wirefin 标准化基础组件库（新模块强制复用）
│   ├── mod.rs
│   ├── modal.rs          # ModalShell（统一 backdrop / occlude / header / footer / 响应式上限）
│   ├── menu.rs           # AnchoredMenu / ContextMenu / MenuItem / MenuSep / 智能防溢出翻转
│   ├── button.rs         # wf_button / wf_icon_button / segmented_control
│   ├── badge.rs          # status_badge / proto_badge / kbd_cap
│   ├── panel.rs          # pane_header / section_card / empty_state
│   └── form.rs           # form_row / select_trigger / searchable_combobox
├── views/                # 后续按业务域逐步从 app.rs 迁出
│   ├── title_bar.rs
│   ├── filter_bar.rs
│   ├── flows.rs
│   ├── timeflow.rs
│   ├── packet.rs
│   ├── ai_sidebar.rs
│   ├── settings.rs
│   └── status_bar.rs
└── app.rs                # 根状态机、事件协调与视图装配
```

### 10.2 `ui_tokens.rs` 目标契约骨架

```rust
use gpui_kit::{Hsla, Pixels, px};

pub mod tokens {
    use super::{Pixels, px};

    // 1. Typography (strict integer scale)
    pub const FONT_MICRO: Pixels = px(10.);
    pub const FONT_CAPTION: Pixels = px(11.);
    pub const FONT_COMPACT: Pixels = px(12.);
    pub const FONT_BODY: Pixels = px(13.);
    pub const FONT_SUBHEAD: Pixels = px(14.);
    pub const FONT_TITLE: Pixels = px(16.);
    pub const FONT_PAGE_TITLE: Pixels = px(20.);

    // 2. Spacing (4px grid)
    pub const SPACE_0_5: Pixels = px(2.);
    pub const SPACE_1: Pixels = px(4.);
    pub const SPACE_1_5: Pixels = px(6.);
    pub const SPACE_2: Pixels = px(8.);
    pub const SPACE_3: Pixels = px(12.);
    pub const SPACE_4: Pixels = px(16.);
    pub const SPACE_5: Pixels = px(20.);
    pub const SPACE_6: Pixels = px(24.);

    // 3. Corner radii (concentric system)
    pub const RADIUS_NONE: Pixels = px(0.);
    pub const RADIUS_XS: Pixels = px(3.);
    pub const RADIUS_SM: Pixels = px(4.);
    pub const RADIUS_MD: Pixels = px(6.);
    pub const RADIUS_LG: Pixels = px(8.);
    pub const RADIUS_POPOVER: Pixels = px(10.);
    pub const RADIUS_MODAL: Pixels = px(12.);

    // 4. Icon sizes
    pub const ICON_XS: Pixels = px(12.);
    pub const ICON_SM: Pixels = px(14.);
    pub const ICON_MD: Pixels = px(16.);
    pub const ICON_LG: Pixels = px(20.);

    // 5. Control heights
    pub const CONTROL_H_XS: Pixels = px(22.);
    pub const CONTROL_H_SM: Pixels = px(26.);
    pub const CONTROL_H_MD: Pixels = px(30.);
    pub const ICON_BTN_SM: Pixels = px(26.);
    pub const CLOSE_BTN_SIZE: Pixels = px(28.);

    // 6. Menus & Popovers
    pub const MENU_PADDING: Pixels = px(4.);
    pub const MENU_OFFSET: Pixels = px(4.);
    pub const MENU_MIN_W: Pixels = px(180.);
    pub const MENU_COMPACT_W: Pixels = px(140.);
    pub const MENU_MAX_W: Pixels = px(320.);
    pub const MENU_MAX_H: Pixels = px(360.);
    pub const MENU_ITEM_H: Pixels = px(26.);
    pub const MENU_ITEM_H_TWO_LINE: Pixels = px(40.);
    pub const MENU_ITEM_PX: Pixels = px(8.);
    pub const MENU_ICON_SLOT_W: Pixels = px(16.);
    pub const MENU_SHORTCUT_GAP: Pixels = px(24.);
    pub const VIEWPORT_MARGIN: Pixels = px(8.);

    // 7. Window Chrome & Layout
    pub const TITLE_BAR_H: Pixels = px(34.);
    pub const FILTER_BAR_H: Pixels = px(36.);
    pub const PANE_HEADER_H: Pixels = px(32.);
    pub const STATUS_BAR_H: Pixels = px(24.);
    pub const MODAL_HEADER_H: Pixels = px(48.);
    pub const MODAL_FOOTER_H: Pixels = px(52.);
    pub const SETTINGS_SIDEBAR_W: Pixels = px(196.);

    // 8. Pane defaults & ranges
    pub const FLOWS_DEFAULT_W: Pixels = px(300.);
    pub const FLOWS_MIN_W: Pixels = px(240.);
    pub const FLOWS_MAX_W: Pixels = px(440.);
    pub const PACKET_DEFAULT_W: Pixels = px(440.);
    pub const PACKET_MIN_W: Pixels = px(340.);
    pub const PACKET_MAX_W: Pixels = px(640.);
    pub const AI_DEFAULT_W: Pixels = px(340.);
    pub const AI_MIN_W: Pixels = px(280.);
    pub const AI_MAX_W: Pixels = px(480.);

    // 9. Modal size tiers
    pub const MODAL_COMPACT_W: Pixels = px(560.);
    pub const MODAL_COMPACT_H: Pixels = px(480.);
    pub const MODAL_STANDARD_W: Pixels = px(820.);
    pub const MODAL_STANDARD_H: Pixels = px(580.);
    pub const MODAL_SETTINGS_W: Pixels = px(920.);
    pub const MODAL_SETTINGS_H: Pixels = px(640.);
    pub const MODAL_WIDE_W: Pixels = px(960.);
    pub const MODAL_WIDE_H: Pixels = px(660.);
}
```

### 10.3 强制编码禁令与静态守卫

任何合入 `apps/wirefin-desktop/src/`（除 `ui_tokens.rs` 本身）的新代码**禁止**出现以下模式：
1. `.text_xs()` / `.text_sm()` / `.text_base()` / `.text_lg()` 或裸 `.text_size(px(...))` → 必须使用 `.text_size(tokens::FONT_*)`。
2. 裸 `.rounded(px(...))` → 必须使用 `.rounded(tokens::RADIUS_*)` 或 `.rounded_full()`。
3. 裸 `hsla(...)` / `rgb(...)` / `rgba(...)` → 必须引用 `UiPalette` 或 `modal_backdrop(dark)`。
4. 写死菜单坐标 `.top(px(...)).left(px(...))` → 必须通过 `ui_kit::menu` 锚点组件或 `Root` 弹层定位。
5. 新增 Modal 自行拼接 `.absolute().inset_0()` 蒙层 → 必须使用 `ui_kit::modal::ModalShell`。
6. 用 Unicode/Emoji 符号充当按钮/导航图标 → 必须使用 `gpui_kit::component::Icon` + `IconName`。

> **建议自动化守卫**：在 `ui_tokens.rs` 中保留单测校验 Token 单调性与同心约束（如 `assert_eq!(RADIUS_POPOVER - MENU_PADDING, RADIUS_MD)`），并在 CI 中增加一条轻量脚本扫描新增文件是否违反上述 6 条禁令。

---

## 11. 分阶段落地路线图

规范定稿后，按以下 3 个独立可编译、可验收的阶段对现有桌面端执行改造，避免一次性大爆炸重构：

- **阶段 A — 底座建设（低风险）**
  - 扩充 [ui_tokens.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/ui_tokens.rs)（并迁入 `UiPalette` 与 `proto_colors`，补齐同心圆角与尺寸单测）。
  - 在 [main.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/main.rs) 接入 `gpui_kit::component::Root`，为锚定下拉菜单、Popover 和二级弹层打通底层托管。
  - 建立 `apps/wirefin-desktop/src/ui_kit/` 核心 6 个组件模块（`modal` / `menu` / `button` / `badge` / `panel` / `form`）。
- **阶段 B — 高痛点体验统一（立竿见影）**
  - 重构顶栏与菜单系统：消除 `left(px(148./196./248.))` 魔法坐标，对齐顶栏按钮 `26px` 统一高度，用 Lucide 矢量图标替换所有 Unicode 符号，接入智能翻转右键菜单并补齐 Packet 右键菜单。
  - 将 7 个 Modal 全部切换至 `ModalShell`（补齐缺失的 `.occlude()` 与边距，清理 `rounded_t`/`rounded_bl` 补丁）。
  - 调整四栏挂载顺序为 `FLOWS → TIMEFLOW → Packet → AI`。
- **阶段 C — 全量收敛与防退化**
  - 清理 [app.rs](file:///Users/xiaozhu/Documents/开发/wirefin/apps/wirefin-desktop/src/app.rs) 残余裸字号、裸圆角与 85 处裸 `hsla(...)`，并逐步将主要视图拆入 `views/`。
  - 在深色/浅色 × 中文/英文 × 最小窗口 (`1040×640`) 4 组矩阵下完成全量视觉验收，开启 CI 规范守卫。

---

## 12. 新模块 UI 开发验收清单（DoD Checklist）

此后每次新增页面、面板、菜单或弹窗，提交前逐项核对：

- [ ] **字号合规**：所有文字均使用 `tokens::FONT_*`，技术数字/时间/IP/表达式均使用 `mono_font_family`。
- [ ] **倒角同心**：所有圆角使用 `tokens::RADIUS_*`，嵌套容器满足 $R_{\text{inner}} = \max(R_{\text{outer}} - P, 3\text{px})$。
- [ ] **网格对齐**：所有 `p` / `gap` 落在 4px 网格令牌内，同一行控件高度严格对齐（`22 / 26 / 30`）。
- [ ] **菜单规范**：下拉/右键菜单无写死绝对坐标，容器 `10px` / `p=4px`，项高 `26px` / `r=6px` / `13px`，图标槽左对齐、快捷键右对齐、视口边缘自动翻转。
- [ ] **矢量图标**：所有结构图标使用 `IconName` 且尺寸为 `12 / 14 / 16 / 20px`，无 Unicode/Emoji 替代品。
- [ ] **色彩与主题**：无裸 `hsla(...)`，深色模式与浅色模式下文本、边框、悬停态与禁用态均清晰可辨。
- [ ] **弹窗规范**：复用 `ModalShell`（四档尺寸之一、含 `.occlude()`、`Esc` 关闭、取消在左/确认在右、无冗余副标题）。
- [ ] **多语言抗溢出**：中英文切换后，顶栏菜单、按钮、表单标签、列表行与状态栏均无换行错位或裁切。
- [ ] **最小视口**：在 `1040 × 640` 窗口下打开该模块无重叠、无不可滚动截断。
- [ ] **键盘与焦点**：`Esc` 按全局优先级关闭；输入框聚焦时不误触单键快捷键（`T / A / P / /`）。
