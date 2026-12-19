use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, Theme, ThemeMode, TitleBar, h_flex, h_resizable,
    resizable_panel, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Context, Div, Entity, FocusHandle, Focusable, FontWeight, KeyBinding, Render, Window,
    actions, div, hsla, px,
};

actions!(
    wirefin,
    [
        ToggleTheme,
        ToggleAi,
        OpenSettings,
        CloseOverlay,
        FocusSearch
    ]
);

/// 根视图的键盘上下文；输入框会叠加 `Input`，因此输入时不触发全局单键快捷键。
const ROOT_CONTEXT: &str = "Wirefin";
const SHORTCUT_CONTEXT: &str = "Wirefin && !Input";

pub(crate) fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("t", ToggleTheme, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("a", ToggleAi, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("/", FocusSearch, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("escape", CloseOverlay, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("cmd-,", OpenSettings, Some(ROOT_CONTEXT)),
        KeyBinding::new("ctrl-,", OpenSettings, Some(ROOT_CONTEXT)),
    ]);
}

pub(crate) struct WirefinApp {
    focus_handle: FocusHandle,
    search_input: Entity<InputState>,
    packet_open: bool,
    ai_open: bool,
    settings_open: bool,
}

impl WirefinApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索 Host / 协议 / 端口"));
        Self {
            focus_handle: cx.focus_handle(),
            search_input,
            // 单包详情默认收起，选中数据包后再展开（见实施方案第 1 节）。
            packet_open: false,
            ai_open: false,
            settings_open: false,
        }
    }

    fn set_theme(&mut self, mode: ThemeMode, window: &mut Window, cx: &mut Context<Self>) {
        Theme::change(mode, Some(window), cx);
        cx.notify();
    }

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = if cx.theme().mode.is_dark() {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        };
        self.set_theme(next, window, cx);
    }

    fn toggle_packet(&mut self, cx: &mut Context<Self>) {
        self.packet_open = !self.packet_open;
        cx.notify();
    }

    fn toggle_ai(&mut self, cx: &mut Context<Self>) {
        self.ai_open = !self.ai_open;
        cx.notify();
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings_open = true;
        // 设置浮层是模态的；把焦点从搜索框收回根视图，
        // 这样 Esc 不会被输入框的快捷键上下文截走。
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    fn on_toggle_theme(&mut self, _: &ToggleTheme, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_theme(window, cx);
    }

    fn on_toggle_ai(&mut self, _: &ToggleAi, _window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_ai(cx);
    }

    fn on_open_settings(&mut self, _: &OpenSettings, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings(window, cx);
    }

    fn on_close_overlay(&mut self, _: &CloseOverlay, _window: &mut Window, cx: &mut Context<Self>) {
        // Esc 关闭优先级：右键菜单（M3）> 模态弹窗 > 锁定 Hex 焦点（M3）> 单包抽屉
        if self.settings_open {
            self.settings_open = false;
            cx.notify();
        } else if self.packet_open {
            self.packet_open = false;
            cx.notify();
        }
    }

    fn on_focus_search(&mut self, _: &FocusSearch, window: &mut Window, cx: &mut Context<Self>) {
        let handle = self.search_input.read(cx).focus_handle(cx);
        handle.focus(window, cx);
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let border = cx.theme().border;
        let dark = cx.theme().mode.is_dark();

        TitleBar::new()
            .child(
                h_flex()
                    .flex_1()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Wirefin"),
                    )
                    .child(div().text_xs().text_color(muted).child("会话链网络检查器"))
                    .child(
                        div()
                            .px(px(5.))
                            .py(px(1.))
                            .rounded(px(3.))
                            .border_1()
                            .border_color(border)
                            .text_xs()
                            .text_color(muted)
                            .child("骨架版"),
                    ),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        Button::new("theme-toggle")
                            .ghost()
                            .small()
                            .label(if dark { "浅色" } else { "深色" })
                            .on_click(
                                cx.listener(|this, _, window, cx| this.toggle_theme(window, cx)),
                            ),
                    )
                    .child(
                        Button::new("packet-toggle")
                            .ghost()
                            .small()
                            .label(if self.packet_open {
                                "收起包详情"
                            } else {
                                "包详情"
                            })
                            .on_click(cx.listener(|this, _, _window, cx| this.toggle_packet(cx))),
                    )
                    .child(
                        Button::new("ai-toggle")
                            .ghost()
                            .small()
                            .label(if self.ai_open { "收起 AI" } else { "AI" })
                            .on_click(cx.listener(|this, _, _window, cx| this.toggle_ai(cx))),
                    )
                    .child(
                        Button::new("open-settings")
                            .ghost()
                            .small()
                            .label("设置")
                            .on_click(
                                cx.listener(|this, _, window, cx| this.open_settings(window, cx)),
                            ),
                    ),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let border = cx.theme().border;
        let bg = cx.theme().sidebar;
        let muted = cx.theme().muted_foreground;

        h_flex()
            .h(px(40.))
            .px_3()
            .justify_between()
            .border_b_1()
            .border_color(border)
            .bg(bg)
            .child(
                h_flex()
                    .gap_2()
                    .child(div().size(px(6.)).rounded_full().bg(muted))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .child("LIVE 未开始"),
                    )
                    .child(div().text_xs().text_color(muted).child("·"))
                    .child(div().text_xs().text_color(muted).child("未打开 .pcapng")),
            )
            .child(
                h_flex()
                    .gap_3()
                    .child(Self::shortcut_hint("/", "搜索", cx))
                    .child(Self::shortcut_hint("T", "主题", cx))
                    .child(Self::shortcut_hint("A", "AI", cx))
                    .child(Self::shortcut_hint("⌘,", "设置", cx)),
            )
    }

    fn render_flows(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().sidebar;
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;

        v_flex()
            .size_full()
            .bg(bg)
            .child(Self::panel_header("FLOWS", "0", cx))
            .child(
                div()
                    .px_3()
                    .pt_2()
                    .pb_1()
                    .child(Input::new(&self.search_input).small()),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_6()
                    .child(div().text_2xl().text_color(muted).child("◇"))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child("还没有会话"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .text_center()
                            .child("打开 .pcapng 或开始抓包后，会话链会显示在这里。"),
                    ),
            )
            .child(
                h_flex()
                    .h(px(32.))
                    .px_3()
                    .gap_2()
                    .border_t_1()
                    .border_color(border)
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("会话将按阶段自动归拢"),
                    ),
            )
    }

    fn render_timeflow(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().background;
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;

        v_flex()
            .size_full()
            .bg(bg)
            .child(Self::panel_header("TIMEFLOW", "阶段时序", cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_8()
                    .child(div().text_2xl().text_color(muted).child("⇅"))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child("暂无时序数据"),
                    )
                    .child(
                        div().text_xs().text_color(muted).text_center().child(
                            "加载抓包后，DNS、握手、TLS 与 HTTP 事务会按时间展开并自动配对。",
                        ),
                    )
                    .child(
                        h_flex()
                            .mt_2()
                            .gap_1()
                            .child(Self::stage_chip("DNS Lookup", cx))
                            .child(div().text_xs().text_color(muted).child("→"))
                            .child(Self::stage_chip("TCP Handshake", cx))
                            .child(div().text_xs().text_color(muted).child("→"))
                            .child(Self::stage_chip("TLS Handshake", cx))
                            .child(div().text_xs().text_color(muted).child("→"))
                            .child(Self::stage_chip("HTTP #1", cx)),
                    ),
            )
            .child(
                h_flex()
                    .h(px(32.))
                    .px_3()
                    .gap_4()
                    .border_t_1()
                    .border_color(border)
                    .child(div().text_xs().text_color(muted).child("↓ 发出"))
                    .child(div().text_xs().text_color(muted).child("↑ 收到"))
                    .child(div().text_xs().text_color(muted).child("↻ 重传"))
                    .child(div().text_xs().text_color(muted).child("✕ 异常")),
            )
    }

    fn render_packet(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().background;
        let muted = cx.theme().muted_foreground;
        let mono = cx.theme().mono_font_family.clone();

        v_flex()
            .size_full()
            .bg(bg)
            .child(Self::panel_header("PACKET", "L7 → L1", cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_8()
                    .child(div().text_2xl().text_color(muted).child("▤"))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child("选择一个数据包"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .text_center()
                            .child("点击中栏的数据包，逐层查看封装字段与字节范围。"),
                    )
                    .child(
                        div()
                            .mt_2()
                            .font_family(mono)
                            .text_xs()
                            .text_color(muted)
                            .child("L7 → L4 → L3 → L2 → L1"),
                    ),
            )
    }

    fn render_ai(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().sidebar;
        let muted = cx.theme().muted_foreground;

        v_flex()
            .size_full()
            .bg(bg)
            .child(Self::panel_header("AI ASSISTANT", "M5 接入", cx))
            .child(
                v_flex()
                    .flex_1()
                    .min_h_0()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_8()
                    .child(div().text_2xl().text_color(muted).child("✦"))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child("AI 面板占位"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .text_center()
                            .child("LLM Provider、Agent CLI 与工具调用将在 Milestone 5 接入。"),
                    )
                    .child(
                        div()
                            .mt_2()
                            .text_xs()
                            .text_color(muted)
                            .child("按 A 收起此面板"),
                    ),
            )
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let border = cx.theme().border;
        let popover = cx.theme().popover;
        let muted = cx.theme().muted_foreground;
        let dark = cx.theme().mode.is_dark();
        let backdrop = if dark {
            hsla(0., 0., 0., 0.55)
        } else {
            hsla(0., 0., 0., 0.25)
        };

        div()
            .id("settings-overlay")
            .absolute()
            .top_0()
            .left_0()
            .w_full()
            .h_full()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .bg(backdrop)
            .child(
                v_flex()
                    .w(px(460.))
                    .p(px(22.))
                    .gap_3()
                    .rounded_lg()
                    .border_1()
                    .border_color(border)
                    .bg(popover)
                    .child(
                        h_flex()
                            .justify_between()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("设置"),
                            )
                            .child(
                                Button::new("settings-close")
                                    .ghost()
                                    .small()
                                    .label("关闭")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.settings_open = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("Milestone 1 · Workspace 骨架与首个 GPUI 窗口"),
                    )
                    .child(div().h(px(1.)).w_full().bg(border))
                    .child(Self::shortcut_row("/", "聚焦过滤搜索", cx))
                    .child(Self::shortcut_row("T", "切换深浅色", cx))
                    .child(Self::shortcut_row("A", "显示 / 收起 AI 面板", cx))
                    .child(Self::shortcut_row("⌘, / Ctrl+,", "打开设置", cx))
                    .child(Self::shortcut_row("Esc", "关闭设置浮层", cx))
                    .child(div().h(px(1.)).w_full().bg(border))
                    .child(
                        h_flex()
                            .justify_between()
                            .child(div().text_xs().text_color(muted).child(if dark {
                                "当前：深色主题"
                            } else {
                                "当前：浅色主题"
                            }))
                            .child(
                                Button::new("settings-theme-toggle")
                                    .outline()
                                    .small()
                                    .label("切换主题")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_theme(window, cx)
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child("Wirefin 0.1.0 · Apache-2.0"),
                    ),
            )
    }

    fn panel_header(title: &'static str, meta: &'static str, cx: &App) -> Div {
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;

        h_flex()
            .h(px(36.))
            .px_3()
            .justify_between()
            .border_b_1()
            .border_color(border)
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(div().text_xs().text_color(muted).child(meta))
    }

    fn keycap(key: &'static str, cx: &App) -> Div {
        h_flex()
            .px(px(5.))
            .py(px(1.))
            .rounded(px(3.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().background)
            .text_xs()
            .text_color(cx.theme().muted_foreground)
            .child(key)
    }

    fn shortcut_hint(key: &'static str, label: &'static str, cx: &App) -> Div {
        h_flex().gap_1().child(Self::keycap(key, cx)).child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
    }

    fn shortcut_row(key: &'static str, label: &'static str, cx: &App) -> Div {
        h_flex()
            .justify_between()
            .py(px(2.))
            .child(div().text_xs().child(label))
            .child(Self::keycap(key, cx))
    }

    fn stage_chip(label: &'static str, cx: &App) -> Div {
        h_flex()
            .px(px(8.))
            .py(px(2.))
            .rounded(px(4.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().muted)
            .text_xs()
            .text_color(cx.theme().muted_foreground)
            .child(label)
    }
}

impl Focusable for WirefinApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WirefinApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let background = cx.theme().background;
        let foreground = cx.theme().foreground;

        let mut panels = h_resizable("wirefin-panels")
            .child(
                resizable_panel()
                    .size(px(292.))
                    .size_range(px(220.)..px(420.))
                    .fixed()
                    .child(self.render_flows(cx)),
            )
            .child(resizable_panel().child(self.render_timeflow(cx)));

        if self.ai_open {
            panels = panels.child(
                resizable_panel()
                    .size(px(320.))
                    .size_range(px(240.)..px(480.))
                    .fixed()
                    .child(self.render_ai(cx)),
            );
        }

        if self.packet_open {
            panels = panels.child(
                resizable_panel()
                    .size(px(340.))
                    .size_range(px(280.)..px(520.))
                    .fixed()
                    .child(self.render_packet(cx)),
            );
        }

        v_flex()
            .id("wirefin-root")
            .key_context(ROOT_CONTEXT)
            .track_focus(&self.focus_handle)
            .relative()
            .size_full()
            .bg(background)
            .text_color(foreground)
            .child(self.render_title_bar(cx))
            .child(self.render_toolbar(cx))
            .child(div().flex_1().min_h_0().child(panels))
            .when(self.settings_open, |this| {
                this.child(self.render_settings(cx))
            })
            .on_action(cx.listener(Self::on_toggle_theme))
            .on_action(cx.listener(Self::on_toggle_ai))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(Self::on_close_overlay))
            .on_action(cx.listener(Self::on_focus_search))
    }
}
