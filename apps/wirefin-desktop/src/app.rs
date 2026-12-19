use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, Theme, ThemeMode, TitleBar, h_flex, h_resizable,
    resizable_panel, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    App, Context, Div, Entity, FocusHandle, Focusable, FontWeight, KeyBinding, Render,
    SharedString, Window, actions, div, hsla, px,
};
use wirefin_analyzer::{analyze_packets, build_demo_packets, read_capture};
use wirefin_core::{
    AppProto, DecodedPacket, Direction, FlowChain, FlowFilter, FlowId, FocusRange, LayerLevel,
    PacketId, SelectionState, Severity, SortOrder, StageId, TimeDisplayMode,
};

use crate::view_model::{
    ascii_glyph, build_hex_rows, format_duration_ns, format_timestamp, gantt_ratio,
    next_sort_order, next_time_mode, sort_order_label, time_mode_label, visible_flows,
};

actions!(
    wirefin,
    [
        ToggleTheme,
        ToggleAi,
        TogglePinSelected,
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
        KeyBinding::new("p", TogglePinSelected, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("/", FocusSearch, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("escape", CloseOverlay, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("cmd-,", OpenSettings, Some(ROOT_CONTEXT)),
        KeyBinding::new("ctrl-,", OpenSettings, Some(ROOT_CONTEXT)),
    ]);
}

pub(crate) struct WirefinApp {
    focus_handle: FocusHandle,
    search_input: Entity<InputState>,
    source_label: String,
    flows: Vec<FlowChain>,
    filter: FlowFilter,
    sort_order: SortOrder,
    time_mode: TimeDisplayMode,
    pinned_flows: BTreeSet<FlowId>,
    collapsed_stages: BTreeSet<StageId>,
    /// 单包抽屉中用户手动切换展开/折叠的层（按当前选中包的 LayerLevel 维度记录，避免内存随包数膨胀）。
    toggled_layers: BTreeSet<LayerLevel>,
    selection: SelectionState,
    ai_open: bool,
    settings_open: bool,
}

impl WirefinApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索 Host / 协议 / 端口"));
        let (flows, source_label) = load_initial_flows();
        let mut selection = SelectionState::new();
        selection.selected_flow = flows.first().map(|f| f.id);

        Self {
            focus_handle: cx.focus_handle(),
            search_input,
            source_label,
            flows,
            filter: FlowFilter::default(),
            sort_order: SortOrder::Time,
            time_mode: TimeDisplayMode::RelativeToFlow,
            pinned_flows: BTreeSet::new(),
            collapsed_stages: BTreeSet::new(),
            toggled_layers: BTreeSet::new(),
            selection,
            ai_open: false,
            settings_open: false,
        }
    }

    fn sync_search_text(&mut self, cx: &App) {
        self.filter.search_text = self.search_input.read(cx).value().to_string();
    }

    fn load_demo(&mut self, cx: &mut Context<Self>) {
        self.flows = analyze_packets(&build_demo_packets());
        self.source_label = "示例 · demo.pcapng".to_string();
        self.collapsed_stages.clear();
        self.toggled_layers.clear();
        self.selection = SelectionState::new();
        self.selection.selected_flow = self.flows.first().map(|f| f.id);
        cx.notify();
    }

    fn current_flow(&self) -> Option<&FlowChain> {
        let id = self.selection.selected_flow?;
        self.flows.iter().find(|f| f.id == id)
    }

    fn current_packet(&self) -> Option<&DecodedPacket> {
        let pkt_id = self.selection.selected_packet?;
        self.current_flow()?.find_packet(pkt_id)
    }

    fn select_flow(&mut self, id: FlowId, cx: &mut Context<Self>) {
        if self.selection.selected_flow != Some(id) {
            self.selection.selected_flow = Some(id);
            self.selection.selected_packet = None;
            self.selection.hovered_hex = None;
            self.selection.pinned_hex = None;
            self.toggled_layers.clear();
            cx.notify();
        }
    }

    fn select_packet(&mut self, pkt_id: PacketId, cx: &mut Context<Self>) {
        self.selection.selected_packet = Some(pkt_id);
        self.selection.hovered_hex = None;
        self.selection.pinned_hex = None;
        self.toggled_layers.clear();
        // 跳转到某个包时，确保它所属的 Stage 处于展开态。
        let target_stage = self.current_flow().and_then(|flow| {
            flow.stages
                .iter()
                .find(|stage| stage.packets.iter().any(|p| p.id == pkt_id))
                .map(|stage| stage.id)
        });
        if let Some(stage_id) = target_stage {
            self.collapsed_stages.remove(&stage_id);
        }
        cx.notify();
    }

    fn toggle_pin(&mut self, id: FlowId, cx: &mut Context<Self>) {
        if !self.pinned_flows.remove(&id) {
            self.pinned_flows.insert(id);
        }
        cx.notify();
    }

    fn toggle_stage(&mut self, id: StageId, cx: &mut Context<Self>) {
        if !self.collapsed_stages.remove(&id) {
            self.collapsed_stages.insert(id);
        }
        cx.notify();
    }

    fn toggle_all_stages(&mut self, cx: &mut Context<Self>) {
        let Some(flow) = self.current_flow() else {
            return;
        };
        let stage_ids: Vec<StageId> = flow.stages.iter().map(|s| s.id).collect();
        let all_collapsed = !stage_ids.is_empty()
            && stage_ids
                .iter()
                .all(|id| self.collapsed_stages.contains(id));
        if all_collapsed {
            for id in stage_ids {
                self.collapsed_stages.remove(&id);
            }
        } else {
            for id in stage_ids {
                self.collapsed_stages.insert(id);
            }
        }
        cx.notify();
    }

    fn is_layer_open(&self, idx: usize, level: LayerLevel) -> bool {
        let default_open = idx < self.selection.layer_expand_depth as usize;
        if self.toggled_layers.contains(&level) {
            !default_open
        } else {
            default_open
        }
    }

    fn toggle_layer(&mut self, level: LayerLevel, cx: &mut Context<Self>) {
        if !self.toggled_layers.remove(&level) {
            self.toggled_layers.insert(level);
        }
        cx.notify();
    }

    fn set_layer_depth(&mut self, depth: u8, cx: &mut Context<Self>) {
        self.selection.layer_expand_depth = depth;
        self.toggled_layers.clear();
        cx.notify();
    }

    fn pin_hex_range(
        &mut self,
        range: wirefin_core::ByteRange,
        label: String,
        cx: &mut Context<Self>,
    ) {
        self.selection.pinned_hex = Some(FocusRange { range, label });
        cx.notify();
    }

    fn reconcile_selection(&mut self) {
        let visible_ids: Vec<FlowId> = visible_flows(
            &self.flows,
            &self.filter,
            &self.pinned_flows,
            self.sort_order,
        )
        .into_iter()
        .map(|f| f.id)
        .collect();
        self.selection.reconcile_visible_flows(&visible_ids);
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

    fn toggle_ai(&mut self, cx: &mut Context<Self>) {
        self.ai_open = !self.ai_open;
        cx.notify();
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings_open = true;
        self.focus_handle.focus(window, cx);
        cx.notify();
    }

    fn on_toggle_theme(&mut self, _: &ToggleTheme, window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_theme(window, cx);
    }

    fn on_toggle_ai(&mut self, _: &ToggleAi, _window: &mut Window, cx: &mut Context<Self>) {
        self.toggle_ai(cx);
    }

    fn on_toggle_pin_selected(
        &mut self,
        _: &TogglePinSelected,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(id) = self.selection.selected_flow {
            self.toggle_pin(id, cx);
        }
    }

    fn on_open_settings(&mut self, _: &OpenSettings, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings(window, cx);
    }

    fn on_close_overlay(&mut self, _: &CloseOverlay, _window: &mut Window, cx: &mut Context<Self>) {
        // Esc 关闭优先级：右键菜单（待补）> 模态弹窗 > 锁定 Hex 焦点 > 单包抽屉
        if self.settings_open {
            self.settings_open = false;
            cx.notify();
        } else if self.selection.handle_escape_in_drawer() {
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
                            .child("M3"),
                    ),
            )
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        Button::new("load-demo")
                            .ghost()
                            .small()
                            .label("加载示例")
                            .on_click(cx.listener(|this, _, _window, cx| this.load_demo(cx))),
                    )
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
        let ok = hsla(142. / 360., 0.55, 0.45, 1.0);
        let has_flows = !self.flows.is_empty();

        h_flex()
            .h(px(38.))
            .px_3()
            .justify_between()
            .border_b_1()
            .border_color(border)
            .bg(bg)
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .size(px(6.))
                            .rounded_full()
                            .bg(if has_flows { ok } else { muted }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .child(SharedString::from(self.source_label.clone())),
                    )
                    .child(div().text_xs().text_color(muted).child("·"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .child(SharedString::from(format!("{} 条会话", self.flows.len()))),
                    ),
            )
            .child(
                h_flex()
                    .gap_3()
                    .child(Self::shortcut_hint("/", "搜索", cx))
                    .child(Self::shortcut_hint("P", "置顶", cx))
                    .child(Self::shortcut_hint("T", "主题", cx))
                    .child(Self::shortcut_hint("A", "AI", cx))
                    .child(Self::shortcut_hint("⌘,", "设置", cx)),
            )
    }

    fn render_flows(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().sidebar;
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;
        let active_bg = cx.theme().accent;
        let mono = cx.theme().mono_font_family.clone();
        let err_color = hsla(0., 0.72, 0.58, 1.0);
        let warn_color = hsla(38. / 360., 0.85, 0.55, 1.0);
        let ok_color = hsla(142. / 360., 0.55, 0.48, 1.0);

        let flows = visible_flows(
            &self.flows,
            &self.filter,
            &self.pinned_flows,
            self.sort_order,
        );
        let count_text = format!("{}", flows.len());
        let excluded_hosts: Vec<String> = self.filter.excluded_hosts.iter().cloned().collect();
        let only_hosts: Vec<String> = self.filter.only_hosts.iter().cloned().collect();

        let mut list = v_flex()
            .id("flows-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        if flows.is_empty() {
            list = list.child(
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .p_6()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .child("没有匹配的会话"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted)
                            .text_center()
                            .child("可清除筛选条件或点击顶部「加载示例」。"),
                    ),
            );
        } else {
            for flow in flows {
                let fid = flow.id;
                let selected = self.selection.selected_flow == Some(fid);
                let pinned = self.pinned_flows.contains(&fid);
                let dot_color = match flow.severity {
                    Severity::Error => err_color,
                    Severity::Warn => warn_color,
                    Severity::Ok => ok_color,
                };
                let subtitle = if let Some(ref p) = flow.process {
                    format!("{} · {}({})", flow.service_name, p.name, p.pid)
                } else {
                    flow.service_name.clone()
                };
                let flag_text = flow.flag_text.clone();
                let dur = format_duration_ns(flow.duration_ns());
                let title = flow.title.clone();
                let proto = flow.app_proto.label();

                list = list.child(
                    h_flex()
                        .id(("flow-row", fid.0))
                        .pl_2()
                        .pr_1()
                        .py_2()
                        .gap_1()
                        .border_b_1()
                        .border_l_2()
                        .border_color(if selected {
                            hsla(210. / 360., 0.85, 0.58, 1.0)
                        } else {
                            border
                        })
                        .bg(if selected { active_bg } else { bg })
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.select_flow(fid, cx);
                        }))
                        .child(div().size(px(7.)).rounded_full().bg(dot_color))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(2.))
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(SharedString::from(title)),
                                        )
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_xs()
                                                .text_color(muted)
                                                .child(SharedString::from(dur)),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_xs()
                                                .text_color(muted)
                                                .child(SharedString::from(subtitle)),
                                        )
                                        .child(
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .px(px(4.))
                                                        .rounded(px(3.))
                                                        .border_1()
                                                        .border_color(border)
                                                        .font_family(mono.clone())
                                                        .text_xs()
                                                        .text_color(muted)
                                                        .child(proto),
                                                )
                                                .when_some(flag_text, |el, flag| {
                                                    el.child(
                                                        div()
                                                            .px(px(4.))
                                                            .rounded(px(3.))
                                                            .bg(hsla(0., 0.65, 0.45, 0.18))
                                                            .font_family(mono.clone())
                                                            .text_xs()
                                                            .text_color(err_color)
                                                            .child(SharedString::from(flag)),
                                                    )
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .id(("pin-flow", fid.0))
                                .w(px(22.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(px(4.))
                                .cursor_pointer()
                                .text_xs()
                                .text_color(if pinned {
                                    hsla(42. / 360., 0.90, 0.55, 1.0)
                                } else {
                                    muted
                                })
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.toggle_pin(fid, cx);
                                }))
                                .child(if pinned { "★" } else { "☆" }),
                        ),
                );
            }
        }

        v_flex()
            .size_full()
            .bg(bg)
            .child(Self::panel_header_dyn("FLOWS", count_text, cx))
            .child(
                v_flex()
                    .px_3()
                    .pt_2()
                    .pb_2()
                    .gap_2()
                    .border_b_1()
                    .border_color(border)
                    .child(Input::new(&self.search_input).small())
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_1()
                            .child(self.filter_pill(
                                "f-all",
                                "全部",
                                !self.filter.only_errors && self.filter.proto_filter.is_none(),
                                |f| {
                                    f.only_errors = false;
                                    f.proto_filter = None;
                                },
                                cx,
                            ))
                            .child(self.filter_pill(
                                "f-err",
                                "异常",
                                self.filter.only_errors,
                                |f| {
                                    f.only_errors = !f.only_errors;
                                },
                                cx,
                            ))
                            .child(self.filter_pill(
                                "f-http",
                                "HTTP",
                                self.filter.proto_filter == Some(AppProto::Http1),
                                |f| {
                                    f.proto_filter = if f.proto_filter == Some(AppProto::Http1) {
                                        None
                                    } else {
                                        Some(AppProto::Http1)
                                    };
                                },
                                cx,
                            ))
                            .child(self.filter_pill(
                                "f-https",
                                "HTTPS",
                                self.filter.proto_filter == Some(AppProto::Https),
                                |f| {
                                    f.proto_filter = if f.proto_filter == Some(AppProto::Https) {
                                        None
                                    } else {
                                        Some(AppProto::Https)
                                    };
                                },
                                cx,
                            ))
                            .child(self.filter_pill(
                                "f-dns",
                                "DNS",
                                self.filter.proto_filter == Some(AppProto::Dns),
                                |f| {
                                    f.proto_filter = if f.proto_filter == Some(AppProto::Dns) {
                                        None
                                    } else {
                                        Some(AppProto::Dns)
                                    };
                                },
                                cx,
                            )),
                    )
                    .when(!only_hosts.is_empty() || !excluded_hosts.is_empty(), |el| {
                        el.child(
                            h_flex()
                                .flex_wrap()
                                .gap_1()
                                .children(only_hosts.into_iter().enumerate().map(|(i, host)| {
                                    let label = format!("仅 {host} ✕");
                                    Button::new(("only-host", i))
                                        .outline()
                                        .small()
                                        .label(SharedString::from(label))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.filter.only_hosts.remove(&host);
                                            this.reconcile_selection();
                                            cx.notify();
                                        }))
                                }))
                                .children(excluded_hosts.into_iter().enumerate().map(
                                    |(i, host)| {
                                        let label = format!("恢复 {host}");
                                        Button::new(("excl-host", i))
                                            .outline()
                                            .small()
                                            .label(SharedString::from(label))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                this.filter.excluded_hosts.remove(&host);
                                                this.reconcile_selection();
                                                cx.notify();
                                            }))
                                    },
                                )),
                        )
                    }),
            )
            .child(list)
            .child(
                h_flex()
                    .h(px(32.))
                    .px_3()
                    .justify_between()
                    .border_t_1()
                    .border_color(border)
                    .child(
                        Button::new("sort-order")
                            .ghost()
                            .small()
                            .label(sort_order_label(self.sort_order))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.sort_order = next_sort_order(this.sort_order);
                                cx.notify();
                            })),
                    )
                    .when(self.filter.has_active_chips(), |el| {
                        el.child(
                            Button::new("clear-filters")
                                .ghost()
                                .small()
                                .label("清除筛选")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.filter.clear_all();
                                    this.reconcile_selection();
                                    cx.notify();
                                })),
                        )
                    }),
            )
    }

    fn filter_pill(
        &self,
        id: &'static str,
        label: &'static str,
        active: bool,
        mutate: impl Fn(&mut FlowFilter) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut btn = Button::new(id).small().label(label);
        btn = if active { btn.outline() } else { btn.ghost() };
        btn.on_click(cx.listener(move |this, _, _window, cx| {
            mutate(&mut this.filter);
            this.reconcile_selection();
            cx.notify();
        }))
    }

    fn render_timeflow(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().background;
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;
        let mono = cx.theme().mono_font_family.clone();
        let err_color = hsla(0., 0.72, 0.58, 1.0);
        let warn_color = hsla(38. / 360., 0.85, 0.55, 1.0);
        let active_bg = cx.theme().accent;

        let Some(flow) = self.current_flow() else {
            return v_flex()
                .size_full()
                .bg(bg)
                .child(Self::panel_header("TIMEFLOW", "阶段时序", cx))
                .child(
                    v_flex()
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .px_8()
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .child("请选择一条会话"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(muted)
                                .child("左栏点击会话链即可查看双向时序与中断断口。"),
                        ),
                );
        };

        let flow_id = flow.id;
        let total_ns = flow.duration_ns().max(1);
        let service_name = flow.service_name.clone();
        let endpoints = format!("{} ↔ {}", flow.key.client, flow.key.server);
        let flow_summary = format!(
            "{} · {} · {} pkts",
            flow.app_proto.label(),
            format_duration_ns(flow.duration_ns()),
            flow.packet_count()
        );
        let selected_pkt_id = self.selection.selected_packet;
        let selected_pair = selected_pkt_id.and_then(|pid| flow.find_packet(pid)?.pair_id);

        let mut timeline = v_flex()
            .id("timeflow-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();

        for stage in &flow.stages {
            let sid = stage.id;
            let collapsed = self.collapsed_stages.contains(&sid);
            let chevron = if collapsed { "▸" } else { "▾" };
            let st_title = stage.title.clone();
            let st_meta = format!(
                "{} · {} pkts",
                format_duration_ns(stage.duration_ns()),
                stage.packets.len()
            );

            timeline = timeline.child(
                h_flex()
                    .id(("stage-hdr", sid.0))
                    .h(px(30.))
                    .px_3()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .bg(cx.theme().sidebar)
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.toggle_stage(sid, cx);
                    }))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().text_xs().text_color(muted).child(chevron))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(SharedString::from(st_title)),
                            ),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(muted)
                            .child(SharedString::from(st_meta)),
                    ),
            );

            if collapsed {
                continue;
            }

            for pkt in &stage.packets {
                let pid = pkt.id;
                let is_selected = selected_pkt_id == Some(pid);
                let is_paired =
                    selected_pair.is_some() && pkt.pair_id == selected_pair && !is_selected;
                let ts_text = format_timestamp(
                    pkt.timestamp_ns,
                    pkt.rel_ns,
                    pkt.delta_prev_ns,
                    self.time_mode,
                );
                let glyph_color = match pkt.direction {
                    Direction::Error => err_color,
                    Direction::Retransmission => warn_color,
                    _ => muted,
                };
                let bar_px = (gantt_ratio(pkt.rel_ns, total_ns) * 80.0).max(6.0);
                let pair_btn = flow.find_peer(pid).map(|peer| (peer.id, peer.frame_no));
                let row_bg = if is_selected {
                    active_bg
                } else if is_paired {
                    hsla(210. / 360., 0.7, 0.5, 0.12)
                } else {
                    bg
                };

                timeline = timeline.child(
                    h_flex()
                        .id(("pkt-row", pid.0))
                        .h(px(30.))
                        .px_4()
                        .gap_3()
                        .border_b_1()
                        .border_color(border)
                        .bg(row_bg)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.select_packet(pid, cx);
                        }))
                        .child(
                            div()
                                .w(px(34.))
                                .font_family(mono.clone())
                                .text_xs()
                                .text_color(muted)
                                .child(SharedString::from(format!("#{}", pkt.frame_no))),
                        )
                        .child(
                            div()
                                .w(px(72.))
                                .font_family(mono.clone())
                                .text_xs()
                                .text_color(muted)
                                .child(SharedString::from(ts_text)),
                        )
                        .child(
                            div()
                                .w(px(16.))
                                .text_xs()
                                .text_color(glyph_color)
                                .child(pkt.direction.glyph()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_xs()
                                .child(SharedString::from(pkt.summary.clone())),
                        )
                        .when_some(pair_btn, |el, (peer_id, peer_no)| {
                            el.child(
                                Button::new(("pair-jump", pid.0))
                                    .ghost()
                                    .small()
                                    .label(SharedString::from(format!("↔ #{peer_no}")))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.select_packet(peer_id, cx);
                                    })),
                            )
                        })
                        .child(
                            div()
                                .w(px(80.))
                                .h(px(6.))
                                .flex_shrink_0()
                                .rounded(px(3.))
                                .bg(hsla(0., 0., 0.5, 0.18))
                                .child(div().w(px(bar_px)).h(px(6.)).rounded(px(3.)).bg(
                                    if pkt.direction == Direction::Error {
                                        err_color
                                    } else {
                                        hsla(210. / 360., 0.72, 0.62, 1.0)
                                    },
                                )),
                        ),
                );
            }

            if let Some(ref brk) = stage.break_event {
                let brk_ts = format_timestamp(
                    brk.timestamp_ns,
                    brk.rel_ns,
                    0,
                    TimeDisplayMode::RelativeToFlow,
                );
                timeline = timeline.child(
                    h_flex()
                        .h(px(28.))
                        .px_4()
                        .gap_3()
                        .border_b_1()
                        .border_color(border)
                        .bg(hsla(0., 0.65, 0.45, 0.10))
                        .child(
                            div()
                                .w(px(34.))
                                .font_family(mono.clone())
                                .text_xs()
                                .text_color(err_color)
                                .child("┄┄┄"),
                        )
                        .child(
                            div()
                                .w(px(72.))
                                .font_family(mono.clone())
                                .text_xs()
                                .text_color(err_color)
                                .child(SharedString::from(brk_ts)),
                        )
                        .child(div().w(px(16.)).text_xs().text_color(err_color).child("✕"))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(err_color)
                                .child(SharedString::from(brk.summary.clone())),
                        ),
                );
            }
        }

        v_flex()
            .size_full()
            .bg(bg)
            .child(
                v_flex()
                    .px_3()
                    .py(px(6.))
                    .gap(px(2.))
                    .border_b_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .gap_2()
                            .justify_between()
                            .child(
                                h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(SharedString::from(service_name.clone())),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_xs()
                                            .text_color(muted)
                                            .child(SharedString::from(endpoints)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .gap_1()
                                    .child(
                                        Button::new("filter-only-host")
                                            .ghost()
                                            .small()
                                            .label("仅看 Host")
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                this.filter.only_hosts.insert(service_name.clone());
                                                this.reconcile_selection();
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("hide-host")
                                            .ghost()
                                            .small()
                                            .label("隐藏 Host")
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                if let Some(f) =
                                                    this.flows.iter().find(|x| x.id == flow_id)
                                                {
                                                    this.filter
                                                        .excluded_hosts
                                                        .insert(f.service_name.clone());
                                                }
                                                this.reconcile_selection();
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("time-mode")
                                            .ghost()
                                            .small()
                                            .label(time_mode_label(self.time_mode))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.time_mode = next_time_mode(this.time_mode);
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("toggle-stages")
                                            .ghost()
                                            .small()
                                            .label("折叠/展开")
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.toggle_all_stages(cx);
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(muted)
                            .child(SharedString::from(flow_summary)),
                    ),
            )
            .child(timeline)
    }

    fn render_packet(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let bg = cx.theme().background;
        let border = cx.theme().border;
        let muted = cx.theme().muted_foreground;
        let mono = cx.theme().mono_font_family.clone();
        let active_bg = cx.theme().accent;

        let Some(pkt) = self.current_packet() else {
            return v_flex().size_full().bg(bg);
        };
        let peer_info = self
            .current_flow()
            .and_then(|f| f.find_peer(pkt.id))
            .map(|p| (p.id, p.frame_no));
        let header_title = format!(
            "#{} · +{} · {}B",
            pkt.frame_no,
            format_duration_ns(pkt.rel_ns),
            pkt.wire_len
        );
        let active_focus = self.selection.active_hex_focus();
        let focus_range = active_focus.map(|f| f.range);
        let focus_label = active_focus
            .map(|f| f.label.clone())
            .unwrap_or_else(|| format!("Hex ({} B) · 点击字段或字节联动高亮", pkt.raw_bytes.len()));
        let focus_offset_text = focus_range
            .map(|r| format!("0x{:02x}..0x{:02x}", r.start, r.end))
            .unwrap_or_default();

        let mut tree = v_flex()
            .id("packet-tree-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_2()
            .gap_1();

        for (idx, layer) in pkt.layers.iter().enumerate() {
            let level = layer.level;
            let open = self.is_layer_open(idx, level);
            let l_range = layer.byte_range;
            let l_label = format!("{} · {}", level.label(), layer.title);
            let is_layer_focused = focus_range == Some(l_range);

            let mut card = v_flex()
                .rounded(px(4.))
                .border_1()
                .border_color(border)
                .child(
                    h_flex()
                        .id(("layer-hdr", idx))
                        .px_2()
                        .py_1()
                        .justify_between()
                        .bg(if is_layer_focused {
                            active_bg
                        } else {
                            cx.theme().sidebar
                        })
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.toggle_layer(level, cx);
                            this.pin_hex_range(l_range, l_label.clone(), cx);
                        }))
                        .child(
                            h_flex()
                                .gap_2()
                                .min_w_0()
                                .child(div().text_xs().text_color(muted).child(if open {
                                    "▾"
                                } else {
                                    "▸"
                                }))
                                .child(
                                    div()
                                        .px(px(4.))
                                        .rounded(px(3.))
                                        .border_1()
                                        .border_color(border)
                                        .font_family(mono.clone())
                                        .text_xs()
                                        .child(level.label()),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(SharedString::from(layer.title.clone())),
                                ),
                        )
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_xs()
                                .text_color(muted)
                                .child(SharedString::from(format!(
                                    "{}..{}",
                                    l_range.start, l_range.end
                                ))),
                        ),
                );

            if open && !layer.fields.is_empty() {
                for (fi, field) in layer.fields.iter().enumerate() {
                    let fr = field.byte_range;
                    let flabel = format!("{} · {}: {}", level.label(), field.name, field.value);
                    let f_focused = focus_range == Some(fr);
                    card = card.child(
                        h_flex()
                            .id(("field-row", idx * 1000 + fi))
                            .px_3()
                            .py(px(3.))
                            .justify_between()
                            .gap_2()
                            .border_t_1()
                            .border_color(border)
                            .bg(if f_focused { active_bg } else { bg })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.pin_hex_range(fr, flabel.clone(), cx);
                            }))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(muted)
                                    .child(SharedString::from(field.name.clone())),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_xs()
                                    .text_right()
                                    .child(SharedString::from(field.value.clone())),
                            ),
                    );
                }
            }
            let indent = (idx.min(4) as f32) * 8.0;
            tree = tree.child(
                div()
                    .pl(px(indent))
                    .when(idx > 0, |el| {
                        el.border_l_2()
                            .border_color(hsla(210. / 360., 0.35, 0.55, 0.28))
                    })
                    .child(card),
            );
        }

        // Bottom-docked Hex + ASCII grid
        let hex_rows = build_hex_rows(&pkt.raw_bytes);
        let mut hex_grid = v_flex()
            .id("hex-scroll")
            .h(px(190.))
            .overflow_y_scroll()
            .p_2()
            .gap(px(1.));

        for row in hex_rows {
            let addr = format!("{:04x}", row.base_offset);
            let mut byte_cells = h_flex().gap(px(2.)).flex_shrink_0();
            let mut ascii_cells = h_flex().flex_shrink_0();
            for col in 0..16usize {
                if col == 8 {
                    byte_cells = byte_cells.child(div().w(px(6.)));
                }
                if let Some((offset, b)) = row.bytes.get(col).copied() {
                    let focused = focus_range.is_some_and(|r| r.contains(offset));
                    let cell_bg = if focused {
                        hsla(210. / 360., 0.75, 0.55, 0.30)
                    } else {
                        bg
                    };
                    byte_cells = byte_cells.child(
                        div()
                            .id(("hex-b", offset))
                            .w(px(16.))
                            .flex()
                            .justify_center()
                            .rounded(px(2.))
                            .bg(cell_bg)
                            .font_family(mono.clone())
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                if let Some(p) = this.current_packet()
                                    && let Some(hit) = p.resolve_hex_offset(offset)
                                {
                                    this.pin_hex_range(hit.byte_range, hit.label(), cx);
                                }
                            }))
                            .child(SharedString::from(format!("{b:02x}"))),
                    );
                    ascii_cells = ascii_cells.child(
                        div()
                            .w(px(7.))
                            .bg(cell_bg)
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(if focused {
                                cx.theme().foreground
                            } else {
                                muted
                            })
                            .child(SharedString::from(ascii_glyph(b).to_string())),
                    );
                } else {
                    byte_cells = byte_cells.child(div().w(px(16.)));
                    ascii_cells = ascii_cells.child(div().w(px(7.)));
                }
            }
            hex_grid = hex_grid.child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .w(px(34.))
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(muted)
                            .child(SharedString::from(addr)),
                    )
                    .child(byte_cells)
                    .child(ascii_cells),
            );
        }

        v_flex()
            .size_full()
            .bg(bg)
            .child(
                h_flex()
                    .h(px(36.))
                    .px_3()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(SharedString::from(header_title)),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .when_some(peer_info, |el, (peer_id, peer_no)| {
                                el.child(
                                    Button::new("drawer-pair-jump")
                                        .ghost()
                                        .small()
                                        .label(SharedString::from(format!("↔ #{peer_no}")))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.select_packet(peer_id, cx);
                                        })),
                                )
                            })
                            .child(
                                Button::new("drawer-close")
                                    .ghost()
                                    .small()
                                    .label("✕")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.selection.selected_packet = None;
                                        this.selection.hovered_hex = None;
                                        this.selection.pinned_hex = None;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .px_2()
                    .py_1()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_xs()
                            .text_color(muted)
                            .child("L7 › L4 › L3 › L2 › L1"),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(self.depth_pill("depth-1", "Top", 1, cx))
                            .child(self.depth_pill("depth-2", "L7–L4", 2, cx))
                            .child(self.depth_pill("depth-5", "All", 5, cx)),
                    ),
            )
            .child(tree)
            .child(
                v_flex()
                    .border_t_1()
                    .border_color(border)
                    .bg(cx.theme().sidebar)
                    .child(
                        h_flex()
                            .h(px(26.))
                            .px_3()
                            .justify_between()
                            .border_b_1()
                            .border_color(border)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_xs()
                                    .text_color(muted)
                                    .child(SharedString::from(focus_label)),
                            )
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_xs()
                                    .text_color(muted)
                                    .child(SharedString::from(focus_offset_text)),
                            ),
                    )
                    .child(hex_grid),
            )
    }

    fn depth_pill(
        &self,
        id: &'static str,
        label: &'static str,
        depth: u8,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut btn = Button::new(id).small().label(label);
        btn = if self.selection.layer_expand_depth == depth {
            btn.outline()
        } else {
            btn.ghost()
        };
        btn.on_click(cx.listener(move |this, _, _window, cx| {
            this.set_layer_depth(depth, cx);
        }))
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
                    .child(div().text_xs().text_color(muted).text_center().child(
                        "协议驱动 LLM Provider、独立 Agent CLI 与 MCP 工具将在 Milestone 5 接入。",
                    ))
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
                            .child("Milestone 3 · 离线 .pcapng 分析工作台已接入"),
                    )
                    .child(div().h(px(1.)).w_full().bg(border))
                    .child(Self::shortcut_row("/", "聚焦过滤搜索", cx))
                    .child(Self::shortcut_row("P", "置顶 / 取消置顶当前会话", cx))
                    .child(Self::shortcut_row("T", "切换深浅色", cx))
                    .child(Self::shortcut_row("A", "显示 / 收起 AI 面板", cx))
                    .child(Self::shortcut_row("⌘, / Ctrl+,", "打开设置", cx))
                    .child(Self::shortcut_row(
                        "Esc",
                        "关闭弹窗 / 清除 Hex 锁定 / 收起包详情",
                        cx,
                    ))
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
        Self::panel_header_dyn(title, meta.to_string(), cx)
    }

    fn panel_header_dyn(title: &'static str, meta: String, cx: &App) -> Div {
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
            .child(
                div()
                    .text_xs()
                    .text_color(muted)
                    .child(SharedString::from(meta)),
            )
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
}

impl Focusable for WirefinApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WirefinApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_search_text(cx);
        self.reconcile_selection();

        let background = cx.theme().background;
        let foreground = cx.theme().foreground;
        let packet_open = self.current_packet().is_some();

        let mut panels = h_resizable("wirefin-panels")
            .child(
                resizable_panel()
                    .size(px(316.))
                    .size_range(px(260.)..px(460.))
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

        if packet_open {
            panels = panels.child(
                resizable_panel()
                    .size(px(468.))
                    .size_range(px(380.)..px(680.))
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
            .on_action(cx.listener(Self::on_toggle_pin_selected))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(Self::on_close_overlay))
            .on_action(cx.listener(Self::on_focus_search))
    }
}

fn load_initial_flows() -> (Vec<FlowChain>, String) {
    let fixture_path = Path::new("fixtures/demo.pcapng");
    if let Ok(bytes) = fs::read(fixture_path)
        && let Ok(packets) = read_capture(&bytes)
    {
        return (
            analyze_packets(&packets),
            "示例 · fixtures/demo.pcapng".to_string(),
        );
    }
    (
        analyze_packets(&build_demo_packets()),
        "示例 · 内置演示".to_string(),
    )
}
