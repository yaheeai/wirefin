use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui_kit::assets::IconName;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::clipboard::Clipboard;
use gpui_kit::component::highlighter::HighlightTheme;
use gpui_kit::component::input::{InputEvent, InputState, TextareaState};
#[cfg(not(target_os = "macos"))]
use gpui_kit::component::menu::AppMenuBar;
use gpui_kit::component::text::{SelectionFormat, TextView, TextViewStyle};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, ThemeMode, TitleBar, h_flex, h_resizable,
    resizable_panel, v_flex, v_resizable,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, AnyView, App, ClipboardItem, Context, Div, DragMoveEvent, Entity, ExternalPaths,
    FocusHandle, Focusable, FontWeight, Hsla, KeyDownEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, Overflow, PathPromptOptions, Pixels, Point, Render, ScrollHandle,
    SharedString, StyleRefinement, WeakEntity, Window, deferred, div, point, px, relative, rems,
};
use serde::{Deserialize, Serialize};
use wirefin_ai::{
    AiSettings, AiStreamChunk, ApiProtocol, ChatTurn, CliAgentConfig, CliAgentKind,
    DefaultAiTarget, EndpointSpec, ProviderConfig, ProviderPreset, SecretRedactor,
    WirefinToolStreamFilter, build_flow_digest, build_forensic_tool_system_prompt,
    build_http_stream_request_with_turns, default_settings_path, discover_installed_cli_agents,
    extract_wirefin_tool_calls, is_cli_installed, load_settings, run_cli_agent_stream,
    run_http_request_stream, save_settings, strip_wirefin_tool_calls, sync_installed_cli_agents,
};
use wirefin_analyzer::{analyze_packets, read_capture_with_secrets, write_pcapng};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use wirefin_capture::{CaptureConfig, DEFAULT_MAX_BATCH_SIZE, PacketSource};
use wirefin_capture::{
    InterfaceInfo, PermissionState, check_capture_permission, default_interfaces,
};
use wirefin_core::{
    AppProto, ByteSource, DecodedPacket, Direction, FlowChain, FlowFilter, FlowId, FocusRange,
    LayerLevel, LayerNode, LinkType, PacketId, RawPacket, SelectionState, Severity, SortOrder,
    StageId, TimeDisplayMode,
};
use wirefin_mcp::{
    DEFAULT_HTTP_PORT, HttpMcpConfig, HttpMcpHandle, McpClientKind, McpClientStatus,
    McpInstallOptions, McpLocalSettings, McpServer, McpTransportMode, detect_mcp_clients,
    generate_random_token, install_mcp_for_client, load_mcp_settings, render_client_config_preview,
    resolve_wirefin_cli_path, save_mcp_settings, uninstall_mcp_for_client,
};
use wirefin_protocol::{DecodedPayload, ReassembledStream, StreamSegment, TxSeverity};

use crate::app_menus::{
    AppMenuState, CloseCapture, CloseOverlay, CycleTimeMode, ExportCurrentFlow,
    ExportFilteredFlows, FocusSearch, OpenAbout, OpenCaptureFile, OpenCheckUpdate, OpenExpertInfo,
    OpenFollowStream, OpenInterfacePicker, OpenMcpSettings, OpenSettings, OpenShortcuts, OpenStats,
    OpenTcpTrend, OpenTlsKeylog, ROOT_CONTEXT, ResetLayout, ToggleAi, ToggleAiFloating,
    ToggleAllStages, ToggleLiveCapture, TogglePinSelected, ToggleTheme, sync_app_menus,
};
use crate::brand::{brand_icon, brand_lockup, brand_wordmark};
use crate::display_filter::{DisplayFilterStatus, parse_display_filter};
use crate::expert_info::{
    ExpertSeverity, LatencyLevel, classify_latency, collect_expert_info, diagnose_packet,
    highest_packet_severity, latency_share_pct,
};
use crate::flow_dissect::{
    FlowDeepAnalysis, PacketPayloadInspect, PacketTxRole, analyze_flow_deep,
    find_correlated_dns_flow, find_flows_using_dns, is_pure_tcp_ack, packet_endpoints,
    summarize_flow_meta,
};
use crate::i18n::{self, LanguagePreference, UiLang};
use crate::layout_tree::{
    DropZone, FloatingRect, LayoutNode, PaneKind, SplitAxis, compute_drop_zone,
};
use crate::settings::{AppSettings, Sm2KeyBinding, ThemePreference};
use crate::sm2_decrypt::{Sm2PrivateKey, load_sm2_private_key_file};
use crate::sslkeylog::{SslKeyLog, find_flow_client_random, load_sslkeylog, parse_sslkeylog_text};
use crate::stats::{compute_capture_stats, format_bytes};
use crate::tcp_trend::compute_tcp_trend;
use crate::tls_decrypt::{
    TlsDecryptResult, decrypt_flow_tlcp_with_sm2_keys, decrypt_flow_tls13, format_decrypted_text,
};
use crate::ui_kit::badge::{kbd_cap, pill_badge, status_dot};
use crate::ui_kit::button::{segmented_item, segmented_track, toolbar_icon_btn, toolbar_pill_btn};
use crate::ui_kit::icon::{wf_icon, wf_icon_colored};
use crate::ui_kit::input::{wf_input, wf_textarea};
use crate::ui_kit::menu::{
    MenuItemStyle, compute_context_menu_placement, estimate_menu_height, menu_item_shell,
    menu_panel, menu_separator,
};
use crate::ui_kit::modal::{
    ModalTier, modal_card, modal_card_auto, modal_close_btn, modal_footer_bar, modal_header_bar,
    modal_overlay, modal_title,
};
use crate::ui_kit::panel::pane_header;
use crate::ui_kit::platform_shortcut;
use crate::ui_tokens::{
    UiPalette, apply_wirefin_theme, layer_badge_colors, proto_badge_colors, tokens, ui_palette,
};
use crate::updater::{
    AUTO_UPDATE_CHECK_INTERVAL, UpdatePhase, UpdateReleaseInfo, check_for_update_blocking,
    download_update_blocking, effective_feed_url, install_and_restart,
};
use crate::view_model::{
    ascii_glyph, build_curl_command, build_hex_rows, format_duration_ns, format_raw_hex,
    format_timestamp, next_sort_order, next_time_mode, sort_order_label, time_mode_label,
    visible_flows,
};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum AiChatRole {
    User,
    Assistant,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AiChatMessage {
    role: AiChatRole,
    meta: String,
    #[serde(default)]
    thinking: String,
    #[serde(default)]
    thinking_ms: Option<u64>,
    text: String,
}

#[derive(Debug, Default)]
struct AiStreamState {
    thinking: String,
    content: String,
    thinking_started_at: Option<Instant>,
    thinking_ms: Option<u64>,
    done: bool,
    error: Option<String>,
    dirty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AiChatSession {
    id: u64,
    title: String,
    updated_at: u64,
    messages: Vec<AiChatMessage>,
}

fn ai_sessions_path() -> Option<std::path::PathBuf> {
    dirs::config_dir().map(|d| d.join("wirefin").join("ai_sessions.json"))
}

fn load_ai_sessions() -> Vec<AiChatSession> {
    let Some(path) = ai_sessions_path() else {
        return Vec::new();
    };
    let Ok(body) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&body).unwrap_or_default()
}

fn save_ai_sessions(sessions: &[AiChatSession]) {
    let Some(path) = ai_sessions_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(body) = serde_json::to_string_pretty(sessions) {
        let _ = fs::write(path, body);
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_session_age(updated_at: u64) -> String {
    let now = now_unix_secs();
    let diff = now.saturating_sub(updated_at);
    if diff < 60 {
        crate::i18n::tr("刚刚").to_string()
    } else if diff < 3600 {
        crate::tr_fmt!("{} 分钟前", "{}m ago", diff / 60)
    } else if diff < 86400 {
        crate::tr_fmt!("{} 小时前", "{}h ago", diff / 3600)
    } else {
        crate::tr_fmt!("{} 天前", "{}d ago", diff / 86400)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AiAttachment {
    Flow(FlowId),
    Packet {
        flow_id: FlowId,
        packet_id: PacketId,
    },
}

#[derive(Debug, Clone)]
enum AiDragPayload {
    Flow {
        flow_id: FlowId,
        label: String,
        proto: &'static str,
    },
    Packet {
        flow_id: FlowId,
        packet_id: PacketId,
        frame_no: u64,
        summary: String,
    },
}

struct AiDragPreview {
    payload: AiDragPayload,
    dark: bool,
    cursor_offset: Point<Pixels>,
}

impl Render for AiDragPreview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(self.dark);
        let mono = cx.theme().mono_font_family.clone();
        let card = match &self.payload {
            AiDragPayload::Flow {
                flow_id,
                label,
                proto,
            } => h_flex()
                .px(tokens::SPACE_2)
                .py(tokens::SPACE_1)
                .gap(tokens::SPACE_1_5)
                .items_center()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(pal.primary_bd)
                .bg(pal.surface)
                .shadow_md()
                .child(wf_icon_colored(
                    IconName::Layers,
                    tokens::ICON_XS,
                    pal.primary,
                ))
                .child(
                    div()
                        .font_family(mono)
                        .text_size(tokens::FONT_COMPACT)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.primary)
                        .child(SharedString::from(format!("#{}", flow_id.0))),
                )
                .child(
                    div()
                        .max_w(px(180.))
                        .truncate()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.fg)
                        .child(SharedString::from(label.clone())),
                )
                .child(pill_badge(*proto, pal.muted, pal.shell, pal.border)),
            AiDragPayload::Packet {
                frame_no, summary, ..
            } => h_flex()
                .px(tokens::SPACE_2)
                .py(tokens::SPACE_1)
                .gap(tokens::SPACE_1_5)
                .items_center()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(pal.violet_bd)
                .bg(pal.surface)
                .shadow_md()
                .child(wf_icon_colored(
                    IconName::FileText,
                    tokens::ICON_XS,
                    pal.violet,
                ))
                .child(
                    div()
                        .font_family(mono)
                        .text_size(tokens::FONT_COMPACT)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.violet)
                        .child(SharedString::from(format!("Frame #{frame_no}"))),
                )
                .child(
                    div()
                        .max_w(px(200.))
                        .truncate()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.fg)
                        .child(SharedString::from(summary.clone())),
                ),
        };
        // GPUI paints drag previews at `mouse_position - cursor_offset`; shift by
        // `cursor_offset + (12, 8)` so the badge stays anchored right beside the cursor
        // even when dragging wide middle-pane packet rows from their right half.
        div()
            .pl(self.cursor_offset.x + px(12.))
            .pt(self.cursor_offset.y + px(8.))
            .child(card)
    }
}

/// Drag payload for arbitrary shell-like pane rearrangement across the workspace split tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PaneDragPayload(PaneKind);

/// Translucent floating preview ghost rendered under the cursor while dragging a workspace pane.
struct PaneDragPreview {
    pane: PaneKind,
    cursor_offset: Point<Pixels>,
}

impl Render for PaneDragPreview {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        div()
            .pl(self.cursor_offset.x + px(12.))
            .pt(self.cursor_offset.y + px(8.))
            .child(
                h_flex()
                    .px(tokens::SPACE_2)
                    .py(tokens::SPACE_1)
                    .gap(tokens::SPACE_1_5)
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(pal.primary)
                    .bg(pal.surface)
                    .shadow_md()
                    .child(wf_icon_colored(
                        IconName::LayoutDashboard,
                        tokens::ICON_XS,
                        pal.primary,
                    ))
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(self.pane.display_label()),
                    ),
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloatDragMode {
    Move,
    ResizeE,
    ResizeW,
    ResizeS,
    ResizeSe,
}

#[derive(Debug, Clone, Copy)]
struct FloatDragState {
    mode: FloatDragMode,
    start_mouse: Point<Pixels>,
    start_rect: FloatingRect,
}

/// Isolated GPU-fast overlay entity that owns live floating-AI move/resize gestures.
///
/// Rendered as a sibling of `WirefinApp.cached(...)` inside `WirefinShell` so pointer
/// motion at 60–120 Hz never invalidates or re-renders the heavy packet workspace.
struct FloatDragOverlay {
    app: WeakEntity<WirefinApp>,
    active: Option<(FloatDragState, FloatingRect, SharedString)>,
}

impl FloatDragOverlay {
    fn new(app: WeakEntity<WirefinApp>) -> Self {
        Self { app, active: None }
    }

    fn begin_drag(&mut self, drag: FloatDragState, title: SharedString, cx: &mut Context<Self>) {
        self.active = Some((drag, drag.start_rect, title));
        cx.notify();
    }

    fn cancel(&mut self, cx: &mut Context<Self>) {
        if self.active.take().is_some() {
            cx.notify();
        }
    }
}

impl Render for FloatDragOverlay {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some((drag, rect, title)) = self.active.clone() else {
            return div().size_0().into_any_element();
        };
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let dim_label = format!(
            "{} × {}",
            rect.width.round() as i32,
            rect.height.round() as i32
        );

        let mut shield = div()
            .id("ai-float-drag-shield")
            .occlude()
            .absolute()
            .inset_0()
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                let Some((drag, ref mut live_rect, _)) = this.active else {
                    return;
                };
                let vp = window.viewport_size();
                let vw = f32::from(vp.width);
                let vh = f32::from(vp.height);
                let dx = f32::from(ev.position.x - drag.start_mouse.x);
                let dy = f32::from(ev.position.y - drag.start_mouse.y);
                let mut next = drag.start_rect;
                match drag.mode {
                    FloatDragMode::Move => {
                        next.x = drag.start_rect.x + dx;
                        next.y = drag.start_rect.y + dy;
                    }
                    FloatDragMode::ResizeE => {
                        next.width = drag.start_rect.width + dx;
                    }
                    FloatDragMode::ResizeS => {
                        next.height = drag.start_rect.height + dy;
                    }
                    FloatDragMode::ResizeSe => {
                        next.width = drag.start_rect.width + dx;
                        next.height = drag.start_rect.height + dy;
                    }
                    FloatDragMode::ResizeW => {
                        let max_dx = drag.start_rect.width - FloatingRect::MIN_W;
                        let clamped_dx = dx.min(max_dx);
                        next.x = drag.start_rect.x + clamped_dx;
                        next.width = drag.start_rect.width - clamped_dx;
                    }
                }
                let clamped = next.resolve_clamped(vw, vh);
                if (clamped.x - live_rect.x).abs() >= 0.5
                    || (clamped.y - live_rect.y).abs() >= 0.5
                    || (clamped.width - live_rect.width).abs() >= 0.5
                    || (clamped.height - live_rect.height).abs() >= 0.5
                {
                    *live_rect = clamped;
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if let Some((_, final_rect, _)) = this.active.take() {
                        let _ = this.app.update(cx, |app, cx| {
                            app.finish_ai_float_drag(final_rect, cx);
                        });
                        cx.notify();
                    }
                }),
            );

        shield = match drag.mode {
            FloatDragMode::Move => shield.cursor_grabbing(),
            FloatDragMode::ResizeE | FloatDragMode::ResizeW => shield.cursor_ew_resize(),
            FloatDragMode::ResizeS => shield.cursor_ns_resize(),
            FloatDragMode::ResizeSe => shield.cursor_nwse_resize(),
        };

        shield
            .child(
                v_flex()
                    .absolute()
                    .left(px(rect.x))
                    .top(px(rect.y))
                    .w(px(rect.width))
                    .h(px(rect.height))
                    .rounded(tokens::RADIUS_MODAL)
                    .border_2()
                    .border_color(pal.primary)
                    .bg(pal.workspace)
                    .shadow_lg()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .h(px(36.))
                            .px(tokens::SPACE_3)
                            .flex_shrink_0()
                            .justify_between()
                            .items_center()
                            .rounded_tl(tokens::RADIUS_MODAL_INNER)
                            .rounded_tr(tokens::RADIUS_MODAL_INNER)
                            .border_b_1()
                            .border_color(pal.border)
                            .bg(pal.shell)
                            .child(
                                h_flex()
                                    .gap(tokens::SPACE_1_5)
                                    .items_center()
                                    .child(wf_icon_colored(
                                        IconName::Sparkles,
                                        tokens::ICON_SM,
                                        pal.violet,
                                    ))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_BODY)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(pal.fg)
                                            .child(title),
                                    ),
                            )
                            .child(
                                div()
                                    .px(tokens::SPACE_1_5)
                                    .py(tokens::SPACE_0_5)
                                    .rounded(tokens::RADIUS_SM)
                                    .bg(pal.primary_bg)
                                    .font_family(mono)
                                    .text_size(tokens::FONT_MICRO)
                                    .text_color(pal.primary)
                                    .child(SharedString::from(dim_label)),
                            ),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .items_center()
                            .justify_center()
                            .bg(pal.primary_bg)
                            .child(wf_icon_colored(
                                IconName::Sparkles,
                                tokens::ICON_LG,
                                pal.primary,
                            )),
                    ),
            )
            .into_any_element()
    }
}

/// Top-level window wrapper that isolates GPU-cached `WirefinApp` from high-frequency
/// floating-window drag overlays.
pub(crate) struct WirefinShell {
    app: Entity<WirefinApp>,
    float_overlay: Entity<FloatDragOverlay>,
}

impl WirefinShell {
    pub(crate) fn new(
        initial_settings: AppSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let float_overlay = cx.new(|_| FloatDragOverlay::new(WeakEntity::new_invalid()));
        let overlay_for_app = float_overlay.clone();
        let app = cx.new(|cx| WirefinApp::new(initial_settings, overlay_for_app, window, cx));
        let weak_app = app.downgrade();
        float_overlay.update(cx, |ov, _| {
            ov.app = weak_app;
        });
        Self { app, float_overlay }
    }
}

impl Focusable for WirefinShell {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.app.read(cx).focus_handle(cx)
    }
}

impl Render for WirefinShell {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .relative()
            .size_full()
            .child(AnyView::from(self.app.clone()).cached(StyleRefinement::default().size_full()))
            .child(self.float_overlay.clone())
    }
}

/// Extracts `#<id>` flow references mentioned in an AI prompt (e.g. `#12`, `对比 #3 和 #7`).
fn extract_mentioned_flow_ids(text: &str) -> Vec<FlowId> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
                && let Ok(num) = text[start..end].parse::<u64>()
                && num > 0
            {
                let fid = FlowId(num);
                if !out.contains(&fid) {
                    out.push(fid);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnalysisScope {
    All,
    Filtered,
    CurrentFlow,
}

impl AnalysisScope {
    fn label(self) -> &'static str {
        match self {
            Self::All => crate::i18n::tr("全部"),
            Self::Filtered => crate::i18n::tr("当前筛选"),
            Self::CurrentFlow => crate::i18n::tr("当前会话"),
        }
    }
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
    ai_settings: AiSettings,
    ai_prompt_input: Entity<TextareaState>,
    ai_attachments: Vec<AiAttachment>,
    ai_active_target: Option<DefaultAiTarget>,
    ai_picker_filter: &'static str,
    ai_digest_expanded: bool,
    ai_messages: Vec<AiChatMessage>,
    ai_sessions: Vec<AiChatSession>,
    active_ai_session_id: Option<u64>,
    ai_history_open: bool,
    ai_model_picker_open: bool,
    ai_stream: Arc<Mutex<AiStreamState>>,
    ai_stream_msg_idx: Option<usize>,
    ai_cancel: Arc<AtomicBool>,
    ai_collapsed_thinking: BTreeSet<usize>,
    ai_chat_scroll: ScrollHandle,
    ai_in_flight: bool,
    ai_prov_name_input: Entity<InputState>,
    ai_endpoint_input: Entity<InputState>,
    ai_prov_models_url_input: Entity<InputState>,
    ai_prov_proxy_input: Entity<InputState>,
    ai_prov_api_key_input: Entity<InputState>,
    ai_env_input: Entity<InputState>,
    ai_prov_timeout_input: Entity<InputState>,
    ai_prov_headers_input: Entity<InputState>,
    ai_model_input: Entity<InputState>,
    ai_custom_cli_input: Entity<InputState>,
    ai_custom_counter: usize,
    ai_prov_modal_open: bool,
    ai_prov_modal_is_new: bool,
    ai_prov_modal_id: String,
    ai_prov_modal_preset: ProviderPreset,
    ai_prov_modal_protocol: ApiProtocol,
    ai_prov_modal_verified: bool,
    ai_prov_preset_menu_open: bool,
    ai_prov_modal_status: Option<(bool, String)>,
    ai_prov_modal_tested_models: Option<Vec<String>>,
    settings_status: Option<String>,
    update_status: String,
    update_phase: UpdatePhase,
    update_shared: Arc<Mutex<UpdatePhase>>,
    update_cancel: Arc<AtomicBool>,
    update_modal_open: bool,
    update_feed_input: Entity<InputState>,
    capture_perm: PermissionState,
    capture_ifaces: Vec<InterfaceInfo>,
    selected_iface: String,
    capture_running: bool,
    capture_stop: Arc<AtomicBool>,
    capture_packets: Arc<Mutex<Vec<RawPacket>>>,
    capture_error: Arc<Mutex<Option<String>>>,
    capture_thread: Option<std::thread::JoinHandle<()>>,
    last_capture_flush: Instant,
    last_captured_len: usize,
    app_settings: AppSettings,
    ai_settings_subtab: &'static str,
    iface_picker_open: bool,
    settings_open: bool,
    settings_tab: &'static str,
    open_menu: Option<&'static str>,
    timeflow_pkt_limit: usize,
    flows_render_limit: usize,
    flows_scroll: ScrollHandle,
    timeflow_scroll: ScrollHandle,
    hovered_flow_dot: Option<usize>,
    hovered_tf_dot: Option<usize>,
    follow_stream_open: bool,
    follow_stream_mode: &'static str,
    packet_payload_tab: &'static str,
    packet_hex_source: &'static str,
    flow_group_mode: &'static str,
    collapsed_flow_groups: BTreeSet<String>,
    timeflow_view_mode: &'static str,
    timeflow_hide_pure_ack: bool,
    selected_tx_index: Option<usize>,
    payload_side_override: Option<bool>,
    decrypt_cache_epoch: u64,
    cached_deep_flow: Option<(FlowId, usize, u64, FlowDeepAnalysis)>,
    expert_info_open: bool,
    expert_info_filter: Option<ExpertSeverity>,
    stats_open: bool,
    stats_show_endpoints: bool,
    expert_info_scope: AnalysisScope,
    stats_scope: AnalysisScope,
    tcp_trend_open: bool,
    bpf_filter_input: Entity<InputState>,
    bpf_filter: String,
    sslkeylog_open: bool,
    decrypt_tab: &'static str,
    sslkeylog_input: Entity<InputState>,
    tlcp_keylog_input: Entity<InputState>,
    sm2_endpoint_input: Entity<InputState>,
    sm2_keypath_input: Entity<InputState>,
    sslkeylog: Option<SslKeyLog>,
    tlcp_keylog: Option<SslKeyLog>,
    embedded_keylog: Option<SslKeyLog>,
    sm2_keys: HashMap<String, Sm2PrivateKey>,
    flow_sslkeylogs: HashMap<FlowId, SslKeyLog>,
    sslkeylog_target_flow: Option<FlowId>,
    sslkeylog_status: String,
    flow_ctx_pos: Option<Point<Pixels>>,
    last_menu_state: Option<AppMenuState>,
    df_sug_index: usize,
    df_sug_dismissed: bool,
    layout_tree: LayoutNode,
    layout_version: u64,
    dragging_pane: Option<PaneKind>,
    pane_drop_target: Option<(PaneKind, DropZone)>,
    cached_expert_counts: (usize, usize, usize),
    ai_floating: bool,
    ai_float_rect: FloatingRect,
    ai_float_dragging: bool,
    float_overlay: Entity<FloatDragOverlay>,
    mcp_local_settings: McpLocalSettings,
    mcp_http_server: Arc<Mutex<McpServer>>,
    mcp_http_handle: Option<HttpMcpHandle>,
    mcp_http_port_input: Entity<InputState>,
    mcp_http_token_input: Entity<InputState>,
    mcp_cli_path_input: Entity<InputState>,
    mcp_install_mode: McpTransportMode,
    mcp_selected_client: Option<McpClientKind>,
    mcp_client_dropdown_open: bool,
    mcp_http_advanced_open: bool,
    mcp_tools_expanded: bool,
    mcp_clients: Vec<McpClientStatus>,
    mcp_cli_path: String,
    mcp_status_msg: Option<(bool, String)>,
    #[cfg(not(target_os = "macos"))]
    app_menu_bar: Entity<AppMenuBar>,
}

impl WirefinApp {
    fn new(
        initial_settings: AppSettings,
        float_overlay: Entity<FloatDragOverlay>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe_window_appearance(window, |this, window, cx| {
            if this.app_settings.theme == ThemePreference::System {
                let mode = this.app_settings.theme.resolve(window.appearance());
                apply_wirefin_theme(mode, Some(window), cx);
                cx.notify();
            }
        })
        .detach();
        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(crate::i18n::tr(
                "搜索 Host/端口，或 ip.addr == / tcp.port == 443",
            ))
        });
        cx.observe(&search_input, |this, inp, cx| {
            let next = inp.read(cx).value().to_string();
            if this.filter.search_text != next {
                this.filter.search_text = next;
                this.df_sug_dismissed = false;
                this.df_sug_index = 0;
                this.reconcile_selection();
                cx.notify();
            }
        })
        .detach();
        let initial_lang_for_ai = initial_settings.language.resolve();
        let ai_prov_name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.name_ph"))
        });
        let ai_endpoint_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.base_url_ph"))
        });
        let ai_prov_models_url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.models_url_ph"))
        });
        let ai_prov_proxy_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.proxy_ph"))
        });
        let ai_prov_api_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.api_key_ph"))
        });
        let ai_env_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(i18n::t(
                initial_lang_for_ai,
                "ai.prov.field.env_fallback_ph",
            ))
        });
        let ai_prov_timeout_input = cx.new(|cx| InputState::new(window, cx).placeholder("60"));
        let ai_prov_headers_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.prov.field.headers_ph"))
        });
        let ai_prompt_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(4, 8)
                .submit_on_enter(true)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.composer.placeholder"))
        });
        cx.observe(&ai_prompt_input, |_this, _, cx| {
            cx.notify();
        })
        .detach();
        cx.subscribe_in(
            &ai_prompt_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { secondary, shift } = *event
                    && (!shift || secondary)
                {
                    this.submit_ai_prompt(window, cx, false);
                }
            },
        )
        .detach();
        let ai_model_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(crate::i18n::tr("输入模型 ID（如 gpt-4.1）"))
        });
        let ai_custom_cli_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang_for_ai, "ai.cli.add_placeholder"))
        });
        let bpf_filter_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(crate::i18n::tr(
                "例如: not port 5353 / tcp port 443 / host 1.2.3.4",
            ));
            s.set_value("not port 5353", window, cx);
            s
        });
        let saved_tls_keylog = initial_settings
            .decryption
            .tls_keylog_path
            .trim()
            .to_string();
        let default_keylog = if !saved_tls_keylog.is_empty() {
            saved_tls_keylog.clone()
        } else {
            std::env::var("SSLKEYLOGFILE").unwrap_or_default()
        };
        let sslkeylog_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(crate::i18n::tr(
                "输入 SSLKEYLOGFILE 路径，例如 ~/sslkeys.log",
            ));
            if !default_keylog.is_empty() {
                s.set_value(default_keylog.clone(), window, cx);
            }
            s
        });
        let saved_tlcp_keylog = initial_settings
            .decryption
            .tlcp_keylog_path
            .trim()
            .to_string();
        let tlcp_keylog_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(crate::i18n::tr("输入 TLCP 密钥日志路径（CLIENT_RANDOM）"));
            if !saved_tlcp_keylog.is_empty() {
                s.set_value(saved_tlcp_keylog.clone(), window, cx);
            }
            s
        });
        let sm2_endpoint_input = cx.new(|cx| {
            let mut s =
                InputState::new(window, cx).placeholder(crate::i18n::tr("*:443 或 10.0.0.1:443"));
            s.set_value("*:443", window, cx);
            s
        });
        let sm2_keypath_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(crate::i18n::tr("SM2 加密私钥路径 (.pem / .key / .der)"))
        });
        let initial_sslkeylog = if !saved_tls_keylog.is_empty() {
            load_sslkeylog(&saved_tls_keylog).ok()
        } else {
            None
        };
        let initial_tlcp_keylog = if !saved_tlcp_keylog.is_empty() {
            load_sslkeylog(&saved_tlcp_keylog).ok()
        } else {
            None
        };
        let mut initial_sm2_keys = HashMap::new();
        for binding in &initial_settings.decryption.tlcp_sm2_keys {
            if binding.enabled
                && !binding.key_path.trim().is_empty()
                && let Ok(key) = load_sm2_private_key_file(&binding.key_path)
            {
                initial_sm2_keys.insert(binding.key_path.clone(), key);
            }
        }
        let initial_lang = initial_settings.language.resolve();
        let initial_feed_url = initial_settings.update_feed_url.clone();
        let update_feed_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(i18n::t(initial_lang, "update.settings.feed_placeholder"));
            if !initial_feed_url.trim().is_empty() {
                s.set_value(initial_feed_url.clone(), window, cx);
            }
            s
        });
        let initial_update_phase = UpdatePhase::Idle;
        let update_shared = Arc::new(Mutex::new(initial_update_phase.clone()));
        // Check once shortly after startup, then silently every 4 hours while running.
        cx.spawn(async move |this, cx| {
            let mut next_delay = Duration::from_secs(2);
            loop {
                cx.background_executor().timer(next_delay).await;
                next_delay = AUTO_UPDATE_CHECK_INTERVAL;

                let check_target = this
                    .update(cx, |app, _cx| {
                        let busy_or_ready = matches!(
                            app.update_phase,
                            UpdatePhase::Checking
                                | UpdatePhase::Downloading { .. }
                                | UpdatePhase::Downloaded { .. }
                        );
                        if busy_or_ready {
                            return None;
                        }
                        effective_feed_url(&app.app_settings.update_feed_url)
                    })
                    .ok();

                let Some(maybe_feed) = check_target else {
                    break; // App entity dropped
                };
                let Some(feed_url) = maybe_feed else {
                    continue;
                };

                let current_ver = APP_VERSION.to_string();
                let result = cx
                    .background_executor()
                    .spawn(async move { check_for_update_blocking(&current_ver, &feed_url) })
                    .await;

                if let Ok(Some(info)) = result {
                    let keep_going = this
                        .update(cx, |app, cx| {
                            let can_surface = matches!(
                                app.update_phase,
                                UpdatePhase::Idle
                                    | UpdatePhase::UpToDate { .. }
                                    | UpdatePhase::Available(_)
                                    | UpdatePhase::Error { .. }
                            );
                            if can_surface {
                                let next = UpdatePhase::Available(info);
                                app.update_phase = next.clone();
                                if let Ok(mut guard) = app.update_shared.lock() {
                                    *guard = next;
                                }
                                cx.notify();
                            }
                        })
                        .is_ok();
                    if !keep_going {
                        break;
                    }
                }
            }
        })
        .detach();
        let flows: Vec<FlowChain> = Vec::new();
        let source_label = crate::i18n::tr("就绪").to_string();
        let capture_perm = check_capture_permission();
        let capture_ifaces = load_capture_interfaces();
        let selected_iface = pick_default_interface(&capture_ifaces);
        let selection = SelectionState::new();
        #[cfg(not(target_os = "macos"))]
        let app_menu_bar = AppMenuBar::new(cx);

        let mut initial_layout = initial_settings
            .workspace_layout
            .clone()
            .unwrap_or_else(LayoutNode::default_workspace);
        initial_layout.ensure_all_panes();
        let initial_ai_floating = initial_settings.ai_floating;
        let initial_ai_float_rect = initial_settings.ai_float_rect;

        let initial_ai_settings = load_initial_ai_settings();
        let initial_ai_target = initial_ai_settings.resolve_default_target();
        let initial_ai_sessions = load_ai_sessions();

        let mcp_local_settings = load_mcp_settings();
        let mcp_port_str = mcp_local_settings.http_port.to_string();
        let mcp_token_str = mcp_local_settings.http_token.clone();
        let mcp_http_port_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("17890");
            s.set_value(mcp_port_str.clone(), window, cx);
            s
        });
        let mcp_http_token_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx)
                .placeholder(crate::i18n::tr("留空则无需认证（仅限本机 127.0.0.1）"));
            if !mcp_token_str.is_empty() {
                s.set_value(mcp_token_str.clone(), window, cx);
            }
            s
        });
        let mcp_custom_path = mcp_local_settings.custom_cli_path.clone();
        let mcp_cli_path_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(crate::i18n::tr("自动"));
            if !mcp_custom_path.is_empty() {
                s.set_value(mcp_custom_path.clone(), window, cx);
            }
            s
        });
        let mcp_http_server = Arc::new(Mutex::new({
            let mut srv = McpServer::new().with_live_capture(false);
            srv.redactor = SecretRedactor::new(mcp_local_settings.redact_secrets);
            srv
        }));
        let mut mcp_status_msg: Option<(bool, String)> = None;
        let mcp_http_handle = if mcp_local_settings.http_autostart {
            let cfg = HttpMcpConfig {
                host: "127.0.0.1".to_string(),
                port: mcp_local_settings.http_port,
                auth_token: (!mcp_local_settings.http_token.trim().is_empty())
                    .then(|| mcp_local_settings.http_token.clone()),
            };
            match HttpMcpHandle::start(Arc::clone(&mcp_http_server), cfg) {
                Ok(h) => {
                    mcp_status_msg = Some((
                        true,
                        crate::tr_fmt!(
                            "已随应用自动启动本地回环 HTTP MCP：{}",
                            "Auto-started loopback HTTP MCP: {}",
                            h.endpoint_url()
                        ),
                    ));
                    Some(h)
                }
                Err(err) => {
                    mcp_status_msg = Some((
                        false,
                        crate::tr_fmt!(
                            "自动启动本地回环 HTTP MCP 失败：{err}",
                            "Failed to auto-start loopback HTTP MCP: {err}"
                        ),
                    ));
                    None
                }
            }
        } else {
            None
        };
        let mcp_clients = detect_mcp_clients();
        let mcp_selected_client = mcp_clients
            .iter()
            .find(|c| c.detected)
            .map(|c| c.kind)
            .or(Some(McpClientKind::ClaudeCode));
        let mcp_cli_path = resolve_wirefin_cli_path();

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
            ai_settings: initial_ai_settings,
            ai_prompt_input,
            ai_attachments: Vec::new(),
            ai_active_target: initial_ai_target,
            ai_picker_filter: "all",
            ai_digest_expanded: false,
            ai_messages: Vec::new(),
            ai_sessions: initial_ai_sessions,
            active_ai_session_id: None,
            ai_history_open: false,
            ai_model_picker_open: false,
            ai_stream: Arc::new(Mutex::new(AiStreamState::default())),
            ai_stream_msg_idx: None,
            ai_cancel: Arc::new(AtomicBool::new(false)),
            ai_collapsed_thinking: BTreeSet::new(),
            ai_chat_scroll: ScrollHandle::new(),
            ai_in_flight: false,
            ai_prov_name_input,
            ai_endpoint_input,
            ai_prov_models_url_input,
            ai_prov_proxy_input,
            ai_prov_api_key_input,
            ai_env_input,
            ai_prov_timeout_input,
            ai_prov_headers_input,
            ai_model_input,
            ai_custom_cli_input,
            ai_custom_counter: 1,
            ai_prov_modal_open: false,
            ai_prov_modal_is_new: false,
            ai_prov_modal_id: String::new(),
            ai_prov_modal_preset: ProviderPreset::OpenAi,
            ai_prov_modal_protocol: ApiProtocol::OpenAiChatCompletions,
            ai_prov_modal_verified: false,
            ai_prov_preset_menu_open: false,
            ai_prov_modal_status: None,
            ai_prov_modal_tested_models: None,
            settings_status: None,
            update_status: format!("v{APP_VERSION}"),
            update_phase: initial_update_phase,
            update_shared,
            update_cancel: Arc::new(AtomicBool::new(false)),
            update_modal_open: false,
            update_feed_input,
            capture_perm,
            capture_ifaces,
            selected_iface,
            capture_running: false,
            capture_stop: Arc::new(AtomicBool::new(false)),
            capture_packets: Arc::new(Mutex::new(Vec::new())),
            capture_error: Arc::new(Mutex::new(None)),
            capture_thread: None,
            last_capture_flush: Instant::now(),
            last_captured_len: 0,
            app_settings: initial_settings,
            ai_settings_subtab: "providers",
            iface_picker_open: false,
            settings_open: false,
            settings_tab: "ai",
            open_menu: None,
            timeflow_pkt_limit: 200,
            flows_render_limit: 120,
            flows_scroll: ScrollHandle::new(),
            timeflow_scroll: ScrollHandle::new(),
            hovered_flow_dot: None,
            hovered_tf_dot: None,
            follow_stream_open: false,
            follow_stream_mode: "text",
            packet_payload_tab: "pretty",
            packet_hex_source: "frame",
            flow_group_mode: "flat",
            collapsed_flow_groups: BTreeSet::new(),
            timeflow_view_mode: "packets",
            timeflow_hide_pure_ack: false,
            selected_tx_index: None,
            payload_side_override: None,
            decrypt_cache_epoch: 0,
            cached_deep_flow: None,
            expert_info_open: false,
            expert_info_filter: None,
            stats_open: false,
            stats_show_endpoints: false,
            expert_info_scope: AnalysisScope::All,
            stats_scope: AnalysisScope::All,
            tcp_trend_open: false,
            bpf_filter_input,
            bpf_filter: "not port 5353".to_string(),
            sslkeylog_open: false,
            decrypt_tab: "tls",
            sslkeylog_input,
            tlcp_keylog_input,
            sm2_endpoint_input,
            sm2_keypath_input,
            sslkeylog: initial_sslkeylog,
            tlcp_keylog: initial_tlcp_keylog,
            embedded_keylog: None,
            sm2_keys: initial_sm2_keys,
            flow_sslkeylogs: HashMap::new(),
            sslkeylog_target_flow: None,
            sslkeylog_status: String::new(),
            flow_ctx_pos: None,
            last_menu_state: None,
            df_sug_index: 0,
            df_sug_dismissed: false,
            layout_tree: initial_layout,
            layout_version: 0,
            dragging_pane: None,
            pane_drop_target: None,
            cached_expert_counts: (0, 0, 0),
            ai_floating: initial_ai_floating,
            ai_float_rect: initial_ai_float_rect,
            ai_float_dragging: false,
            float_overlay,
            mcp_local_settings,
            mcp_http_server,
            mcp_http_handle,
            mcp_http_port_input,
            mcp_http_token_input,
            mcp_cli_path_input,
            mcp_install_mode: McpTransportMode::Stdio,
            mcp_selected_client,
            mcp_client_dropdown_open: false,
            mcp_http_advanced_open: false,
            mcp_tools_expanded: false,
            mcp_clients,
            mcp_cli_path,
            mcp_status_msg,
            #[cfg(not(target_os = "macos"))]
            app_menu_bar,
        }
    }

    fn invalidate_deep_flow_cache(&mut self) {
        self.decrypt_cache_epoch = self.decrypt_cache_epoch.wrapping_add(1);
        self.cached_deep_flow = None;
        self.sync_live_mcp_snapshot();
    }

    /// Synchronizes current Desktop flows, source label, and decrypted TLS/TLCP plaintexts
    /// into the live loopback HTTP MCP mirror whenever the HTTP server is running.
    fn sync_live_mcp_snapshot(&self) {
        if self.mcp_http_handle.is_none() {
            return;
        }
        let redact = self.mcp_local_settings.redact_secrets;
        let snap = self.build_ai_mcp_snapshot(redact);
        if let Ok(mut guard) = self.mcp_http_server.lock() {
            guard.source_label = snap.source_label;
            guard.flows = snap.flows;
            guard.decrypted_streams = snap.decrypted_streams;
            guard.redactor = SecretRedactor::new(redact);
            guard.set_allow_live_capture(false);
        }
    }

    fn parse_mcp_http_port(&self, cx: &App) -> Result<u16, String> {
        let raw = self.mcp_http_port_input.read(cx).value().to_string();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(DEFAULT_HTTP_PORT);
        }
        let port = trimmed
            .parse::<u16>()
            .map_err(|_| crate::i18n::tr("端口必须为 1024–65535 之间的整数").to_string())?;
        if port < 1024 {
            return Err(crate::i18n::tr("端口必须为 1024–65535 之间的非特权端口").to_string());
        }
        Ok(port)
    }

    fn effective_mcp_cli_path(&self, cx: &App) -> String {
        let custom = self.mcp_cli_path_input.read(cx).value().trim().to_string();
        if custom.is_empty() {
            self.mcp_cli_path.clone()
        } else {
            custom
        }
    }

    fn current_mcp_install_options(&self, cx: &App, mode: McpTransportMode) -> McpInstallOptions {
        let port = self
            .parse_mcp_http_port(cx)
            .unwrap_or(self.mcp_local_settings.http_port);
        let token_raw = self.mcp_http_token_input.read(cx).value().to_string();
        let token = (!token_raw.trim().is_empty()).then(|| token_raw.trim().to_string());
        McpInstallOptions {
            mode,
            binary_path: self.effective_mcp_cli_path(cx),
            http_url: format!("http://127.0.0.1:{port}/mcp"),
            auth_token: token,
        }
    }

    fn start_mcp_http_server(&mut self, cx: &mut Context<Self>) {
        let port = match self.parse_mcp_http_port(cx) {
            Ok(p) => p,
            Err(err) => {
                self.mcp_status_msg = Some((false, err));
                cx.notify();
                return;
            }
        };
        let token = self
            .mcp_http_token_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        self.mcp_local_settings.http_port = port;
        self.mcp_local_settings.http_token = token.clone();
        self.mcp_local_settings.http_autostart = true;

        if let Some(mut prev) = self.mcp_http_handle.take() {
            prev.stop();
        }

        // Prime shared live snapshot before accepting connections
        let redact = self.mcp_local_settings.redact_secrets;
        let snap = self.build_ai_mcp_snapshot(redact);
        if let Ok(mut guard) = self.mcp_http_server.lock() {
            guard.source_label = snap.source_label;
            guard.flows = snap.flows;
            guard.decrypted_streams = snap.decrypted_streams;
            guard.redactor = SecretRedactor::new(redact);
            guard.set_allow_live_capture(false);
        }

        let cfg = HttpMcpConfig {
            host: "127.0.0.1".to_string(),
            port,
            auth_token: (!token.is_empty()).then_some(token),
        };
        match HttpMcpHandle::start(Arc::clone(&self.mcp_http_server), cfg) {
            Ok(handle) => {
                let url = handle.endpoint_url();
                self.mcp_http_handle = Some(handle);
                let _ = save_mcp_settings(&self.mcp_local_settings);
                self.mcp_status_msg = Some((
                    true,
                    crate::tr_fmt!("HTTP MCP 已开启：{url}", "HTTP MCP enabled: {url}"),
                ));
            }
            Err(err) => {
                self.mcp_local_settings.http_autostart = false;
                let _ = save_mcp_settings(&self.mcp_local_settings);
                self.mcp_status_msg = Some((
                    false,
                    crate::tr_fmt!(
                        "开启 HTTP MCP 失败：{err}",
                        "Failed to enable HTTP MCP: {err}"
                    ),
                ));
            }
        }
        cx.notify();
    }

    fn stop_mcp_http_server(&mut self, cx: &mut Context<Self>) {
        if let Some(mut handle) = self.mcp_http_handle.take() {
            handle.stop();
        }
        self.mcp_local_settings.http_autostart = false;
        let _ = save_mcp_settings(&self.mcp_local_settings);
        self.mcp_status_msg = Some((true, crate::i18n::tr("HTTP MCP 已关闭").to_string()));
        cx.notify();
    }

    fn toggle_mcp_http(&mut self, cx: &mut Context<Self>) {
        let running = self
            .mcp_http_handle
            .as_ref()
            .is_some_and(|h| h.is_running());
        if running {
            self.stop_mcp_http_server(cx);
        } else {
            self.start_mcp_http_server(cx);
        }
    }

    fn toggle_mcp_stdio(&mut self, cx: &mut Context<Self>) {
        self.mcp_local_settings.stdio_enabled = !self.mcp_local_settings.stdio_enabled;
        let _ = save_mcp_settings(&self.mcp_local_settings);
        self.mcp_status_msg = None;
        cx.notify();
    }

    fn set_mcp_stdio_allow_capture(&mut self, allow: bool, cx: &mut Context<Self>) {
        self.mcp_local_settings.stdio_allow_capture = allow;
        let _ = save_mcp_settings(&self.mcp_local_settings);
        cx.notify();
    }

    fn toggle_mcp_redact_secrets(&mut self, cx: &mut Context<Self>) {
        self.mcp_local_settings.redact_secrets = !self.mcp_local_settings.redact_secrets;
        let _ = save_mcp_settings(&self.mcp_local_settings);
        self.sync_live_mcp_snapshot();
        cx.notify();
    }

    fn persist_mcp_custom_cli_path(&mut self, cx: &App) {
        let custom = self.mcp_cli_path_input.read(cx).value().trim().to_string();
        if self.mcp_local_settings.custom_cli_path != custom {
            self.mcp_local_settings.custom_cli_path = custom;
            let _ = save_mcp_settings(&self.mcp_local_settings);
        }
    }

    fn refresh_mcp_clients(&mut self, cx: &mut Context<Self>) {
        self.mcp_cli_path = resolve_wirefin_cli_path();
        self.mcp_clients = detect_mcp_clients();
        cx.notify();
    }

    fn ensure_current_flow_deep_cached(&mut self) {
        let Some(flow_idx) = self
            .selection
            .selected_flow
            .and_then(|fid| self.flows.iter().position(|f| f.id == fid))
        else {
            self.cached_deep_flow = None;
            return;
        };
        let fid = self.flows[flow_idx].id;
        let pkt_count = self.flows[flow_idx].packet_count();
        let epoch = self.decrypt_cache_epoch;
        if let Some((cfid, ccnt, cepoch, _)) = &self.cached_deep_flow
            && *cfid == fid
            && *ccnt == pkt_count
            && *cepoch == epoch
        {
            return;
        }
        let tls_dec = self.decrypt_flow_effective(&self.flows[flow_idx]);
        let deep = analyze_flow_deep(&self.flows[flow_idx], tls_dec.as_ref());
        self.cached_deep_flow = Some((fid, pkt_count, epoch, deep));
    }

    fn current_flow_deep(&self) -> Option<&FlowDeepAnalysis> {
        let flow = self.current_flow()?;
        let (cfid, ccnt, cepoch, deep) = self.cached_deep_flow.as_ref()?;
        (*cfid == flow.id && *ccnt == flow.packet_count() && *cepoch == self.decrypt_cache_epoch)
            .then_some(deep)
    }

    fn refresh_expert_counts(&mut self) {
        let exp = collect_expert_info(&self.flows);
        self.cached_expert_counts = (exp.error_count, exp.warn_count, exp.total_count());
    }

    fn has_any_decryption_keys(&self) -> bool {
        self.sslkeylog.is_some()
            || self.tlcp_keylog.is_some()
            || self.embedded_keylog.is_some()
            || !self.flow_sslkeylogs.is_empty()
            || self
                .app_settings
                .decryption
                .tlcp_sm2_keys
                .iter()
                .any(|b| b.enabled && self.sm2_keys.contains_key(&b.key_path))
    }

    fn effective_sslkeylog(&self, flow_id: FlowId) -> Option<(&SslKeyLog, &'static str)> {
        if let Some(log) = self.flow_sslkeylogs.get(&flow_id) {
            return Some((log, "flow"));
        }
        if let Some(log) = self.embedded_keylog.as_ref() {
            return Some((log, "dsb"));
        }
        let is_tlcp = self
            .flows
            .iter()
            .find(|f| f.id == flow_id)
            .is_some_and(Self::flow_is_tlcp);
        if is_tlcp {
            if let Some(log) = self.tlcp_keylog.as_ref() {
                return Some((log, "tlcp"));
            }
            if self.app_settings.decryption.tlcp_share_tls_keylog
                && let Some(log) = self.sslkeylog.as_ref()
            {
                return Some((log, "tls"));
            }
            None
        } else {
            self.sslkeylog.as_ref().map(|log| (log, "tls"))
        }
    }

    fn active_sm2_key_pairs(&self) -> Vec<(String, &Sm2PrivateKey)> {
        self.app_settings
            .decryption
            .tlcp_sm2_keys
            .iter()
            .filter(|b| b.enabled)
            .filter_map(|b| {
                self.sm2_keys
                    .get(&b.key_path)
                    .map(|k| (b.endpoint.clone(), k))
            })
            .collect()
    }

    /// Unified TLS 1.2 / TLS 1.3 / TLCP decryption across per-flow KeyLog, PCAPNG DSB,
    /// protocol-specific KeyLog, and offline static-SM2 server encryption private keys.
    fn decrypt_flow_effective(&self, flow: &FlowChain) -> Option<TlsDecryptResult> {
        // 1. Per-flow KeyLog override
        if let Some(log) = self.flow_sslkeylogs.get(&flow.id)
            && let Some(res) = decrypt_flow_tls13(flow, log)
        {
            return Some(res);
        }
        // 2. PCAPNG embedded DSB secrets
        if let Some(log) = self.embedded_keylog.as_ref()
            && let Some(res) = decrypt_flow_tls13(flow, log)
        {
            return Some(res);
        }
        // 3. Protocol-appropriate global KeyLog
        let is_tlcp = Self::flow_is_tlcp(flow);
        if is_tlcp {
            if let Some(log) = self.tlcp_keylog.as_ref()
                && let Some(res) = decrypt_flow_tls13(flow, log)
            {
                return Some(res);
            }
            if self.app_settings.decryption.tlcp_share_tls_keylog
                && let Some(log) = self.sslkeylog.as_ref()
                && let Some(res) = decrypt_flow_tls13(flow, log)
            {
                return Some(res);
            }
        } else if let Some(log) = self.sslkeylog.as_ref()
            && let Some(res) = decrypt_flow_tls13(flow, log)
        {
            return Some(res);
        }
        // 4. Offline static-SM2 server encryption private key decryption (TLCP ECC_SM4_*)
        let sm2_pairs = self.active_sm2_key_pairs();
        if !sm2_pairs.is_empty()
            && let Some(res) = decrypt_flow_tlcp_with_sm2_keys(flow, &sm2_pairs)
        {
            return Some(res);
        }
        None
    }

    fn open_sslkeylog_modal(
        &mut self,
        target_flow: Option<FlowId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sslkeylog_target_flow = target_flow;
        if let Some(fid) = target_flow {
            let is_tlcp = self
                .flows
                .iter()
                .find(|f| f.id == fid)
                .is_some_and(Self::flow_is_tlcp);
            self.decrypt_tab = if is_tlcp { "tlcp" } else { "tls" };
        }
        let tls_prefill = match target_flow {
            Some(fid) => self
                .flow_sslkeylogs
                .get(&fid)
                .map(|l| l.path.clone())
                .unwrap_or_default(),
            None => self
                .sslkeylog
                .as_ref()
                .map(|l| l.path.clone())
                .or_else(|| {
                    let s = self.app_settings.decryption.tls_keylog_path.trim();
                    (!s.is_empty()).then(|| s.to_string())
                })
                .unwrap_or_else(|| std::env::var("SSLKEYLOGFILE").unwrap_or_default()),
        };
        self.sslkeylog_input.update(cx, |inp, cx| {
            inp.set_value(tls_prefill, window, cx);
        });
        let tlcp_prefill = self
            .tlcp_keylog
            .as_ref()
            .map(|l| l.path.clone())
            .unwrap_or_else(|| self.app_settings.decryption.tlcp_keylog_path.clone());
        self.tlcp_keylog_input.update(cx, |inp, cx| {
            inp.set_value(tlcp_prefill, window, cx);
        });
        self.sslkeylog_status.clear();
        self.sslkeylog_open = true;
        cx.notify();
    }

    fn apply_sslkeylog_path(&mut self, path: &str, cx: &mut Context<Self>) {
        let trimmed = path.trim();
        match load_sslkeylog(trimmed) {
            Ok(log) => {
                let msg = match self.sslkeylog_target_flow {
                    Some(fid) => {
                        let m = crate::tr_fmt!(
                            "已为流 #{} 加载 {} 条密钥（{} 会话）",
                            "Flow #{}: loaded {} keys ({} sessions)",
                            fid.0,
                            log.entry_count,
                            log.unique_sessions()
                        );
                        self.flow_sslkeylogs.insert(fid, log);
                        m
                    }
                    None => {
                        let m = crate::tr_fmt!(
                            "已加载 TLS 密钥：{} 条（{} 会话）",
                            "Loaded TLS KeyLog: {} entries ({} sessions)",
                            log.entry_count,
                            log.unique_sessions()
                        );
                        self.app_settings.decryption.tls_keylog_path = log.path.clone();
                        let _ = self.app_settings.save();
                        self.sslkeylog = Some(log);
                        m
                    }
                };
                self.sslkeylog_status = msg.clone();
                self.update_status = msg;
                self.invalidate_deep_flow_cache();
            }
            Err(err) => {
                self.sslkeylog_status = err;
            }
        }
        cx.notify();
    }

    fn apply_tlcp_keylog_path(&mut self, path: &str, cx: &mut Context<Self>) {
        let trimmed = path.trim();
        match load_sslkeylog(trimmed) {
            Ok(log) => {
                let msg = crate::tr_fmt!(
                    "已加载国密 TLCP 密钥日志：{} 条（{} 会话）",
                    "Loaded TLCP KeyLog: {} entries ({} sessions)",
                    log.entry_count,
                    log.unique_sessions()
                );
                self.app_settings.decryption.tlcp_keylog_path = log.path.clone();
                let _ = self.app_settings.save();
                self.tlcp_keylog = Some(log);
                self.sslkeylog_status = msg.clone();
                self.update_status = msg;
                self.invalidate_deep_flow_cache();
            }
            Err(err) => {
                self.sslkeylog_status = err;
            }
        }
        cx.notify();
    }

    fn add_sm2_key_binding(&mut self, endpoint: &str, key_path: &str, cx: &mut Context<Self>) {
        let ep = {
            let t = endpoint.trim();
            if t.is_empty() { "*:443" } else { t }.to_string()
        };
        let path_trim = key_path.trim();
        match load_sm2_private_key_file(path_trim) {
            Ok(key) => {
                let fp = key.fingerprint_short();
                let resolved_path = key.source_path.clone();
                self.sm2_keys.insert(resolved_path.clone(), key);
                if let Some(existing) = self
                    .app_settings
                    .decryption
                    .tlcp_sm2_keys
                    .iter_mut()
                    .find(|b| b.endpoint == ep && b.key_path == resolved_path)
                {
                    existing.enabled = true;
                } else {
                    self.app_settings
                        .decryption
                        .tlcp_sm2_keys
                        .push(Sm2KeyBinding {
                            endpoint: ep.clone(),
                            key_path: resolved_path,
                            enabled: true,
                        });
                }
                let _ = self.app_settings.save();
                let msg = crate::tr_fmt!(
                    "已添加 SM2 加密私钥 ({ep} · 指纹 {fp})",
                    "Added SM2 private key ({ep} · fp {fp})"
                );
                self.sslkeylog_status = msg.clone();
                self.update_status = msg;
                self.invalidate_deep_flow_cache();
            }
            Err(err) => {
                self.sslkeylog_status = err;
            }
        }
        cx.notify();
    }

    fn toggle_sm2_key_binding(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(binding) = self.app_settings.decryption.tlcp_sm2_keys.get_mut(idx) {
            binding.enabled = !binding.enabled;
            if binding.enabled && !self.sm2_keys.contains_key(&binding.key_path) {
                match load_sm2_private_key_file(&binding.key_path) {
                    Ok(key) => {
                        self.sm2_keys.insert(binding.key_path.clone(), key);
                    }
                    Err(err) => {
                        binding.enabled = false;
                        self.sslkeylog_status = err;
                    }
                }
            }
            let _ = self.app_settings.save();
            self.invalidate_deep_flow_cache();
            cx.notify();
        }
    }

    fn remove_sm2_key_binding(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < self.app_settings.decryption.tlcp_sm2_keys.len() {
            let removed = self.app_settings.decryption.tlcp_sm2_keys.remove(idx);
            let still_used = self
                .app_settings
                .decryption
                .tlcp_sm2_keys
                .iter()
                .any(|b| b.key_path == removed.key_path);
            if !still_used {
                self.sm2_keys.remove(&removed.key_path);
            }
            let _ = self.app_settings.save();
            self.sslkeylog_status = crate::tr_fmt!(
                "已移除 SM2 私钥绑定 ({})",
                "Removed SM2 key binding ({})",
                removed.endpoint
            );
            self.invalidate_deep_flow_cache();
            cx.notify();
        }
    }

    fn reload_all_decryption_keys(&mut self, cx: &mut Context<Self>) {
        let mut ok_count = 0usize;
        let mut errs = Vec::new();
        let tls_path = self.app_settings.decryption.tls_keylog_path.clone();
        if !tls_path.trim().is_empty() {
            match load_sslkeylog(&tls_path) {
                Ok(log) => {
                    self.sslkeylog = Some(log);
                    ok_count += 1;
                }
                Err(e) => errs.push(format!("TLS: {e}")),
            }
        }
        let tlcp_path = self.app_settings.decryption.tlcp_keylog_path.clone();
        if !tlcp_path.trim().is_empty() {
            match load_sslkeylog(&tlcp_path) {
                Ok(log) => {
                    self.tlcp_keylog = Some(log);
                    ok_count += 1;
                }
                Err(e) => errs.push(format!("TLCP: {e}")),
            }
        }
        let bindings = self.app_settings.decryption.tlcp_sm2_keys.clone();
        for b in bindings {
            if b.enabled && !b.key_path.trim().is_empty() {
                match load_sm2_private_key_file(&b.key_path) {
                    Ok(key) => {
                        self.sm2_keys.insert(b.key_path, key);
                        ok_count += 1;
                    }
                    Err(e) => errs.push(format!("SM2({}): {e}", b.endpoint)),
                }
            }
        }
        self.sslkeylog_status = if errs.is_empty() {
            if ok_count == 0 {
                crate::i18n::tr("尚未配置可重载的密钥文件").to_string()
            } else {
                crate::tr_fmt!(
                    "已重载 {ok_count} 项解密密钥配置",
                    "Reloaded {ok_count} decryption key source(s)"
                )
            }
        } else {
            errs.join(" · ")
        };
        self.invalidate_deep_flow_cache();
        cx.notify();
    }

    fn persist_ai_settings(&mut self) {
        if let Some(path) = default_settings_path() {
            if let Err(err) = save_settings(&path, &self.ai_settings) {
                self.settings_status = Some(crate::tr_fmt!(
                    "配置保存失败：{err}",
                    "Failed to save settings: {err}"
                ));
            }
        }
    }

    fn poll_ai_pending(&mut self) {
        if !self.ai_in_flight {
            return;
        }
        let snapshot = {
            let Ok(mut st) = self.ai_stream.lock() else {
                return;
            };
            if !st.dirty && !st.done {
                return;
            }
            st.dirty = false;
            (
                st.thinking.clone(),
                st.content.clone(),
                st.thinking_ms,
                st.done,
                st.error.clone(),
            )
        };

        let (thinking, content, thinking_ms, done, error) = snapshot;
        if let Some(idx) = self.ai_stream_msg_idx
            && let Some(msg) = self.ai_messages.get_mut(idx)
        {
            if done
                && let Some(ref err) = error
                && content.trim().is_empty()
                && thinking.trim().is_empty()
            {
                msg.role = AiChatRole::Error;
                msg.text = err.clone();
            } else {
                msg.thinking = thinking;
                msg.thinking_ms = thinking_ms;
                msg.text = if done
                    && let Some(ref err) = error
                    && !err.trim().is_empty()
                {
                    if content.trim().is_empty() {
                        format!("（请求中断：{err}）")
                    } else {
                        format!("{content}\n\n（请求中断：{err}）")
                    }
                } else {
                    content
                };
            }
        }
        self.ai_chat_scroll.scroll_to_bottom();
        if done {
            self.ai_in_flight = false;
            self.ai_stream_msg_idx = None;
            self.sync_active_ai_session();
        }
    }

    fn stop_ai_stream(&mut self, cx: &mut Context<Self>) {
        if self.ai_in_flight {
            self.ai_cancel.store(true, Ordering::Relaxed);
            cx.notify();
        }
    }

    /// Saves or updates the active conversation into `self.ai_sessions` and persists it.
    fn sync_active_ai_session(&mut self) {
        if self.ai_messages.is_empty() {
            return;
        }
        let now = now_unix_secs();
        let title = self
            .ai_messages
            .iter()
            .find(|m| m.role == AiChatRole::User)
            .or_else(|| self.ai_messages.first())
            .map(|m| {
                let single = m.text.lines().next().unwrap_or("").trim();
                let mut out: String = single.chars().take(36).collect();
                if single.chars().count() > 36 {
                    out.push('…');
                }
                if out.is_empty() {
                    crate::i18n::tr("新会话").to_string()
                } else {
                    out
                }
            })
            .unwrap_or_else(|| crate::i18n::tr("新会话").to_string());

        let sid = if let Some(id) = self.active_ai_session_id {
            id
        } else {
            let next_id = self
                .ai_sessions
                .iter()
                .map(|s| s.id)
                .max()
                .unwrap_or(0)
                .saturating_add(1)
                .max(now);
            self.active_ai_session_id = Some(next_id);
            next_id
        };

        self.ai_sessions.retain(|s| s.id != sid);
        self.ai_sessions.insert(
            0,
            AiChatSession {
                id: sid,
                title,
                updated_at: now,
                messages: self.ai_messages.clone(),
            },
        );
        self.ai_sessions.truncate(50);
        save_ai_sessions(&self.ai_sessions);
    }

    fn start_new_ai_session(&mut self, cx: &mut Context<Self>) {
        if self.ai_in_flight {
            self.ai_cancel.store(true, Ordering::Relaxed);
            self.ai_in_flight = false;
            self.ai_stream_msg_idx = None;
        }
        self.sync_active_ai_session();
        self.ai_messages.clear();
        self.ai_collapsed_thinking.clear();
        self.active_ai_session_id = None;
        self.ai_active_target = self.ai_settings.resolve_default_target();
        self.ai_history_open = false;
        self.ai_model_picker_open = false;
        cx.notify();
    }

    fn select_ai_session(&mut self, session_id: u64, cx: &mut Context<Self>) {
        if self.ai_in_flight {
            self.ai_cancel.store(true, Ordering::Relaxed);
            self.ai_in_flight = false;
            self.ai_stream_msg_idx = None;
        }
        self.sync_active_ai_session();
        if let Some(session) = self
            .ai_sessions
            .iter()
            .find(|s| s.id == session_id)
            .cloned()
        {
            self.ai_messages = session.messages;
            self.ai_collapsed_thinking.clear();
            self.active_ai_session_id = Some(session.id);
        }
        self.ai_history_open = false;
        cx.notify();
    }

    fn delete_ai_session(&mut self, session_id: u64, cx: &mut Context<Self>) {
        self.ai_sessions.retain(|s| s.id != session_id);
        if self.active_ai_session_id == Some(session_id) {
            if self.ai_in_flight {
                self.ai_cancel.store(true, Ordering::Relaxed);
                self.ai_in_flight = false;
                self.ai_stream_msg_idx = None;
            }
            self.active_ai_session_id = None;
            self.ai_messages.clear();
            self.ai_collapsed_thinking.clear();
        }
        save_ai_sessions(&self.ai_sessions);
        cx.notify();
    }

    fn effective_ai_target(&self) -> Option<DefaultAiTarget> {
        if let Some(ref target) = self.ai_active_target
            && self.ai_settings.is_target_available(target)
        {
            return Some(target.clone());
        }
        self.ai_settings.resolve_default_target()
    }

    fn describe_ai_target(&self, target: &DefaultAiTarget) -> (&'static str, String) {
        match target {
            DefaultAiTarget::Api { provider_id, model } => {
                let pname = self
                    .ai_settings
                    .providers
                    .iter()
                    .find(|p| &p.id == provider_id)
                    .map(|p| p.display_name.as_str())
                    .unwrap_or(provider_id.as_str());
                ("API", format!("{model}  ·  {pname}"))
            }
            DefaultAiTarget::Cli { agent_id } => {
                let cname = self
                    .ai_settings
                    .cli_agents
                    .iter()
                    .find(|a| &a.id == agent_id)
                    .map(|a| a.display_name.as_str())
                    .unwrap_or(agent_id.as_str());
                ("CLI", cname.to_string())
            }
        }
    }

    fn rescan_local_cli_agents(&mut self, cx: &mut Context<Self>) {
        let count = sync_installed_cli_agents(&mut self.ai_settings.cli_agents);
        if let Some(DefaultAiTarget::Cli { ref agent_id }) = self.ai_settings.default_target
            && !self
                .ai_settings
                .cli_agents
                .iter()
                .any(|a| a.id == *agent_id && a.enabled)
        {
            self.ai_settings.default_target = None;
        }
        if self.ai_active_target.is_none()
            || self
                .ai_active_target
                .as_ref()
                .is_some_and(|t| !self.ai_settings.is_target_available(t))
        {
            self.ai_active_target = self.ai_settings.resolve_default_target();
        }
        self.persist_ai_settings();
        self.settings_status = Some(crate::tr_fmt!(
            "已自动检测到 {} 个本机已安装的 AI CLI",
            "Detected {} installed local AI CLI(s)",
            count
        ));
        cx.notify();
    }

    fn poll_update_state(&mut self) {
        if let Ok(guard) = self.update_shared.lock()
            && *guard != self.update_phase
        {
            self.update_phase = guard.clone();
        }
    }

    fn save_update_feed_url(&mut self, cx: &mut Context<Self>) {
        let url = self.update_feed_input.read(cx).value().trim().to_string();
        self.app_settings.update_feed_url = url;
        match self.app_settings.save() {
            Ok(_) => {
                self.update_status = crate::tr_fmt!("已保存更新源配置", "Saved update feed URL");
            }
            Err(err) => {
                self.update_status = crate::tr_fmt!(
                    "保存更新源失败：{err}",
                    "Failed to save update feed URL: {err}"
                );
            }
        }
        cx.notify();
    }

    fn trigger_update_check(&mut self, cx: &mut Context<Self>) {
        if self.update_phase.is_busy() {
            return;
        }
        let input_url = self.update_feed_input.read(cx).value().trim().to_string();
        if input_url != self.app_settings.update_feed_url {
            self.app_settings.update_feed_url = input_url;
            let _ = self.app_settings.save();
        }
        let Some(feed_url) = effective_feed_url(&self.app_settings.update_feed_url) else {
            self.update_phase = UpdatePhase::Idle;
            if let Ok(mut guard) = self.update_shared.lock() {
                *guard = UpdatePhase::Idle;
            }
            self.update_status = crate::tr_fmt!(
                "当前版本 v{APP_VERSION}（暂未配置自动更新源）",
                "Current version v{APP_VERSION} (no update feed configured)"
            );
            cx.notify();
            return;
        };

        self.update_phase = UpdatePhase::Checking;
        if let Ok(mut guard) = self.update_shared.lock() {
            *guard = UpdatePhase::Checking;
        }
        self.update_status = crate::tr_fmt!("正在检查更新…", "Checking for updates…");
        let shared = Arc::clone(&self.update_shared);
        let current_ver = APP_VERSION.to_string();
        std::thread::spawn(move || {
            let next = match check_for_update_blocking(&current_ver, &feed_url) {
                Ok(Some(info)) => UpdatePhase::Available(info),
                Ok(None) => UpdatePhase::UpToDate {
                    checked_version: current_ver,
                },
                Err(message) => UpdatePhase::Error {
                    release: None,
                    message,
                },
            };
            if let Ok(mut guard) = shared.lock() {
                *guard = next;
            }
        });
        cx.notify();
    }

    fn start_update_download(&mut self, release: UpdateReleaseInfo, cx: &mut Context<Self>) {
        if matches!(self.update_phase, UpdatePhase::Downloading { .. }) {
            return;
        }
        self.update_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.update_cancel = Arc::clone(&cancel);
        let initial = UpdatePhase::Downloading {
            release: release.clone(),
            downloaded_bytes: 0,
            total_bytes: release.size_bytes,
        };
        self.update_phase = initial.clone();
        if let Ok(mut guard) = self.update_shared.lock() {
            *guard = initial;
        }
        let shared = Arc::clone(&self.update_shared);
        std::thread::spawn(move || {
            let result = download_update_blocking(&release, &shared, &cancel);
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let next = match result {
                Ok((package_path, verified_sha256)) => UpdatePhase::Downloaded {
                    release,
                    package_path,
                    verified_sha256,
                },
                Err(message) => {
                    if message == "Download cancelled" {
                        return;
                    }
                    UpdatePhase::Error {
                        release: Some(release),
                        message,
                    }
                }
            };
            if let Ok(mut guard) = shared.lock() {
                *guard = next;
            }
        });
        cx.notify();
    }

    fn cancel_update_download(&mut self, cx: &mut Context<Self>) {
        self.update_cancel.store(true, Ordering::Relaxed);
        if let UpdatePhase::Downloading { release, .. } = &self.update_phase {
            let next = UpdatePhase::Available(release.clone());
            self.update_phase = next.clone();
            if let Ok(mut guard) = self.update_shared.lock() {
                *guard = next;
            }
        }
        cx.notify();
    }

    fn trigger_restart_and_install(&mut self, cx: &mut Context<Self>) {
        if let UpdatePhase::Downloaded {
            release,
            package_path,
            ..
        } = self.update_phase.clone()
        {
            match install_and_restart(&package_path) {
                Ok(()) => cx.quit(),
                Err(err) => {
                    let next = UpdatePhase::Error {
                        release: Some(release),
                        message: err.clone(),
                    };
                    if let Ok(mut guard) = self.update_shared.lock() {
                        *guard = next.clone();
                    }
                    self.update_phase = next;
                    self.update_status = err;
                    cx.notify();
                }
            }
        }
    }

    fn attach_ai_item(&mut self, item: AiAttachment, cx: &mut Context<Self>) {
        if !self.ai_attachments.contains(&item) {
            self.ai_attachments.push(item);
        }
        self.ai_open = true;
        cx.notify();
    }

    fn remove_ai_attachment(&mut self, item: AiAttachment, cx: &mut Context<Self>) {
        self.ai_attachments.retain(|x| *x != item);
        cx.notify();
    }

    fn build_packet_digest(
        &self,
        flow: &FlowChain,
        pkt: &DecodedPacket,
        redactor: &SecretRedactor,
    ) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "[Packet Frame #{} in Flow #{} ({} {} ↔ {} · {})]\n",
            pkt.frame_no,
            flow.id.0,
            flow.app_proto.label(),
            flow.key.client,
            flow.key.server,
            flow.service_name,
        ));
        out.push_str(&format!(
            "  dir={} rel=+{} delta=+{} len={}B summary={}\n",
            pkt.direction.glyph(),
            format_duration_ns(pkt.rel_ns),
            format_duration_ns(pkt.delta_prev_ns),
            pkt.wire_len,
            redactor.redact_text(&pkt.summary),
        ));
        let findings = diagnose_packet(pkt, flow.duration_ns());
        for f in findings {
            out.push_str(&format!("  diagnostic: {} ({})\n", f.title, f.detail));
        }
        for layer in &pkt.layers {
            if matches!(layer.level, LayerLevel::L7 | LayerLevel::L4) {
                let fields: Vec<String> = layer
                    .fields
                    .iter()
                    .take(8)
                    .map(|f| format!("{}={}", f.name, redactor.redact_text(&f.value)))
                    .collect();
                if !fields.is_empty() {
                    out.push_str(&format!(
                        "  {} {}: {}\n",
                        layer.level.label(),
                        layer.title,
                        fields.join(", ")
                    ));
                }
            }
        }
        let deep_for_flow = self
            .current_flow_deep()
            .filter(|_| self.selection.selected_flow == Some(flow.id))
            .cloned()
            .unwrap_or_else(|| {
                let dec = self.decrypt_flow_effective(flow);
                analyze_flow_deep(flow, dec.as_ref())
            });
        let payload_text = deep_for_flow
            .packet_payload_for(pkt)
            .and_then(|ins| ins.payload.formatted_text().or(ins.raw_text))
            .or_else(|| {
                deep_for_flow
                    .decrypted_by_packet
                    .get(&pkt.id)
                    .map(|plain| format_decrypted_text(plain, 1600))
            })
            .or_else(|| extract_full_l7_text(pkt, 1600))
            .or_else(|| pkt.payload_preview.clone());
        if let Some(p) = payload_text
            && !p.trim().is_empty()
        {
            out.push_str("  payload:\n");
            for line in redactor.redact_text(&p).lines().take(32) {
                out.push_str("    ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    /// Resolves `#<num>` references in `question` to existing flows (or packet frames if no flow
    /// carries that ID), excluding items already manually attached in `self.ai_attachments`.
    fn resolve_mentioned_attachments(&self, question: &str) -> Vec<AiAttachment> {
        let mut out = Vec::new();
        for fid in extract_mentioned_flow_ids(question) {
            if self.flows.iter().any(|f| f.id == fid) {
                let att = AiAttachment::Flow(fid);
                if !self.ai_attachments.contains(&att) && !out.contains(&att) {
                    out.push(att);
                }
            } else if let Some((flow_id, packet_id)) = self.flows.iter().find_map(|f| {
                f.stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .find(|p| p.frame_no == fid.0)
                    .map(|p| (f.id, p.id))
            }) {
                let att = AiAttachment::Packet { flow_id, packet_id };
                if !self.ai_attachments.contains(&att) && !out.contains(&att) {
                    out.push(att);
                }
            }
        }
        out
    }

    /// Builds a live, in-memory `McpServer` snapshot backed by `self.flows` and any decrypted
    /// TLS/TLCP streams so the built-in AI assistant can execute all 12 read-only forensic tools.
    fn build_ai_mcp_snapshot(&self, redaction_enabled: bool) -> McpServer {
        let mut server = McpServer::new().with_live_capture(false);
        server.redactor = SecretRedactor::new(redaction_enabled);
        server.load_flows(self.source_label.clone(), self.flows.clone());

        if self.has_any_decryption_keys()
            || self.embedded_keylog.is_some()
            || !self.flow_sslkeylogs.is_empty()
        {
            // Prioritize explicitly attached flows & currently selected flow, capped at 64 flows
            let mut candidate_ids: Vec<FlowId> = Vec::new();
            for att in &self.ai_attachments {
                let fid = match att {
                    AiAttachment::Flow(id) | AiAttachment::Packet { flow_id: id, .. } => *id,
                };
                if !candidate_ids.contains(&fid) {
                    candidate_ids.push(fid);
                }
            }
            if let Some(sel) = self.selection.selected_flow
                && !candidate_ids.contains(&sel)
            {
                candidate_ids.push(sel);
            }
            for flow in &self.flows {
                if candidate_ids.len() >= 64 {
                    break;
                }
                if (matches!(flow.app_proto, AppProto::Https | AppProto::Tls)
                    || Self::flow_is_tlcp(flow))
                    && !candidate_ids.contains(&flow.id)
                {
                    candidate_ids.push(flow.id);
                }
            }

            for fid in candidate_ids {
                let Some(flow) = self.flows.iter().find(|f| f.id == fid) else {
                    continue;
                };
                let Some(dec) = self.decrypt_flow_effective(flow) else {
                    continue;
                };
                if dec.decrypted_count == 0 {
                    continue;
                }
                let mut outbound = ReassembledStream {
                    direction: Some(Direction::Outbound),
                    ..ReassembledStream::default()
                };
                let mut inbound = ReassembledStream {
                    direction: Some(Direction::Inbound),
                    ..ReassembledStream::default()
                };
                for st in &flow.stages {
                    for pkt in &st.packets {
                        let Some(plain) = dec.by_packet.get(&pkt.id) else {
                            continue;
                        };
                        if plain.is_empty() {
                            continue;
                        }
                        let target = if pkt.direction == Direction::Inbound {
                            &mut inbound
                        } else {
                            &mut outbound
                        };
                        let start = target.bytes.len();
                        target.bytes.extend_from_slice(plain);
                        let end = target.bytes.len();
                        target.segments.push(StreamSegment {
                            packet_id: pkt.id,
                            frame_no: pkt.frame_no,
                            timestamp_ns: pkt.timestamp_ns,
                            stream_start: start,
                            stream_end: end,
                            frame_offset: 0,
                        });
                    }
                }
                server.set_decrypted_stream(
                    fid,
                    outbound,
                    inbound,
                    Some(dec.cipher_name.to_string()),
                );
            }
        }

        server
    }

    /// Assembles deep redacted context from user-selected attachments (`self.ai_attachments`)
    /// and explicit `#<id>` mentions in `question`, plus a compact live-capture overview when
    /// a capture is loaded (never implicitly attaching a specific flow chip to the input box).
    fn build_ai_context_digest(&self, question: &str) -> (String, bool) {
        let mentioned = self.resolve_mentioned_attachments(question);
        let has_explicit = !self.ai_attachments.is_empty() || !mentioned.is_empty();
        let redactor = SecretRedactor::new(self.ai_settings.redaction_enabled);
        let mut parts: Vec<String> = Vec::new();
        let mut included_flows: BTreeSet<FlowId> = BTreeSet::new();
        let mut included_packets: BTreeSet<(FlowId, PacketId)> = BTreeSet::new();

        for att in self.ai_attachments.iter().copied().chain(mentioned) {
            match att {
                AiAttachment::Flow(fid) => {
                    if included_flows.insert(fid)
                        && let Some(flow) = self.flows.iter().find(|f| f.id == fid)
                    {
                        let mut flow_text = build_flow_digest(flow, &redactor);
                        if let Some(dns_id) = find_correlated_dns_flow(&self.flows, flow)
                            && let Some(dns_f) = self.flows.iter().find(|f| f.id == dns_id)
                        {
                            flow_text.push_str(&format!(
                                "Correlated DNS: Flow #{} ({}, {:.1}ms)\n",
                                dns_f.id.0,
                                dns_f.service_name,
                                dns_f.duration_ms()
                            ));
                        }
                        let mut diag_lines = Vec::new();
                        let flow_dur = flow.duration_ns();
                        for st in &flow.stages {
                            for pkt in &st.packets {
                                for f in diagnose_packet(pkt, flow_dur) {
                                    diag_lines.push(format!(
                                        "  - Frame #{} [{}]: {} ({})",
                                        pkt.frame_no,
                                        if f.severity == ExpertSeverity::Error {
                                            "ERROR"
                                        } else {
                                            "WARN"
                                        },
                                        f.title,
                                        redactor.redact_text(&f.detail)
                                    ));
                                    if diag_lines.len() >= 10 {
                                        break;
                                    }
                                }
                                if diag_lines.len() >= 10 {
                                    break;
                                }
                            }
                            if diag_lines.len() >= 10 {
                                break;
                            }
                        }
                        if !diag_lines.is_empty() {
                            flow_text.push_str("Key Diagnostics:\n");
                            for l in diag_lines {
                                flow_text.push_str(&l);
                                flow_text.push('\n');
                            }
                        }
                        let deep = self
                            .current_flow_deep()
                            .filter(|_| self.selection.selected_flow == Some(fid))
                            .cloned()
                            .unwrap_or_else(|| {
                                let dec = self.decrypt_flow_effective(flow);
                                analyze_flow_deep(flow, dec.as_ref())
                            });
                        let tx_digest = deep.ai_transactions_digest(&redactor, 12);
                        if !tx_digest.is_empty() {
                            flow_text.push_str("Decoded Protocol Transactions:\n");
                            flow_text.push_str(&tx_digest);
                        }
                        parts.push(flow_text);
                    }
                }
                AiAttachment::Packet { flow_id, packet_id } => {
                    if included_packets.insert((flow_id, packet_id))
                        && let Some(flow) = self.flows.iter().find(|f| f.id == flow_id)
                        && let Some(pkt) = flow.find_packet(packet_id)
                    {
                        parts.push(self.build_packet_digest(flow, pkt, &redactor));
                    }
                }
            }
        }

        if !has_explicit && !self.flows.is_empty() {
            let total_pkts: usize = self.flows.iter().map(|f| f.packet_count()).sum();
            let mut proto_counts: HashMap<&'static str, usize> = HashMap::new();
            let mut err_flows = Vec::new();
            let mut slow_flows: Vec<(u64, &FlowChain)> = Vec::new();
            for f in &self.flows {
                *proto_counts.entry(f.app_proto.label()).or_insert(0) += 1;
                if f.severity != Severity::Ok {
                    err_flows.push(format!(
                        "#{} [{}] {} ({:.1}ms, flag={})",
                        f.id.0,
                        f.app_proto.label(),
                        redactor.redact_text(&f.title),
                        f.duration_ms(),
                        f.flag_text.as_deref().unwrap_or("WARN")
                    ));
                }
                slow_flows.push((f.duration_ns(), f));
            }
            slow_flows.sort_by(|a, b| b.0.cmp(&a.0));
            let mut proto_vec: Vec<(&str, usize)> = proto_counts.into_iter().collect();
            proto_vec.sort_by(|a, b| b.1.cmp(&a.1));
            let proto_str = proto_vec
                .iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut overview = format!(
                "Loaded Capture Overview ({}): {} flows, {} packets | Protocols: {}\n",
                self.source_label,
                self.flows.len(),
                total_pkts,
                proto_str
            );
            if !err_flows.is_empty() {
                overview.push_str(&format!(
                    "Error/Warn Flows ({}): {}\n",
                    err_flows.len(),
                    err_flows
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
            let top_slow: Vec<String> = slow_flows
                .iter()
                .take(5)
                .map(|(_, f)| {
                    format!(
                        "#{} [{}] {} ({:.1}ms)",
                        f.id.0,
                        f.app_proto.label(),
                        redactor.redact_text(&f.title),
                        f.duration_ms()
                    )
                })
                .collect();
            if !top_slow.is_empty() {
                overview.push_str(&format!("Slowest Flows: {}\n", top_slow.join("; ")));
            }
            parts.push(overview);
        }

        (parts.join("\n"), has_explicit)
    }

    fn submit_ai_prompt(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        allow_empty_hint: bool,
    ) {
        if self.ai_in_flight {
            return;
        }
        let q = self.ai_prompt_input.read(cx).value().to_string();
        if q.trim().is_empty() && !allow_empty_hint {
            return;
        }
        let (digest, has_explicit) = self.build_ai_context_digest(&q);
        self.send_ai_question(q, digest, has_explicit, cx);
        self.ai_prompt_input.update(cx, |inp, cx| {
            inp.set_value("", window, cx);
        });
    }

    fn send_ai_question(
        &mut self,
        question: String,
        digest_text: String,
        has_explicit_attachments: bool,
        cx: &mut Context<Self>,
    ) {
        if self.ai_in_flight {
            return;
        }
        let q = question.trim().to_string();
        if q.is_empty() {
            self.ai_messages.push(AiChatMessage {
                role: AiChatRole::Error,
                meta: crate::i18n::tr("提示").to_string(),
                thinking: String::new(),
                thinking_ms: None,
                text: crate::i18n::tr("请先输入排障问题，或直接点击上方快捷提问胶囊。").to_string(),
            });
            cx.notify();
            return;
        }
        let active_target = self.effective_ai_target();
        let is_cli_target = matches!(active_target, Some(DefaultAiTarget::Cli { .. }));

        // Capture recent multi-turn conversation history before pushing the current prompt
        let mut prior_turns: Vec<ChatTurn> = self
            .ai_messages
            .iter()
            .filter_map(|m| match m.role {
                AiChatRole::User => Some(ChatTurn {
                    role: "user".to_string(),
                    content: clip_string_chars(&m.text, 2_000),
                }),
                AiChatRole::Assistant if !m.text.trim().is_empty() => Some(ChatTurn {
                    role: "assistant".to_string(),
                    content: clip_string_chars(&m.text, 2_500),
                }),
                _ => None,
            })
            .collect();
        if prior_turns.len() > 6 {
            let drain_n = prior_turns.len() - 6;
            prior_turns.drain(0..drain_n);
        }

        let has_capture = !self.flows.is_empty();
        let mut mcp_server = self.build_ai_mcp_snapshot(self.ai_settings.redaction_enabled);

        self.ai_messages.push(AiChatMessage {
            role: AiChatRole::User,
            meta: if is_cli_target {
                crate::i18n::tr("你 · CLI").to_string()
            } else {
                crate::i18n::tr("你 · API").to_string()
            },
            thinking: String::new(),
            thinking_ms: None,
            text: q.clone(),
        });
        self.sync_active_ai_session();

        let system_prompt =
            build_forensic_tool_system_prompt(has_capture, has_explicit_attachments);
        let user_prompt = if digest_text.trim().is_empty() {
            q.clone()
        } else {
            format!("问题：{q}\n\n当前脱敏抓包上下文：\n{digest_text}")
        };

        let begin_stream =
            |this: &mut Self, meta: String| -> (Arc<Mutex<AiStreamState>>, Arc<AtomicBool>) {
                this.ai_cancel = Arc::new(AtomicBool::new(false));
                let stream = Arc::new(Mutex::new(AiStreamState::default()));
                this.ai_stream = Arc::clone(&stream);
                this.ai_messages.push(AiChatMessage {
                    role: AiChatRole::Assistant,
                    meta,
                    thinking: String::new(),
                    thinking_ms: None,
                    text: String::new(),
                });
                this.ai_stream_msg_idx = Some(this.ai_messages.len().saturating_sub(1));
                this.ai_in_flight = true;
                this.ai_chat_scroll.scroll_to_bottom();
                (stream, Arc::clone(&this.ai_cancel))
            };

        match active_target {
            Some(DefaultAiTarget::Cli { agent_id }) => {
                let Some(agent) = self
                    .ai_settings
                    .cli_agents
                    .iter()
                    .find(|a| a.id == agent_id && a.enabled)
                    .cloned()
                else {
                    self.ai_messages.push(AiChatMessage {
                        role: AiChatRole::Error,
                        meta: crate::i18n::tr("CLI 未就绪").to_string(),
                        thinking: String::new(),
                        thinking_ms: None,
                        text: crate::i18n::tr(
                            "未检测到已启用的本机 AI CLI，请在设置中扫描或启用。",
                        )
                        .to_string(),
                    });
                    self.sync_active_ai_session();
                    cx.notify();
                    return;
                };
                let meta = format!("{} · {}", agent.display_name, agent.effective_model_label());
                let (stream, cancel) = begin_stream(self, meta);

                // For single-shot external CLI agents, pre-inject deep expert findings + capture summary
                let mut cli_extra = String::new();
                if has_capture && !has_explicit_attachments {
                    if let Ok(summary) = mcp_server.call_tool_direct("get_capture_summary", "{}") {
                        cli_extra.push_str("\n[Capture Summary JSON]\n");
                        cli_extra.push_str(&clip_string_chars(&summary, 3_000));
                    }
                    if let Ok(expert) = mcp_server.call_tool_direct(
                        "get_expert_findings",
                        "{\"severity\":\"all\",\"limit\":15}",
                    ) {
                        cli_extra.push_str("\n[Expert Findings JSON]\n");
                        cli_extra.push_str(&clip_string_chars(&expert, 4_000));
                    }
                }
                let mut history_block = String::new();
                for turn in prior_turns.iter().rev().take(4).rev() {
                    let who = if turn.role == "user" {
                        "用户"
                    } else {
                        "助手"
                    };
                    history_block.push_str(&format!("[{who}]: {}\n", turn.content));
                }
                let cli_sys = "你是 Wirefin 网络与协议深度排障助手。请基于提供的脱敏抓包上下文、解码事务与专家异常，给出精准到会话号、帧号、URL/SQL/错误码与耗时的根因分析与排查建议；语言清晰自然，不要堆砌多余装饰线。";
                let full_prompt = if history_block.is_empty() {
                    format!("{cli_sys}\n\n{user_prompt}{cli_extra}")
                } else {
                    format!("{cli_sys}\n\n历史对话：\n{history_block}\n{user_prompt}{cli_extra}")
                };

                std::thread::spawn(move || {
                    let res = run_cli_agent_stream(&agent, &full_prompt, &cancel, |chunk| {
                        if let Ok(mut st) = stream.lock() {
                            match chunk {
                                AiStreamChunk::Thinking(t) => {
                                    let started =
                                        *st.thinking_started_at.get_or_insert_with(Instant::now);
                                    st.thinking.push_str(&t);
                                    st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                                }
                                AiStreamChunk::Content(c) => {
                                    if let Some(started) = st.thinking_started_at.take() {
                                        st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                                    }
                                    st.content.push_str(&c);
                                }
                            }
                            st.dirty = true;
                        }
                    });
                    if let Ok(mut st) = stream.lock() {
                        if let Some(started) = st.thinking_started_at.take() {
                            st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                        }
                        if let Err(err) = res {
                            st.error = Some(err);
                        }
                        st.done = true;
                        st.dirty = true;
                    }
                });
            }
            Some(DefaultAiTarget::Api { provider_id, model }) => {
                let Some(provider) = self
                    .ai_settings
                    .providers
                    .iter()
                    .find(|p| p.id == provider_id && p.enabled)
                    .cloned()
                else {
                    self.ai_messages.push(AiChatMessage {
                        role: AiChatRole::Error,
                        meta: crate::i18n::tr("模型未配置").to_string(),
                        thinking: String::new(),
                        thinking_ms: None,
                        text: crate::i18n::tr(
                            "当前所选服务商不可用，请点击「去配置」测试连通服务商或切换模型。",
                        )
                        .to_string(),
                    });
                    self.sync_active_ai_session();
                    cx.notify();
                    return;
                };
                let meta = format!("{} · {model}", provider.display_name);
                let protocol = provider.protocol;
                let (stream, cancel) = begin_stream(self, meta);

                let mut turns = prior_turns;
                turns.push(ChatTurn {
                    role: "user".to_string(),
                    content: user_prompt,
                });

                std::thread::spawn(move || {
                    const MAX_TOOL_ROUNDS: usize = 4;
                    let mut final_err: Option<String> = None;

                    for round in 0..=MAX_TOOL_ROUNDS {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let req = build_http_stream_request_with_turns(
                            &provider,
                            &model,
                            &system_prompt,
                            &turns,
                        );
                        let mut tool_filter = WirefinToolStreamFilter::new();
                        let mut round_raw = String::new();
                        let mut suppressed_for_tools = false;

                        let res = run_http_request_stream(protocol, &req, &cancel, |chunk| {
                            if let Ok(mut st) = stream.lock() {
                                match chunk {
                                    AiStreamChunk::Thinking(t) => {
                                        let started = *st
                                            .thinking_started_at
                                            .get_or_insert_with(Instant::now);
                                        st.thinking.push_str(&t);
                                        st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                                    }
                                    AiStreamChunk::Content(c) => {
                                        round_raw.push_str(&c);
                                        let visible = tool_filter.push(&c);
                                        if tool_filter.saw_tool_call() {
                                            if !suppressed_for_tools {
                                                suppressed_for_tools = true;
                                                let preamble = std::mem::take(&mut st.content);
                                                let trimmed = preamble.trim();
                                                if !trimmed.is_empty() {
                                                    let started = *st
                                                        .thinking_started_at
                                                        .get_or_insert_with(Instant::now);
                                                    if !st.thinking.is_empty()
                                                        && !st.thinking.ends_with('\n')
                                                    {
                                                        st.thinking.push('\n');
                                                    }
                                                    st.thinking.push_str(trimmed);
                                                    st.thinking.push('\n');
                                                    st.thinking_ms =
                                                        Some(started.elapsed().as_millis() as u64);
                                                }
                                            }
                                        } else if !visible.is_empty() {
                                            if let Some(started) = st.thinking_started_at.take() {
                                                st.thinking_ms =
                                                    Some(started.elapsed().as_millis() as u64);
                                            }
                                            st.content.push_str(&visible);
                                        }
                                    }
                                }
                                st.dirty = true;
                            }
                        });

                        let trailing = tool_filter.finish();
                        if !trailing.is_empty()
                            && !suppressed_for_tools
                            && !tool_filter.saw_tool_call()
                            && let Ok(mut st) = stream.lock()
                        {
                            st.content.push_str(&trailing);
                            st.dirty = true;
                        }

                        if let Err(err) = res {
                            final_err = Some(err);
                            break;
                        }
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }

                        let calls = if has_capture {
                            extract_wirefin_tool_calls(&round_raw)
                        } else {
                            Vec::new()
                        };

                        if calls.is_empty() || round == MAX_TOOL_ROUNDS {
                            if (suppressed_for_tools || tool_filter.saw_tool_call())
                                && let Ok(mut st) = stream.lock()
                            {
                                let cleaned = strip_wirefin_tool_calls(&round_raw);
                                if !cleaned.is_empty() {
                                    st.content = cleaned;
                                    st.dirty = true;
                                }
                            }
                            break;
                        }

                        // Execute local read-only Wirefin forensic tools & stream progress into Thinking
                        let mut results_block = if round + 1 == MAX_TOOL_ROUNDS {
                            String::from(
                                "以下是 Wirefin 本地取证工具返回的真实抓包数据。已达到最后一轮取证，请直接基于以上全部证据输出完整、清晰的最终分析结论，不要再输出 <wirefin_tool> 标签：\n",
                            )
                        } else {
                            String::from(
                                "以下是 Wirefin 本地取证工具返回的真实抓包数据，请基于这些证据继续分析或直接给出最终根因结论（无需再次调用工具时直接输出最终分析）：\n",
                            )
                        };
                        for call in &calls {
                            if let Ok(mut st) = stream.lock() {
                                let started =
                                    *st.thinking_started_at.get_or_insert_with(Instant::now);
                                if !st.thinking.is_empty() && !st.thinking.ends_with('\n') {
                                    st.thinking.push('\n');
                                }
                                st.thinking.push_str(&format!(
                                    "[取证下钻 #{}] 调用 {}({})",
                                    round + 1,
                                    call.name,
                                    clip_string_chars(&call.arguments_json, 140)
                                ));
                                st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                                st.dirty = true;
                            }

                            let tool_out =
                                mcp_server.call_tool_direct(&call.name, &call.arguments_json);
                            match tool_out {
                                Ok(text) => {
                                    let clipped = clip_string_chars(&text, 7_500);
                                    results_block.push_str(&format!(
                                        "\n<wirefin_tool_result name=\"{}\">\n{}\n</wirefin_tool_result>\n",
                                        call.name, clipped
                                    ));
                                    if let Ok(mut st) = stream.lock() {
                                        st.thinking.push_str(&format!(
                                            " → 获取 {} 字符\n",
                                            text.chars().count()
                                        ));
                                        st.dirty = true;
                                    }
                                }
                                Err(err) => {
                                    results_block.push_str(&format!(
                                        "\n<wirefin_tool_result name=\"{}\" error=\"true\">{}</wirefin_tool_result>\n",
                                        call.name, err
                                    ));
                                    if let Ok(mut st) = stream.lock() {
                                        st.thinking.push_str(&format!(" → 失败: {err}\n"));
                                        st.dirty = true;
                                    }
                                }
                            }
                        }

                        turns.push(ChatTurn {
                            role: "assistant".to_string(),
                            content: round_raw,
                        });
                        turns.push(ChatTurn {
                            role: "user".to_string(),
                            content: results_block,
                        });
                        if let Ok(mut st) = stream.lock() {
                            st.content.clear();
                            st.dirty = true;
                        }
                    }

                    if let Ok(mut st) = stream.lock() {
                        if let Some(started) = st.thinking_started_at.take() {
                            st.thinking_ms = Some(started.elapsed().as_millis() as u64);
                        }
                        if let Some(err) = final_err {
                            st.error = Some(err);
                        }
                        st.done = true;
                        st.dirty = true;
                    }
                });
            }
            None => {
                self.ai_messages.push(AiChatMessage {
                    role: AiChatRole::Error,
                    meta: crate::i18n::tr("未配置可用模型或 CLI").to_string(),
                    thinking: String::new(),
                    thinking_ms: None,
                    text: crate::i18n::tr(
                        "请先在设置中添加并「测试连接」API 服务商，或在「Agent CLI」中启用本机 CLI。",
                    )
                    .to_string(),
                });
                self.sync_active_ai_session();
                cx.notify();
                return;
            }
        }
        cx.notify();
    }

    fn sync_search_text(&mut self, cx: &App) {
        self.filter.search_text = self.search_input.read(cx).value().to_string();
    }

    fn compute_visible_flows(&self) -> (Vec<&FlowChain>, DisplayFilterStatus) {
        let df_status = parse_display_filter(&self.filter.search_text);
        match &df_status {
            DisplayFilterStatus::Expr(expr) => {
                let mut base_filter = self.filter.clone();
                base_filter.search_text.clear();
                let list = visible_flows(
                    &self.flows,
                    &base_filter,
                    &self.pinned_flows,
                    self.sort_order,
                )
                .into_iter()
                .filter(|f| expr.matches(f))
                .collect();
                (list, df_status)
            }
            DisplayFilterStatus::Invalid(_) => (Vec::new(), df_status),
            DisplayFilterStatus::Empty | DisplayFilterStatus::PlainText => {
                let list = visible_flows(
                    &self.flows,
                    &self.filter,
                    &self.pinned_flows,
                    self.sort_order,
                );
                (list, df_status)
            }
        }
    }

    fn scoped_flows(&self, scope: AnalysisScope) -> Vec<FlowChain> {
        match scope {
            AnalysisScope::All => self.flows.clone(),
            AnalysisScope::Filtered => self
                .compute_visible_flows()
                .0
                .into_iter()
                .cloned()
                .collect(),
            AnalysisScope::CurrentFlow => self.current_flow().cloned().into_iter().collect(),
        }
    }

    fn close_capture(&mut self, cx: &mut Context<Self>) {
        if self.capture_running {
            self.stop_live_capture(cx);
        }
        self.flows.clear();
        self.invalidate_deep_flow_cache();
        self.refresh_expert_counts();
        self.pinned_flows.clear();
        self.flows_render_limit = 120;
        self.collapsed_stages.clear();
        self.collapsed_flow_groups.clear();
        self.selected_tx_index = None;
        self.payload_side_override = None;
        self.toggled_layers.clear();
        self.filter.clear_all();
        self.selection = SelectionState::new();
        if let Ok(mut guard) = self.capture_packets.lock() {
            guard.clear();
        }
        self.last_captured_len = 0;
        self.embedded_keylog = None;
        self.ai_attachments.clear();
        self.source_label = crate::i18n::tr("就绪").to_string();
        self.open_menu = None;
        cx.notify();
    }

    fn load_capture_path(&mut self, path: &str, cx: &mut Context<Self>) {
        self.open_menu = None;
        match fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| read_capture_with_secrets(&bytes).map_err(|e| e.to_string()))
        {
            Ok(capture) => {
                self.flows = analyze_packets(&capture.packets);
                self.invalidate_deep_flow_cache();
                self.refresh_expert_counts();
                let mut dsb_log: Option<SslKeyLog> = None;
                for secret_text in &capture.tls_keylog_secrets {
                    let parsed = parse_sslkeylog_text(secret_text, path);
                    if parsed.entry_count > 0 {
                        match &mut dsb_log {
                            Some(acc) => acc.merge_from(&parsed),
                            None => dsb_log = Some(parsed),
                        }
                    }
                }
                if let Some(ref dsb) = dsb_log {
                    self.update_status = crate::tr_fmt!(
                        "已从抓包文件自动加载 {} 条内嵌解密密钥 (DSB)",
                        "Auto-loaded {} embedded decryption secrets (DSB)",
                        dsb.entry_count
                    );
                }
                self.embedded_keylog = dsb_log;
                self.ai_attachments.clear();
                self.source_label = crate::tr_fmt!("本地抓包 · {path}", "Local capture · {path}");
                self.collapsed_stages.clear();
                self.toggled_layers.clear();
                self.selection = SelectionState::new();
                self.selection.selected_flow = self.flows.first().map(|f| f.id);
                self.sync_live_mcp_snapshot();
            }
            Err(err) => {
                self.source_label =
                    crate::tr_fmt!("打开失败 · {path} ({err})", "Open failed · {path} ({err})");
            }
        }
        cx.notify();
    }

    fn refresh_capture_probe(&mut self, cx: &mut Context<Self>) {
        self.capture_perm = check_capture_permission();
        self.capture_ifaces = load_capture_interfaces();
        if !self
            .capture_ifaces
            .iter()
            .any(|i| i.name == self.selected_iface)
            && let Some(first) = self.capture_ifaces.first()
        {
            self.selected_iface = first.name.clone();
        }
        cx.notify();
    }

    fn trigger_live_capture_button(&mut self, cx: &mut Context<Self>) {
        if self.capture_running {
            self.stop_live_capture(cx);
            return;
        }
        self.capture_perm = check_capture_permission();
        self.capture_ifaces = load_capture_interfaces();
        if self.selected_iface.is_empty()
            || !self
                .capture_ifaces
                .iter()
                .any(|i| i.name == self.selected_iface)
        {
            self.selected_iface = pick_default_interface(&self.capture_ifaces);
        }
        if !self.capture_perm.is_ready() || self.selected_iface.is_empty() {
            self.iface_picker_open = true;
            cx.notify();
        } else {
            self.start_live_capture(cx);
        }
    }

    fn start_live_capture(&mut self, cx: &mut Context<Self>) {
        if self.capture_running {
            return;
        }
        self.capture_perm = check_capture_permission();
        if !self.capture_perm.is_ready() {
            #[cfg(target_os = "macos")]
            {
                match wirefin_capture::request_bpf_permission_persistent() {
                    Ok(()) => {
                        self.capture_perm = check_capture_permission();
                        if !self.capture_perm.is_ready() {
                            self.update_status =
                                crate::i18n::tr("已配置 ChmodBPF；请完全退出并重启应用/终端（或注销重登）使新用户组生效").to_string();
                            cx.notify();
                            return;
                        }
                    }
                    Err(err) => {
                        self.update_status = err;
                        cx.notify();
                        return;
                    }
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                self.update_status = self
                    .capture_perm
                    .hint()
                    .unwrap_or(crate::i18n::tr("需要 BPF/Npcap 权限才能实时抓包"))
                    .to_string();
                cx.notify();
                return;
            }
        }
        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            if let Ok(mut buf) = self.capture_packets.lock() {
                buf.clear();
            }
            if let Ok(mut err) = self.capture_error.lock() {
                *err = None;
            }
            self.capture_stop.store(false, Ordering::Relaxed);
            let stop = Arc::clone(&self.capture_stop);
            let packets = Arc::clone(&self.capture_packets);
            let err_slot = Arc::clone(&self.capture_error);
            let iface = self.selected_iface.clone();
            let bpf_filter_val = self.bpf_filter_input.read(cx).value().to_string();
            self.bpf_filter = bpf_filter_val.clone();
            let handle = std::thread::spawn(move || {
                let mut src = wirefin_capture::LibpcapSource::new(CaptureConfig {
                    iface,
                    bpf_filter: bpf_filter_val,
                    ..Default::default()
                });
                if let Err(err) = src.start() {
                    if let Ok(mut slot) = err_slot.lock() {
                        *slot = Some(err.to_string());
                    }
                    return;
                }
                while !stop.load(Ordering::Relaxed) {
                    let batch = src.poll_batch(DEFAULT_MAX_BATCH_SIZE);
                    if !batch.is_empty()
                        && let Ok(mut buf) = packets.lock()
                    {
                        buf.extend(batch);
                    }
                    std::thread::sleep(Duration::from_millis(60));
                }
                src.stop();
            });
            self.flows.clear();
            self.invalidate_deep_flow_cache();
            self.refresh_expert_counts();
            self.pinned_flows.clear();
            self.flows_render_limit = 120;
            self.collapsed_stages.clear();
            self.toggled_layers.clear();
            self.filter.clear_all();
            self.selection = SelectionState::new();
            let iface_disp = self.selected_iface_display();
            self.source_label = crate::tr_fmt!(
                "实时抓包 · {} (等待报文…)",
                "Live capture · {} (waiting…)",
                iface_disp
            );
            self.capture_thread = Some(handle);
            self.capture_running = true;
            self.last_capture_flush = Instant::now();
            self.last_captured_len = 0;
            self.update_status =
                crate::tr_fmt!("正在 {} 上实时抓包…", "Capturing live on {}…", iface_disp);
            // Periodic 400ms UI flush task (replaces 120fps animation-frame busy spin)
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(400))
                        .await;
                    let keep_going = this
                        .update(cx, |app, cx| {
                            if !app.capture_running {
                                return false;
                            }
                            if app.flush_captured_packets_live() {
                                app.last_capture_flush = Instant::now();
                                cx.notify();
                            }
                            true
                        })
                        .unwrap_or(false);
                    if !keep_going {
                        break;
                    }
                }
            })
            .detach();
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            self.update_status = crate::i18n::tr("当前平台暂未接入实时抓包后端").to_string();
        }
        cx.notify();
    }

    fn stop_live_capture(&mut self, cx: &mut Context<Self>) {
        if !self.capture_running {
            return;
        }
        self.capture_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.capture_thread.take() {
            let _ = handle.join();
        }
        self.capture_running = false;
        if let Ok(mut err) = self.capture_error.lock()
            && let Some(msg) = err.take()
        {
            self.update_status = crate::tr_fmt!("抓包失败：{msg}", "Capture failed: {msg}");
            cx.notify();
            return;
        }
        self.flush_captured_packets();
        cx.notify();
    }

    fn flush_captured_packets(&mut self) {
        let snapshot = self
            .capture_packets
            .lock()
            .map(|buf| buf.clone())
            .unwrap_or_default();
        if snapshot.is_empty() {
            self.update_status = crate::i18n::tr("实时抓包已停止（0 个报文）").to_string();
            return;
        }
        let pkt_count = snapshot.len();
        let prev_flow = self.selection.selected_flow;
        let prev_pkt = self.selection.selected_packet;
        self.flows = analyze_packets(&snapshot);
        self.invalidate_deep_flow_cache();
        self.refresh_expert_counts();
        self.last_captured_len = pkt_count;
        let iface_disp = self.selected_iface_display();
        self.source_label = crate::tr_fmt!(
            "实时抓包 · {} ({pkt_count} pkts)",
            "Live capture · {} ({pkt_count} pkts)",
            iface_disp
        );
        self.sync_live_mcp_snapshot();
        if let Some(fid) = prev_flow
            && self.flows.iter().any(|f| f.id == fid)
        {
            self.selection.selected_flow = Some(fid);
            self.selection.selected_packet = prev_pkt;
        } else {
            self.selection = SelectionState::new();
            self.selection.selected_flow = self.flows.first().map(|f| f.id);
        }
        self.update_status = crate::tr_fmt!(
            "已分析 {} 条实时会话（{pkt_count} pkts）",
            "Analyzed {} live flows ({pkt_count} pkts)",
            self.flows.len()
        );
    }

    fn flush_captured_packets_live(&mut self) -> bool {
        let cur_len = self.capture_packets.lock().map(|b| b.len()).unwrap_or(0);
        if cur_len == 0 || cur_len == self.last_captured_len {
            return false;
        }
        self.flush_captured_packets();
        true
    }

    fn selected_iface_display(&self) -> String {
        if self.selected_iface.starts_with("\\Device\\")
            && let Some(iface) = self
                .capture_ifaces
                .iter()
                .find(|i| i.name == self.selected_iface)
        {
            let label = iface.label.trim();
            let short_src = label
                .split_once(':')
                .map(|(head, _)| head.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(label);
            if !short_src.is_empty() {
                let mut chars = short_src.chars();
                let short: String = chars.by_ref().take(24).collect();
                return if chars.next().is_some() {
                    format!("{short}…")
                } else {
                    short
                };
            }
        }
        self.selected_iface.clone()
    }

    fn capture_status_text(&self) -> String {
        let prefix = self.t("status.capture_prefix");
        let iface_disp = self.selected_iface_display();
        if self.capture_running {
            let count = self.capture_packets.lock().map(|b| b.len()).unwrap_or(0);
            format!(
                "{prefix}{iface_disp} {} ({count} pkts)",
                self.t("status.capture_running")
            )
        } else if self.capture_perm.is_ready() {
            format!("{prefix}{iface_disp} {}", self.t("status.capture_ready"))
        } else {
            format!("{prefix}{iface_disp} {}", self.t("status.capture_perm"))
        }
    }

    fn close_menu(&mut self, cx: &mut Context<Self>) {
        let had = self.open_menu.take().is_some();
        self.flow_ctx_pos = None;
        if had {
            cx.notify();
        }
    }

    fn current_menu_state(&self) -> AppMenuState {
        let has_filtered_flows =
            !self.flows.is_empty() && !self.compute_visible_flows().0.is_empty();
        AppMenuState {
            lang: self.lang(),
            capture_running: self.capture_running,
            has_flows: !self.flows.is_empty(),
            has_filtered_flows,
            has_selected_flow: self.current_flow().is_some_and(|f| f.packet_count() > 0),
            has_sslkeylog: self.has_any_decryption_keys(),
            ai_open: self.ai_open,
            ai_floating: self.ai_floating,
        }
    }

    fn sync_native_menus_if_needed(&mut self, cx: &mut Context<Self>) {
        let state = self.current_menu_state();
        if self.last_menu_state != Some(state) {
            self.last_menu_state = Some(state);
            sync_app_menus(state, cx);
            #[cfg(not(target_os = "macos"))]
            self.app_menu_bar.update(cx, |bar, cx| bar.reload(cx));
        }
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
            self.selected_tx_index = None;
            self.payload_side_override = None;
            self.toggled_layers.clear();
            self.timeflow_pkt_limit = 200;
            cx.notify();
        }
    }

    fn select_packet(&mut self, pkt_id: PacketId, cx: &mut Context<Self>) {
        self.selection.selected_packet = Some(pkt_id);
        self.selection.hovered_hex = None;
        self.selection.pinned_hex = None;
        self.payload_side_override = None;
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

    fn export_flow_pcapng(&mut self, flow_id: FlowId, cx: &mut Context<Self>) {
        let Some(flow) = self.flows.iter().find(|f| f.id == flow_id) else {
            return;
        };
        let mut raw_packets = Vec::new();
        for stage in &flow.stages {
            for pkt in &stage.packets {
                raw_packets.push(RawPacket {
                    id: pkt.id,
                    timestamp_ns: pkt.timestamp_ns,
                    link_type: LinkType::Ethernet,
                    wire_len: pkt.wire_len,
                    data: Arc::clone(&pkt.raw_bytes),
                    process: flow.process.clone(),
                    iface: Some(self.selected_iface.clone()),
                });
            }
        }
        if raw_packets.is_empty() {
            self.update_status = crate::i18n::tr("当前会话没有可导出的报文").to_string();
            cx.notify();
            return;
        }
        let safe_host: String = flow
            .service_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let default_name = format!("flow-{}-{}.pcapng", flow.id.0, safe_host);
        self.save_pcapng_with_dialog(default_name, raw_packets, false, 1, cx);
    }

    fn export_filtered_pcapng(&mut self, cx: &mut Context<Self>) {
        let visible_flows: Vec<&FlowChain> = self.compute_visible_flows().0;
        let flow_count = visible_flows.len();
        if flow_count == 0 {
            self.update_status = crate::i18n::tr("当前筛选结果为空，无法导出").to_string();
            cx.notify();
            return;
        }
        let mut raw_packets = Vec::new();
        for flow in visible_flows {
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    raw_packets.push(RawPacket {
                        id: pkt.id,
                        timestamp_ns: pkt.timestamp_ns,
                        link_type: LinkType::Ethernet,
                        wire_len: pkt.wire_len,
                        data: Arc::clone(&pkt.raw_bytes),
                        process: flow.process.clone(),
                        iface: Some(self.selected_iface.clone()),
                    });
                }
            }
        }
        if raw_packets.is_empty() {
            self.update_status = crate::i18n::tr("当前筛选结果没有可导出的报文").to_string();
            cx.notify();
            return;
        }
        raw_packets.sort_by_key(|pkt| pkt.timestamp_ns);
        let default_name = format!(
            "filtered-{flow_count}flows-{}pkts.pcapng",
            raw_packets.len()
        );
        self.save_pcapng_with_dialog(default_name, raw_packets, true, flow_count, cx);
    }

    fn save_pcapng_with_dialog(
        &mut self,
        default_name: String,
        raw_packets: Vec<RawPacket>,
        is_filtered: bool,
        flow_count: usize,
        cx: &mut Context<Self>,
    ) {
        let initial_dir = default_dialog_directory();
        let rx = cx.prompt_for_new_path(&initial_dir, Some(&default_name));
        cx.spawn(async move |this, cx| {
            let outcome = rx.await;
            let _ = this.update(cx, |app, cx| {
                let target_path = match outcome {
                    Ok(Ok(Some(path))) => ensure_pcapng_extension(path),
                    Ok(Ok(None)) | Err(_) => return,
                    Ok(Err(err)) => {
                        app.update_status = crate::tr_fmt!(
                            "打开保存对话框失败：{err}",
                            "Save dialog failed: {err}"
                        );
                        cx.notify();
                        return;
                    }
                };
                let target_display = target_path.display().to_string();
                let bytes = write_pcapng(&raw_packets);
                let res = fs::write(&target_path, bytes);
                app.update_status = match (is_filtered, res) {
                    (false, Ok(())) => crate::tr_fmt!(
                        "已导出 {target_display} ({} pkts)",
                        "Exported {target_display} ({} pkts)",
                        raw_packets.len()
                    ),
                    (false, Err(err)) => crate::tr_fmt!("导出失败：{err}", "Export failed: {err}"),
                    (true, Ok(())) => crate::tr_fmt!(
                        "已导出筛选结果 {target_display} ({flow_count} flows / {} pkts)",
                        "Exported filtered {target_display} ({flow_count} flows / {} pkts)",
                        raw_packets.len()
                    ),
                    (true, Err(err)) => {
                        crate::tr_fmt!("导出筛选结果失败：{err}", "Export filtered failed: {err}")
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn open_capture_file_dialog(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from(crate::i18n::tr(
                "选择 .pcap / .pcapng 抓包文件",
            ))),
        });
        cx.spawn(async move |this, cx| {
            let outcome = rx.await;
            let _ = this.update(cx, |app, cx| match outcome {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        let path_str = path.to_string_lossy().into_owned();
                        app.load_capture_path(&path_str, cx);
                    }
                }
                Ok(Ok(None)) | Err(_) => {}
                Ok(Err(err)) => {
                    app.update_status =
                        crate::tr_fmt!("打开文件对话框失败：{err}", "File dialog failed: {err}");
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn open_key_file_dialog(
        &mut self,
        prompt: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
        on_pick: impl FnOnce(&mut Self, String, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from(prompt)),
        });
        cx.spawn_in(window, async move |this, cx| {
            let outcome = rx.await;
            let _ = this.update_in(cx, |app, window, cx| match outcome {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        let path_str = path.to_string_lossy().into_owned();
                        on_pick(app, path_str, window, cx);
                    }
                }
                Ok(Ok(None)) | Err(_) => {}
                Ok(Err(err)) => {
                    app.sslkeylog_status =
                        crate::tr_fmt!("打开文件对话框失败：{err}", "File dialog failed: {err}");
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn copy_flow_payload_text(&mut self, flow_id: FlowId, cx: &mut Context<Self>) {
        let Some(flow) = self.flows.iter().find(|f| f.id == flow_id) else {
            return;
        };
        let mut out = String::new();
        for stage in &flow.stages {
            for pkt in &stage.packets {
                let txt_opt = extract_full_l7_text(pkt, 16_384).or_else(|| {
                    pkt.payload_preview
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string())
                });
                if let Some(txt) = txt_opt {
                    let dir = match pkt.direction {
                        Direction::Outbound => "C→S",
                        Direction::Inbound => "S→C",
                        Direction::Retransmission => "RET",
                        Direction::Error => "ERR",
                    };
                    out.push_str(&format!(
                        "[{dir} #{} +{}]
{txt}

",
                        pkt.frame_no,
                        format_duration_ns(pkt.rel_ns)
                    ));
                    if out.len() >= 120_000 {
                        break;
                    }
                }
            }
            if out.len() >= 120_000 {
                break;
            }
        }
        if out.is_empty() {
            self.update_status = crate::i18n::tr("当前会话没有可复制的文本载荷").to_string();
        } else {
            copy_text_to_clipboard(&out, cx);
            self.update_status = crate::tr_fmt!(
                "已复制载荷文本（{} 字符）",
                "Copied payload text ({} chars)",
                out.len()
            );
        }
        cx.notify();
    }

    fn copy_flow_hex_stream(&mut self, flow_id: FlowId, cx: &mut Context<Self>) {
        let Some(flow) = self.flows.iter().find(|f| f.id == flow_id) else {
            return;
        };
        let mut out = String::new();
        for stage in &flow.stages {
            for pkt in &stage.packets {
                if pkt.raw_bytes.is_empty() {
                    continue;
                }
                let slice = &pkt.raw_bytes[..pkt.raw_bytes.len().min(512)];
                let dir = match pkt.direction {
                    Direction::Outbound => "C→S",
                    Direction::Inbound => "S→C",
                    Direction::Retransmission => "RET",
                    Direction::Error => "ERR",
                };
                out.push_str(&format!(
                    "[{dir} #{} {}B]
{}

",
                    pkt.frame_no,
                    pkt.wire_len,
                    format_raw_hex(slice)
                ));
                if out.len() >= 120_000 {
                    break;
                }
            }
            if out.len() >= 120_000 {
                break;
            }
        }
        if out.is_empty() {
            self.update_status = crate::i18n::tr("当前会话没有可复制的 Hex 数据").to_string();
        } else {
            copy_text_to_clipboard(&out, cx);
            self.update_status = crate::tr_fmt!(
                "已复制 Hex 流（{} 字符）",
                "Copied hex stream ({} chars)",
                out.len()
            );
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
        let visible_ids: Vec<FlowId> = self
            .compute_visible_flows()
            .0
            .into_iter()
            .map(|f| f.id)
            .collect();
        self.selection.reconcile_visible_flows(&visible_ids);
    }

    fn lang(&self) -> UiLang {
        self.app_settings.language.resolve()
    }

    fn flow_is_tlcp(flow: &FlowChain) -> bool {
        flow.stages.iter().flat_map(|s| &s.packets).any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.level == LayerLevel::L7 && l.title.starts_with("TLCP"))
        })
    }

    fn t(&self, key: &'static str) -> &'static str {
        i18n::t(self.lang(), key)
    }

    fn set_theme_preference(
        &mut self,
        pref: ThemePreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.app_settings.theme = pref;
        let resolved = pref.resolve(window.appearance());
        apply_wirefin_theme(resolved, Some(window), cx);
        let status_key = match (pref, resolved) {
            (ThemePreference::System, ThemeMode::Dark) => "view.theme.status_system_dark",
            (ThemePreference::System, ThemeMode::Light) => "view.theme.status_system_light",
            (ThemePreference::Dark, _) => "view.theme.status_dark",
            (ThemePreference::Light, _) => "view.theme.status_light",
        };
        let mut status = self.t(status_key).to_string();
        if let Err(e) = self.app_settings.save() {
            status.push_str(&format!(" ({e})"));
        }
        self.settings_status = Some(status);
        cx.notify();
    }

    fn refresh_input_placeholders(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.app_settings.language.resolve();
        self.search_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("搜索 Host/端口，或 ip.addr == / tcp.port == 443"),
                window,
                cx,
            );
        });
        self.ai_prov_name_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.name_ph"), window, cx);
        });
        self.ai_endpoint_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.base_url_ph"), window, cx);
        });
        self.ai_prov_models_url_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.models_url_ph"), window, cx);
        });
        self.ai_prov_proxy_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.proxy_ph"), window, cx);
        });
        self.ai_prov_api_key_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.api_key_ph"), window, cx);
        });
        self.ai_env_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.env_fallback_ph"), window, cx);
        });
        self.ai_prov_headers_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.prov.field.headers_ph"), window, cx);
        });
        self.ai_prompt_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.composer.placeholder"), window, cx);
        });
        self.ai_model_input.update(cx, |inp, cx| {
            inp.set_placeholder(crate::i18n::tr("输入模型 ID（如 gpt-4.1）"), window, cx);
        });
        self.ai_custom_cli_input.update(cx, |inp, cx| {
            inp.set_placeholder(i18n::t(lang, "ai.cli.add_placeholder"), window, cx);
        });
        self.bpf_filter_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("例如: not port 5353 / tcp port 443 / host 1.2.3.4"),
                window,
                cx,
            );
        });
        self.sslkeylog_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("输入 SSLKEYLOGFILE 路径，例如 ~/sslkeys.log"),
                window,
                cx,
            );
        });
        self.tlcp_keylog_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("输入 TLCP 密钥日志路径（CLIENT_RANDOM）"),
                window,
                cx,
            );
        });
        self.sm2_endpoint_input.update(cx, |inp, cx| {
            inp.set_placeholder(crate::i18n::tr("*:443 或 10.0.0.1:443"), window, cx);
        });
        self.sm2_keypath_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("SM2 加密私钥路径 (.pem / .key / .der)"),
                window,
                cx,
            );
        });
        self.update_feed_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                i18n::t(lang, "update.settings.feed_placeholder"),
                window,
                cx,
            );
        });
        self.mcp_http_token_input.update(cx, |inp, cx| {
            inp.set_placeholder(
                crate::i18n::tr("留空则无需认证（仅限本机 127.0.0.1）"),
                window,
                cx,
            );
        });
        self.mcp_cli_path_input.update(cx, |inp, cx| {
            inp.set_placeholder(crate::i18n::tr("自动"), window, cx);
        });
    }

    fn set_language_preference(
        &mut self,
        pref: LanguagePreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.app_settings.language = pref;
        i18n::set_current_lang(pref.resolve());
        self.refresh_input_placeholders(window, cx);
        if self.flows.is_empty() && !self.capture_running {
            self.source_label = crate::i18n::tr("就绪").to_string();
        }
        let status_key = match (pref, pref.resolve()) {
            (LanguagePreference::Auto, UiLang::ZhCn) => "lang.status.auto_zh",
            (LanguagePreference::Auto, UiLang::EnUs) => "lang.status.auto_en",
            (LanguagePreference::ZhCn, _) => "lang.status.zh",
            (LanguagePreference::EnUs, _) => "lang.status.en",
        };
        let mut status = i18n::t(pref.resolve(), status_key).to_string();
        if let Err(e) = self.app_settings.save() {
            status.push_str(&format!(" ({e})"));
        }
        self.settings_status = Some(status);
        cx.notify();
    }

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = if cx.theme().mode.is_dark() {
            ThemePreference::Light
        } else {
            ThemePreference::Dark
        };
        self.set_theme_preference(next, window, cx);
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

    fn toggle_ai_floating(&mut self, window: &Window, cx: &mut Context<Self>) {
        if !self.ai_open {
            self.ai_open = true;
            self.ai_floating = true;
        } else {
            self.ai_floating = !self.ai_floating;
        }
        if self.ai_floating {
            let vp = window.viewport_size();
            self.ai_float_rect = self
                .ai_float_rect
                .resolve_clamped(f32::from(vp.width), f32::from(vp.height));
        }
        self.layout_version = self.layout_version.wrapping_add(1);
        self.persist_layout_settings();
        cx.notify();
    }

    fn on_toggle_ai_floating(
        &mut self,
        _: &ToggleAiFloating,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_ai_floating(window, cx);
    }

    fn reset_workspace_layout(&mut self, cx: &mut Context<Self>) {
        self.layout_tree = LayoutNode::default_workspace();
        self.ai_floating = false;
        self.ai_float_rect = FloatingRect::default();
        self.ai_float_dragging = false;
        self.float_overlay.update(cx, |ov, cx| ov.cancel(cx));
        self.dragging_pane = None;
        self.pane_drop_target = None;
        self.layout_version = self.layout_version.wrapping_add(1);
        self.persist_layout_settings();
        self.update_status = self.t("layout.reset_done").to_string();
        cx.notify();
    }

    fn on_reset_layout(&mut self, _: &ResetLayout, _window: &mut Window, cx: &mut Context<Self>) {
        self.reset_workspace_layout(cx);
    }

    fn apply_pane_drop(
        &mut self,
        src: PaneKind,
        dst: PaneKind,
        zone: DropZone,
        cx: &mut Context<Self>,
    ) {
        self.dragging_pane = None;
        self.pane_drop_target = None;
        if self.layout_tree.move_pane(src, dst, zone) {
            self.layout_version = self.layout_version.wrapping_add(1);
            self.persist_layout_settings();
        }
        cx.notify();
    }

    fn persist_layout_settings(&mut self) {
        self.app_settings.workspace_layout = Some(self.layout_tree.clone());
        self.app_settings.ai_floating = self.ai_floating;
        self.app_settings.ai_float_rect = self.ai_float_rect;
        let _ = self.app_settings.save();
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
        // Unified Esc priority: dropdown menu > active modal > locked hex > packet drawer
        if self.open_menu.take().is_some() {
            self.flow_ctx_pos = None;
            cx.notify();
        } else if self.ai_history_open || self.ai_model_picker_open {
            self.ai_history_open = false;
            self.ai_model_picker_open = false;
            cx.notify();
        } else if self.ai_prov_preset_menu_open {
            self.ai_prov_preset_menu_open = false;
            cx.notify();
        } else if self.mcp_client_dropdown_open {
            self.mcp_client_dropdown_open = false;
            cx.notify();
        } else if self.ai_prov_modal_open {
            self.ai_prov_modal_open = false;
            self.ai_prov_modal_status = None;
            cx.notify();
        } else if self.update_modal_open {
            self.update_modal_open = false;
            cx.notify();
        } else if self.sslkeylog_open {
            self.sslkeylog_open = false;
            cx.notify();
        } else if self.follow_stream_open {
            self.follow_stream_open = false;
            cx.notify();
        } else if self.expert_info_open {
            self.expert_info_open = false;
            cx.notify();
        } else if self.stats_open {
            self.stats_open = false;
            cx.notify();
        } else if self.tcp_trend_open {
            self.tcp_trend_open = false;
            cx.notify();
        } else if self.iface_picker_open {
            self.iface_picker_open = false;
            cx.notify();
        } else if self.settings_open {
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

    fn on_open_capture_file(
        &mut self,
        _: &OpenCaptureFile,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_capture_file_dialog(cx);
    }

    fn on_close_capture(&mut self, _: &CloseCapture, _window: &mut Window, cx: &mut Context<Self>) {
        self.close_capture(cx);
    }

    fn on_export_current_flow(
        &mut self,
        _: &ExportCurrentFlow,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(fid) = self.current_flow().map(|f| f.id) {
            self.export_flow_pcapng(fid, cx);
        }
    }

    fn on_export_filtered_flows(
        &mut self,
        _: &ExportFilteredFlows,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.export_filtered_pcapng(cx);
    }

    fn on_toggle_live_capture(
        &mut self,
        _: &ToggleLiveCapture,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.capture_running {
            self.stop_live_capture(cx);
        } else {
            self.capture_perm = check_capture_permission();
            self.capture_ifaces = load_capture_interfaces();
            self.iface_picker_open = true;
            cx.notify();
        }
    }

    fn on_open_interface_picker(
        &mut self,
        _: &OpenInterfacePicker,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.iface_picker_open = true;
        self.refresh_capture_probe(cx);
    }

    fn on_toggle_all_stages(
        &mut self,
        _: &ToggleAllStages,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_all_stages(cx);
    }

    fn on_cycle_time_mode(
        &mut self,
        _: &CycleTimeMode,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.time_mode = next_time_mode(self.time_mode);
        cx.notify();
    }

    fn on_open_follow_stream(
        &mut self,
        _: &OpenFollowStream,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.current_flow().is_some() {
            self.follow_stream_open = true;
            cx.notify();
        }
    }

    fn on_open_expert_info(
        &mut self,
        _: &OpenExpertInfo,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.expert_info_open = true;
        cx.notify();
    }

    fn on_open_stats(&mut self, _: &OpenStats, _window: &mut Window, cx: &mut Context<Self>) {
        self.stats_open = true;
        cx.notify();
    }

    fn on_open_tcp_trend(
        &mut self,
        _: &OpenTcpTrend,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.current_flow().is_some() {
            self.tcp_trend_open = true;
            cx.notify();
        }
    }

    fn on_open_tls_keylog(
        &mut self,
        _: &OpenTlsKeylog,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_sslkeylog_modal(None, window, cx);
    }

    fn on_open_mcp_settings(
        &mut self,
        _: &OpenMcpSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings_tab = "mcp";
        self.open_settings(window, cx);
    }

    fn on_open_shortcuts(
        &mut self,
        _: &OpenShortcuts,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings_tab = "shortcuts";
        self.open_settings(window, cx);
    }

    fn on_open_check_update(
        &mut self,
        _: &OpenCheckUpdate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.update_phase.has_actionable_update() {
            self.update_modal_open = true;
            cx.notify();
        } else {
            self.settings_tab = "update";
            self.open_settings(window, cx);
            if effective_feed_url(&self.app_settings.update_feed_url).is_some() {
                self.trigger_update_check(cx);
            }
        }
    }

    fn on_open_about(&mut self, _: &OpenAbout, window: &mut Window, cx: &mut Context<Self>) {
        self.settings_tab = "update";
        self.open_settings(window, cx);
    }

    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);

        let left_area = h_flex()
            .flex_1()
            .min_w_0()
            .gap(tokens::SPACE_2)
            .items_center()
            .child(brand_lockup(px(20.), px(15.), tokens::SPACE_1_5, dark));

        #[cfg(not(target_os = "macos"))]
        let left_area = left_area
            .child(
                div()
                    .w(px(1.))
                    .h(px(14.))
                    .mx(tokens::SPACE_1)
                    .bg(pal.border),
            )
            .child(self.app_menu_bar.clone());

        let update_pill = match &self.update_phase {
            UpdatePhase::Available(release) => Some((
                IconName::Download,
                self.t("update.btn_available").to_string(),
                self.update_modal_open,
                pal.primary,
                pal.primary_bg,
                pal.primary_bd,
                Some(release.clone()),
            )),
            UpdatePhase::Downloading { .. } => {
                let label = match self.update_phase.progress_ratio() {
                    Some(ratio) => format!("{}%", (ratio * 100.0).round() as u32),
                    None => self.t("update.btn_downloading").to_string(),
                };
                Some((
                    IconName::Download,
                    label,
                    true,
                    pal.primary,
                    pal.primary_bg,
                    pal.primary_bd,
                    None,
                ))
            }
            UpdatePhase::Downloaded { .. } => Some((
                IconName::RefreshCw,
                self.t("update.btn_restart").to_string(),
                true,
                pal.green,
                pal.green_bg,
                pal.green_bd,
                None,
            )),
            UpdatePhase::Error {
                release: Some(_), ..
            } => Some((
                IconName::Download,
                self.t("update.btn_retry").to_string(),
                self.update_modal_open,
                pal.amber,
                pal.amber_bg,
                pal.amber_bd,
                None,
            )),
            _ => None,
        };

        div().bg(pal.shell).child(
            TitleBar::new().child(left_area).child(
                h_flex()
                    .pr(tokens::SPACE_3)
                    .gap(tokens::SPACE_1)
                    .items_center()
                    .when_some(
                        update_pill,
                        |el, (icon, label, active, fg, bg, bd, start_dl)| {
                            el.child(
                                toolbar_pill_btn(
                                    "update-toggle",
                                    icon,
                                    label,
                                    active,
                                    fg,
                                    bg,
                                    bd,
                                    pal,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _window, cx| {
                                        this.update_modal_open = true;
                                        if let Some(release) = start_dl.clone() {
                                            this.start_update_download(release, cx);
                                        } else {
                                            cx.notify();
                                        }
                                    },
                                )),
                            )
                        },
                    )
                    .child(
                        toolbar_pill_btn(
                            "ai-toggle",
                            IconName::Sparkles,
                            "AI",
                            self.ai_open,
                            pal.violet,
                            pal.violet_bg,
                            pal.violet_bd,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, _window, cx| this.toggle_ai(cx))),
                    )
                    .child(
                        toolbar_icon_btn(
                            "tb-theme-toggle",
                            if dark { IconName::Sun } else { IconName::Moon },
                            false,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.toggle_theme(window, cx);
                        })),
                    )
                    .child(
                        toolbar_icon_btn(
                            "unified-menu-btn",
                            IconName::Settings,
                            self.settings_open,
                            pal,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_settings(window, cx);
                        })),
                    ),
            ),
        )
    }

    fn menu_item(
        &self,
        id: &'static str,
        label: &'static str,
        shortcut: Option<&'static str>,
        style: MenuItemStyle,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let shortcut_str = shortcut.map(|s| SharedString::from(platform_shortcut(s)));
        let disabled = style.disabled;

        menu_item_shell(
            SharedString::from(format!("menu-item-{id}")),
            SharedString::from(format!("menu-grp-{id}")),
            label,
            shortcut_str,
            mono,
            style,
            pal,
        )
        .when(!disabled, |el| {
            el.on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.open_menu = None;
                    this.flow_ctx_pos = None;
                    action(this, window, cx);
                    cx.notify();
                }),
            )
        })
    }

    fn menu_sep(&self, cx: &mut Context<Self>) -> impl IntoElement {
        menu_separator(ui_palette(cx.theme().mode.is_dark()))
    }

    fn render_follow_stream_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let mode = self.follow_stream_mode;
        let hex_mode = mode == "hex";
        let json_mode = mode == "json";

        let Some(flow) = self.current_flow() else {
            return div().id("follow-stream-empty");
        };

        let title = format!("Follow Stream · {} ↔ {}", flow.key.client, flow.key.server);
        let proto = flow.app_proto.label();
        let owned_deep;
        let deep = if let Some(cached) = self.current_flow_deep() {
            cached
        } else {
            let tls_dec = self.decrypt_flow_effective(flow);
            owned_deep = analyze_flow_deep(flow, tls_dec.as_ref());
            &owned_deep
        };
        let tx_count = deep.protocol_txs.len();
        let has_decrypted = deep.is_decrypted_stream;
        let _ = has_decrypted;

        const MAX_STREAM_CHUNKS: usize = 120;
        const MAX_STREAM_TEXT_CHARS: usize = 16_384;
        let mut chunks: Vec<(PacketId, u64, u64, Direction, usize, String)> = Vec::new();
        let mut total_bytes = 0usize;
        let mut copy_buf = String::new();
        let mut truncated = false;

        if json_mode {
            let mut all_tx_vals: Vec<serde_json::Value> = Vec::new();
            for tx in &deep.protocol_txs {
                all_tx_vals.push(tx.to_json_value());
            }
            copy_buf = serde_json::to_string_pretty(&all_tx_vals).unwrap_or_else(|_| "[]".into());
        } else {
            'outer: for st in &flow.stages {
                for pkt in &st.packets {
                    let text = if hex_mode {
                        let slice = &pkt.raw_bytes[..pkt.raw_bytes.len().min(256)];
                        if slice.is_empty() {
                            continue;
                        }
                        let mut h = format_raw_hex(slice);
                        if pkt.raw_bytes.len() > 256 {
                            h.push_str(&format!(
                                "\n… (截断显示前 256 / 共 {} B)",
                                pkt.raw_bytes.len()
                            ));
                        }
                        h
                    } else if let Some(plain_bytes) = deep.decrypted_by_packet.get(&pkt.id) {
                        format_decrypted_text(plain_bytes, MAX_STREAM_TEXT_CHARS)
                    } else if let Some(full_l7) = extract_full_l7_text(pkt, MAX_STREAM_TEXT_CHARS) {
                        full_l7
                    } else if let Some(ref preview) = pkt.payload_preview
                        && !preview.trim().is_empty()
                    {
                        preview.clone()
                    } else {
                        continue;
                    };

                    total_bytes += pkt.wire_len as usize;
                    let dir_tag = match pkt.direction {
                        Direction::Outbound => "C→S",
                        Direction::Inbound => "S→C",
                        Direction::Retransmission => "RET",
                        Direction::Error => "ERR",
                    };
                    if copy_buf.len() < 120_000 {
                        copy_buf.push_str(&format!(
                            "[{dir_tag} #{} +{} {}B]\n{}\n\n",
                            pkt.frame_no,
                            format_duration_ns(pkt.rel_ns),
                            pkt.wire_len,
                            text
                        ));
                    }
                    chunks.push((
                        pkt.id,
                        pkt.frame_no,
                        pkt.rel_ns,
                        pkt.direction,
                        pkt.wire_len as usize,
                        text,
                    ));
                    if chunks.len() >= MAX_STREAM_CHUNKS {
                        truncated = true;
                        break 'outer;
                    }
                }
            }
        }

        let is_encrypted_proto =
            matches!(flow.app_proto, AppProto::Https | AppProto::Tls) || Self::flow_is_tlcp(flow);
        let flow_id_for_key = flow.id;
        let tls_badge = deep
            .decrypted_cipher
            .map(|cipher| format!(" · 已解密 ({cipher})"))
            .unwrap_or_default();
        let tx_badge = if tx_count > 0 {
            let p_lbl = deep.detected_protocol.map(|p| p.label()).unwrap_or("协议");
            format!(" · {tx_count} 条 {p_lbl} 事务")
        } else {
            String::new()
        };
        let meta_text = if json_mode {
            format!("{proto}{tx_badge}{tls_badge}")
        } else {
            format!(
                "{proto} · {} 个载荷片段 · 约 {} B{}{}{}",
                chunks.len(),
                total_bytes,
                if truncated {
                    crate::i18n::tr("（已截取前 120 段）")
                } else {
                    ""
                },
                tx_badge,
                tls_badge
            )
        };

        let mut body = v_flex()
            .id("follow-stream-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_3()
            .gap_2();

        if json_mode {
            if deep.protocol_txs.is_empty() {
                body = body.child(
                    v_flex().py_8().items_center().gap_2().child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.muted)
                            .child(self.t("fs.no_tx")),
                    ),
                );
            } else {
                for (ti, tx) in deep.protocol_txs.iter().enumerate() {
                    let tx_json = tx.to_pretty_json();
                    let tx_json_copy = tx_json.clone();
                    let tx_curl = tx.curl.clone();
                    let dur_label = tx.duration_ns.map(format_duration_ns).unwrap_or_default();
                    let display_json = clip_string_chars(&tx_json, 24_000);
                    let fenced = format!("```json\n{display_json}\n```");
                    let (p_fg, p_bg, p_bd) = match tx.severity {
                        TxSeverity::Error => (pal.red, pal.red_bg, pal.red_bd),
                        TxSeverity::Warn => (pal.amber, pal.amber_bg, pal.amber_bd),
                        TxSeverity::Ok => (pal.blue, pal.blue_bg, pal.blue_bd),
                    };

                    body = body.child(
                        v_flex()
                            .w_full()
                            .rounded(tokens::RADIUS_MD)
                            .border_1()
                            .border_color(if tx.severity == TxSeverity::Error {
                                pal.red_bd
                            } else {
                                pal.border
                            })
                            .bg(pal.shell)
                            .overflow_hidden()
                            .child(
                                h_flex()
                                    .w_full()
                                    .px_3()
                                    .py(tokens::SPACE_1_5)
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .justify_between()
                                    .rounded_t(tokens::RADIUS_SM)
                                    .border_b_1()
                                    .border_color(pal.border)
                                    .bg(pal.surface)
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(tokens::SPACE_1_5)
                                            .items_center()
                                            .child(pill_badge(tx.kind.label(), p_fg, p_bg, p_bd))
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(SharedString::from(format!(
                                                        "{} {}",
                                                        tx.tag,
                                                        tx.title()
                                                    ))),
                                            )
                                            .when(!dur_label.is_empty(), |el| {
                                                el.child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .font_family(mono.clone())
                                                        .text_size(tokens::FONT_CAPTION)
                                                        .text_color(pal.muted)
                                                        .child(SharedString::from(dur_label)),
                                                )
                                            }),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .gap(tokens::SPACE_1)
                                            .items_center()
                                            .when_some(tx_curl, |el, curl| {
                                                el.child(
                                                    Clipboard::new(("fs-tx-curl", ti))
                                                        .value(SharedString::from(curl))
                                                        .label("cURL"),
                                                )
                                            })
                                            .child(
                                                Clipboard::new(("fs-tx-json", ti))
                                                    .value(SharedString::from(tx_json_copy))
                                                    .label(self.t("payload.copy_json")),
                                            ),
                                    ),
                            )
                            .child(
                                div().w_full().p(tokens::SPACE_2).child(
                                    TextView::markdown(
                                        ("fs-tx-md", ti),
                                        SharedString::from(fenced),
                                    )
                                    .selectable(true)
                                    .selection_format(SelectionFormat::Plain)
                                    .style(ai_markdown_style(dark))
                                    .w_full()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg),
                                ),
                            ),
                    );
                }
            }
        } else if chunks.is_empty() {
            body = body.child(
                v_flex()
                    .py_8()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.fg)
                            .child(crate::i18n::tr("当前会话没有可展示的应用层文本载荷")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr(
                                "可点击右上角「Hex」切换为原始十六进制报文流查看。",
                            )),
                    ),
            );
        } else {
            for (pid, frame_no, rel_ns, dir, wire_len, content) in chunks {
                let (tag, fg_c, bg_c, bd_c) = match dir {
                    Direction::Outbound => ("Client → Server", pal.blue, pal.blue_bg, pal.blue_bd),
                    Direction::Inbound => {
                        ("Server → Client", pal.green, pal.green_bg, pal.green_bd)
                    }
                    Direction::Retransmission => {
                        ("Retransmission", pal.amber, pal.amber_bg, pal.border_strong)
                    }
                    Direction::Error => ("Error / RST", pal.red, pal.red_bg, pal.red_bd),
                };
                body = body.child(
                    v_flex()
                        .id(("fs-chunk", pid.0))
                        .px_3()
                        .py_2()
                        .gap_1()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(bd_c)
                        .bg(bg_c)
                        .cursor_pointer()
                        .hover(|s| s.border_color(fg_c))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _window, cx| {
                                cx.stop_propagation();
                                this.select_packet(pid, cx);
                                if let Some(flow) = this.current_flow() {
                                    for st in &flow.stages {
                                        if let Some(pos) =
                                            st.packets.iter().position(|p| p.id == pid)
                                        {
                                            if pos >= this.timeflow_pkt_limit {
                                                this.timeflow_pkt_limit = pos + 50;
                                            }
                                            break;
                                        }
                                    }
                                }
                                this.follow_stream_open = false;
                                cx.notify();
                            }),
                        )
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(fg_c)
                                        .child(tag),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_COMPACT)
                                                .text_color(pal.muted)
                                                .child(SharedString::from(format!(
                                                    "#{frame_no} · +{} · {wire_len}B",
                                                    format_duration_ns(rel_ns)
                                                ))),
                                        )
                                        .child(
                                            div()
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(fg_c)
                                                .child(crate::i18n::tr("定位 ↗")),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(pal.fg)
                                .child(SharedString::from(content)),
                        ),
                );
            }
        }

        let dark = cx.theme().mode.is_dark();
        modal_overlay("follow-stream-backdrop", dark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.follow_stream_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("follow-stream-card", ModalTier::Wide, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .child(modal_title(title, pal))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .truncate()
                                            .child(SharedString::from(meta_text)),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(
                                        segmented_track(pal)
                                            .child(
                                                segmented_item(
                                                    "fs-mode-text",
                                                    self.t("fs.mode.text"),
                                                    mode == "text",
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.follow_stream_mode = "text";
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "fs-mode-json",
                                                    if tx_count > 0 {
                                                        format!(
                                                            "{} ({tx_count})",
                                                            self.t("fs.mode.json")
                                                        )
                                                    } else {
                                                        self.t("fs.mode.json").to_string()
                                                    },
                                                    mode == "json",
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.follow_stream_mode = "json";
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segmented_item(
                                                    "fs-mode-hex",
                                                    self.t("fs.mode.hex"),
                                                    mode == "hex",
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.follow_stream_mode = "hex";
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                    .child(
                                        Button::new("fs-copy-all")
                                            .outline()
                                            .small()
                                            .label(crate::i18n::tr("复制全部"))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                copy_text_to_clipboard(&copy_buf, cx);
                                                this.update_status =
                                                    crate::i18n::tr("已复制流内容到剪贴板")
                                                        .to_string();
                                                cx.notify();
                                            })),
                                    )
                                    .child(modal_close_btn("fs-close", pal).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _window, cx| {
                                            cx.stop_propagation();
                                            this.follow_stream_open = false;
                                            cx.notify();
                                        }),
                                    )),
                            ),
                    )
                    .when(is_encrypted_proto && !has_decrypted, |el| {
                        el.child(
                            h_flex()
                                .w_full()
                                .px_4()
                                .py(px(8.))
                                .gap_3()
                                .items_center()
                                .justify_between()
                                .bg(pal.amber_bg)
                                .border_b_1()
                                .border_color(pal.border)
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.amber)
                                        .child(crate::i18n::tr(
                                            "当前为加密流量（未导入密钥），握手 SNI 可见，应用数据为密文；导入密钥后即可查看解密明文。",
                                        )),
                                )
                                .child(
                                    Button::new("fs-import-key")
                                        .outline()
                                        .small()
                                        .label(crate::i18n::tr("导入密钥…"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.follow_stream_open = false;
                                            this.open_sslkeylog_modal(Some(flow_id_for_key), window, cx);
                                        })),
                                ),
                        )
                    })
                    .child(body),
            )
    }

    fn render_menu_overlay(
        &self,
        _menu_id: &'static str,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let cur_flow_id = self.current_flow().map(|f| f.id);
        let cur_host = self.current_flow().map(|f| f.service_name.clone());
        let host_only = cur_host.clone();
        let host_hide = cur_host;
        let is_pinned = cur_flow_id.is_some_and(|fid| self.pinned_flows.contains(&fid));
        let is_tlcp = self.current_flow().is_some_and(Self::flow_is_tlcp);
        let has_flow_key = cur_flow_id.is_some_and(|fid| self.flow_sslkeylogs.contains_key(&fid));

        let anchor = self.flow_ctx_pos.unwrap_or(point(px(180.), px(120.)));
        let est_w = px(256.);
        let est_h = estimate_menu_height(13, 5);
        let placement =
            compute_context_menu_placement(anchor, window.viewport_size(), est_w, est_h);

        let icon_style = |icon: IconName| MenuItemStyle {
            icon: Some(icon),
            reserve_icon_gutter: true,
            ..MenuItemStyle::default()
        };

        let panel = menu_panel(pal, px(228.))
            .absolute()
            .left(placement.left)
            .when_some(placement.top, |el, y| el.top(y))
            .when_some(placement.bottom, |el, y| el.bottom(y))
            .child(self.menu_item(
                "fm-follow-stream",
                self.t("flow_menu.follow_stream"),
                None,
                icon_style(IconName::Activity),
                |this, _, _| {
                    this.follow_stream_open = true;
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-copy-flow-id",
                self.t("flow_menu.copy_flow_id"),
                None,
                icon_style(IconName::Hash),
                move |this, _, cx| {
                    if let Some(fid) = cur_flow_id {
                        let id_text = format!("#{}", fid.0);
                        copy_text_to_clipboard(&id_text, cx);
                        this.update_status = crate::tr_fmt!(
                            "已复制流 ID：{id_text}（可直接粘贴到 AI 提问）",
                            "Copied Flow ID: {id_text} (paste in AI chat)"
                        );
                        cx.notify();
                    }
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-attach-ai",
                self.t("flow_menu.attach_ai"),
                None,
                icon_style(IconName::Sparkles),
                move |this, window, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.attach_ai_item(AiAttachment::Flow(fid), cx);
                        let handle = this.ai_prompt_input.read(cx).focus_handle(cx);
                        handle.focus(window, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-tcp-trend",
                self.t("menu.tools.tcp_trend"),
                None,
                icon_style(IconName::TrendingUp),
                |this, _, _| {
                    this.tcp_trend_open = true;
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-flow-sslkeylog",
                match (is_tlcp, has_flow_key) {
                    (true, true) => self.t("menu.tools.tlcp_key_loaded"),
                    (true, false) => self.t("menu.tools.tlcp_key"),
                    (false, true) => self.t("menu.tools.tls_key_loaded"),
                    (false, false) => self.t("menu.tools.tls_key"),
                },
                None,
                MenuItemStyle {
                    icon: Some(IconName::KeyRound),
                    checked: has_flow_key,
                    reserve_icon_gutter: true,
                    ..MenuItemStyle::default()
                },
                move |this, window, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.open_sslkeylog_modal(Some(fid), window, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_sep(cx))
            .child(self.menu_item(
                "fm-pin-flow",
                crate::i18n::tr("置顶 / 取消置顶当前会话"),
                Some("P"),
                MenuItemStyle {
                    icon: Some(IconName::Pin),
                    checked: is_pinned,
                    reserve_icon_gutter: true,
                    ..MenuItemStyle::default()
                },
                move |this, _, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.toggle_pin(fid, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_sep(cx))
            .child(self.menu_item(
                "fm-only-host",
                self.t("flow_menu.only_host"),
                None,
                icon_style(IconName::Funnel),
                move |this, _, _| {
                    if let Some(ref h) = host_only {
                        this.filter.only_hosts.insert(h.clone());
                        this.reconcile_selection();
                    }
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-hide-host",
                self.t("flow_menu.hide_host"),
                None,
                icon_style(IconName::EyeOff),
                move |this, _, _| {
                    if let Some(ref h) = host_hide {
                        this.filter.excluded_hosts.insert(h.clone());
                        this.reconcile_selection();
                    }
                },
                cx,
            ))
            .child(self.menu_sep(cx))
            .child(self.menu_item(
                "fm-copy-payload",
                self.t("flow_menu.copy_payload"),
                None,
                icon_style(IconName::Copy),
                move |this, _, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.copy_flow_payload_text(fid, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-copy-hex",
                self.t("flow_menu.copy_hex"),
                None,
                icon_style(IconName::Binary),
                move |this, _, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.copy_flow_hex_stream(fid, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_sep(cx))
            .child(self.menu_item(
                "fm-export",
                self.t("flow_menu.export_flow"),
                Some("⇧⌘E"),
                icon_style(IconName::Download),
                move |this, _, cx| {
                    if let Some(fid) = cur_flow_id {
                        this.export_flow_pcapng(fid, cx);
                    }
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-export-filtered",
                self.t("flow_menu.export_filtered"),
                None,
                icon_style(IconName::Download),
                |this, _, cx| {
                    this.export_filtered_pcapng(cx);
                },
                cx,
            ))
            .child(self.menu_item(
                "fm-toggle-stages",
                crate::i18n::tr("折叠 / 展开全部阶段"),
                None,
                icon_style(IconName::ChevronsUpDown),
                |this, _, cx| this.toggle_all_stages(cx),
                cx,
            ));

        div()
            .id("menu-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    cx.stop_propagation();
                    this.close_menu(cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _window, cx| {
                    cx.stop_propagation();
                    this.close_menu(cx);
                }),
            )
            .child(panel)
    }

    fn render_view_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let theme_pref = self.app_settings.theme;
        let pal = ui_palette(dark);
        let dark_pal = ui_palette(true);
        let light_pal = ui_palette(false);

        v_flex()
            .gap_4()
            .child(
                v_flex().gap(px(3.)).child(
                    div()
                        .text_size(tokens::FONT_SUBHEAD)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.fg)
                        .child(self.t("view.theme.heading")),
                ),
            )
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("view.theme.heading")),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .max_w(px(560.))
                            .child(
                                v_flex()
                                    .id("view-theme-system")
                                    .flex_1()
                                    .p_3()
                                    .gap_2()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_2()
                                    .border_color(if theme_pref == ThemePreference::System {
                                        pal.primary
                                    } else {
                                        pal.border
                                    })
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_theme_preference(
                                            ThemePreference::System,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(
                                        h_flex()
                                            .h(px(72.))
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(pal.border)
                                            .overflow_hidden()
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(4.))
                                                    .rounded_l(tokens::RADIUS_SM)
                                                    .bg(dark_pal.workspace)
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(28.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.brand),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.surface),
                                                    ),
                                            )
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(4.))
                                                    .rounded_r(tokens::RADIUS_SM)
                                                    .bg(light_pal.workspace)
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(28.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.brand),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.shell),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(self.t("view.theme.system")),
                                            )
                                            .when(theme_pref == ThemePreference::System, |el| {
                                                el.child(
                                                    div()
                                                        .text_size(tokens::FONT_COMPACT)
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(pal.primary)
                                                        .child(self.t("common.current_badge")),
                                                )
                                            }),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .id("view-theme-dark")
                                    .flex_1()
                                    .p_3()
                                    .gap_2()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_2()
                                    .border_color(if theme_pref == ThemePreference::Dark {
                                        pal.primary
                                    } else {
                                        pal.border
                                    })
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_theme_preference(
                                            ThemePreference::Dark,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(
                                        h_flex()
                                            .h(px(72.))
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(dark_pal.border)
                                            .overflow_hidden()
                                            .child(
                                                v_flex()
                                                    .w(px(40.))
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(4.))
                                                    .rounded_l(tokens::RADIUS_SM)
                                                    .bg(dark_pal.shell)
                                                    .border_r_1()
                                                    .border_color(dark_pal.border)
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(20.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.brand),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.surface_selected),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.surface),
                                                    ),
                                            )
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(5.))
                                                    .rounded_r(tokens::RADIUS_SM)
                                                    .bg(dark_pal.workspace)
                                                    .child(
                                                        div()
                                                            .h(px(8.))
                                                            .w(px(72.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.surface),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.surface),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(88.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(dark_pal.violet_bg),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(self.t("view.theme.dark")),
                                            )
                                            .when(theme_pref == ThemePreference::Dark, |el| {
                                                el.child(
                                                    div()
                                                        .text_size(tokens::FONT_COMPACT)
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(pal.primary)
                                                        .child(self.t("common.current_badge")),
                                                )
                                            }),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .id("view-theme-light")
                                    .flex_1()
                                    .p_3()
                                    .gap_2()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_2()
                                    .border_color(if theme_pref == ThemePreference::Light {
                                        pal.primary
                                    } else {
                                        pal.border
                                    })
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_theme_preference(
                                            ThemePreference::Light,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(
                                        h_flex()
                                            .h(px(72.))
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(light_pal.border)
                                            .overflow_hidden()
                                            .child(
                                                v_flex()
                                                    .w(px(40.))
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(4.))
                                                    .rounded_l(tokens::RADIUS_SM)
                                                    .bg(light_pal.shell)
                                                    .border_r_1()
                                                    .border_color(light_pal.border)
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(20.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.brand),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.surface_selected),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(5.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.surface),
                                                    ),
                                            )
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .h_full()
                                                    .p(px(6.))
                                                    .gap(px(5.))
                                                    .rounded_r(tokens::RADIUS_SM)
                                                    .bg(light_pal.workspace)
                                                    .child(
                                                        div()
                                                            .h(px(8.))
                                                            .w(px(72.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.border),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w_full()
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.shell),
                                                    )
                                                    .child(
                                                        div()
                                                            .h(px(6.))
                                                            .w(px(88.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .bg(light_pal.violet_bg),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(self.t("view.theme.light")),
                                            )
                                            .when(theme_pref == ThemePreference::Light, |el| {
                                                el.child(
                                                    div()
                                                        .text_size(tokens::FONT_COMPACT)
                                                        .font_weight(FontWeight::BOLD)
                                                        .text_color(pal.primary)
                                                        .child(self.t("common.current_badge")),
                                                )
                                            }),
                                    ),
                            ),
                    ),
            )
            .child(
                v_flex()
                    .max_w(px(560.))
                    .gap_2()
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr("抓包视图与样本操作")),
                    )
                    .child(
                        h_flex()
                            .p(px(12.))
                            .justify_between()
                            .items_center()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.surface)
                            .child(
                                v_flex()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("时间轴显示格式")),
                                    )
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.muted)
                                            .child(SharedString::from(format!(
                                                "当前：{}",
                                                time_mode_label(self.time_mode)
                                            ))),
                                    ),
                            )
                            .child(
                                Button::new("view-cycle-time")
                                    .outline()
                                    .small()
                                    .label(crate::i18n::tr("切换 (+ms / Δms / 时钟)"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.time_mode = next_time_mode(this.time_mode);
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        h_flex()
                            .p(px(12.))
                            .justify_between()
                            .items_center()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.surface)
                            .child(
                                v_flex()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("演示样本与本地文件")),
                                    )
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.muted)
                                            .child(SharedString::from(self.source_label.clone())),
                                    ),
                            )
                            .child(
                                h_flex().gap_2().child(
                                    Button::new("view-clear-filters")
                                        .ghost()
                                        .small()
                                        .label(crate::i18n::tr("清除筛选"))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.filter.clear_all();
                                            this.reconcile_selection();
                                            cx.notify();
                                        })),
                                ),
                            ),
                    ),
            )
    }

    fn render_mcp_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let http_running = self
            .mcp_http_handle
            .as_ref()
            .is_some_and(|h| h.is_running());
        let effective_port = self
            .mcp_http_handle
            .as_ref()
            .map(|h| h.bound_addr().port())
            .unwrap_or_else(|| {
                self.parse_mcp_http_port(cx)
                    .unwrap_or(self.mcp_local_settings.http_port)
            });
        let http_url = format!("http://127.0.0.1:{effective_port}/mcp");
        let stdio_enabled = self.mcp_local_settings.stdio_enabled;
        let stdio_allow_capture = self.mcp_local_settings.stdio_allow_capture;
        let redact_secrets = self.mcp_local_settings.redact_secrets;
        let install_mode = self.mcp_install_mode;
        let selected_client = self.mcp_selected_client;

        let selected_status = selected_client
            .and_then(|kind| self.mcp_clients.iter().find(|s| s.kind == kind).cloned());
        let selected_any_installed = selected_status
            .as_ref()
            .is_some_and(|s| s.stdio_installed || s.http_installed);

        let preview_opts = self.current_mcp_install_options(cx, install_mode);
        let (preview_fmt, preview_body) =
            render_client_config_preview(selected_client, &preview_opts);
        let preview_body_copy = preview_body.clone();
        let script_cmd = match install_mode {
            McpTransportMode::Stdio => "./scripts/install-mcp.sh --stdio",
            McpTransportMode::Http => "./scripts/install-mcp.sh --http",
            McpTransportMode::Both => "./scripts/install-mcp.sh --both",
        };

        let make_switch = |id: &'static str, checked: bool| {
            h_flex()
                .id(id)
                .w(px(36.))
                .h(px(20.))
                .p(px(2.))
                .rounded_full()
                .flex_shrink_0()
                .items_center()
                .cursor_pointer()
                .bg(if checked {
                    pal.green
                } else {
                    pal.border_strong
                })
                .when(checked, |el| el.justify_end())
                .when(!checked, |el| el.justify_start())
                .child(
                    div()
                        .w(px(16.))
                        .h(px(16.))
                        .rounded_full()
                        .bg(pal.primary_fg),
                )
        };

        let seg_btn = |id: &'static str, label: &'static str, active: bool| {
            div()
                .id(id)
                .px(tokens::SPACE_2)
                .py(px(4.))
                .rounded(tokens::RADIUS_MD)
                .cursor_pointer()
                .bg(if active {
                    pal.elevated
                } else {
                    pal.transparent
                })
                .text_size(tokens::FONT_CAPTION)
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(if active { pal.fg } else { pal.muted })
                .child(label)
        };

        let selected_client_label = selected_client
            .map(|k| k.display_name().to_string())
            .unwrap_or_else(|| crate::i18n::tr("通用 JSON").to_string());

        let mut client_menu = v_flex()
            .p(tokens::MENU_PADDING)
            .gap(px(2.))
            .rounded(tokens::RADIUS_POPOVER)
            .border_1()
            .border_color(pal.border_strong)
            .bg(pal.elevated)
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            });

        let detected_clients: Vec<&McpClientStatus> =
            self.mcp_clients.iter().filter(|s| s.detected).collect();
        let other_clients: Vec<&McpClientStatus> =
            self.mcp_clients.iter().filter(|s| !s.detected).collect();

        let render_client_option = |st: &McpClientStatus| {
            let kind = st.kind;
            let active = selected_client == Some(kind);
            let installed = st.stdio_installed || st.http_installed;
            let detected = st.detected;
            let badge = match (st.stdio_installed, st.http_installed) {
                (true, true) => Some("stdio + http"),
                (true, false) => Some("stdio"),
                (false, true) => Some("http"),
                (false, false) => None,
            };
            let g: SharedString = SharedString::from(format!("mcp-pick-grp-{}", kind.id()));
            let normal_dot = if active {
                pal.primary_fg
            } else if installed {
                pal.green
            } else if detected {
                pal.primary
            } else {
                pal.muted.opacity(0.4)
            };
            let normal_fg = if active { pal.primary_fg } else { pal.fg };
            let normal_badge = if active { pal.primary_fg } else { pal.green };

            h_flex()
                .id(SharedString::from(format!("mcp-pick-{}", kind.id())))
                .group(g.clone())
                .h(tokens::MENU_ITEM_H)
                .px(tokens::MENU_ITEM_PX)
                .justify_between()
                .items_center()
                .rounded(tokens::RADIUS_MD)
                .cursor_pointer()
                .bg(if active { pal.primary } else { pal.transparent })
                .hover(move |s| s.bg(pal.primary))
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.mcp_selected_client = Some(kind);
                    this.mcp_client_dropdown_open = false;
                    cx.notify();
                }))
                .child(
                    h_flex()
                        .items_center()
                        .gap(tokens::SPACE_2)
                        .child(
                            div()
                                .w(px(6.))
                                .h(px(6.))
                                .rounded_full()
                                .bg(normal_dot)
                                .group_hover(g.clone(), move |s| s.bg(pal.primary_fg)),
                        )
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(normal_fg)
                                .group_hover(g.clone(), move |s| s.text_color(pal.primary_fg))
                                .child(kind.display_name()),
                        ),
                )
                .when_some(badge, move |el, b| {
                    let g_b = g.clone();
                    el.child(
                        div()
                            .text_size(tokens::FONT_MICRO)
                            .text_color(normal_badge)
                            .group_hover(g_b, move |s| s.text_color(pal.primary_fg))
                            .child(b),
                    )
                })
        };

        if !detected_clients.is_empty() {
            client_menu = client_menu.child(
                div()
                    .px(tokens::MENU_ITEM_PX)
                    .py(px(3.))
                    .text_size(tokens::FONT_MICRO)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(pal.muted)
                    .child(crate::i18n::tr("本机已检测到")),
            );
            for st in detected_clients {
                client_menu = client_menu.child(render_client_option(st));
            }
            client_menu = client_menu.child(div().my(px(2.)).h(px(1.)).w_full().bg(pal.border));
        }

        client_menu = client_menu.child(
            div()
                .px(tokens::MENU_ITEM_PX)
                .py(px(3.))
                .text_size(tokens::FONT_MICRO)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.muted)
                .child(crate::i18n::tr("其他客户端")),
        );
        for st in other_clients {
            client_menu = client_menu.child(render_client_option(st));
        }

        let generic_active = selected_client.is_none();
        let generic_grp: SharedString = "mcp-pick-grp-generic".into();
        client_menu = client_menu.child(
            h_flex()
                .id("mcp-pick-generic")
                .group(generic_grp.clone())
                .h(tokens::MENU_ITEM_H)
                .px(tokens::MENU_ITEM_PX)
                .items_center()
                .gap(tokens::SPACE_2)
                .rounded(tokens::RADIUS_MD)
                .cursor_pointer()
                .bg(if generic_active {
                    pal.primary
                } else {
                    pal.transparent
                })
                .hover(move |s| s.bg(pal.primary))
                .on_click(cx.listener(|this, _, _window, cx| {
                    this.mcp_selected_client = None;
                    this.mcp_client_dropdown_open = false;
                    cx.notify();
                }))
                .child(
                    div()
                        .w(px(6.))
                        .h(px(6.))
                        .rounded_full()
                        .bg(if generic_active {
                            pal.primary_fg
                        } else {
                            pal.muted.opacity(0.4)
                        })
                        .group_hover(generic_grp.clone(), move |s| s.bg(pal.primary_fg)),
                )
                .child(
                    div()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(if generic_active {
                            pal.primary_fg
                        } else {
                            pal.fg
                        })
                        .group_hover(generic_grp, move |s| s.text_color(pal.primary_fg))
                        .child(crate::i18n::tr("通用 JSON")),
                ),
        );

        let http_url_copy = http_url.clone();

        v_flex()
            .gap(tokens::SPACE_4)
            .max_w(px(660.))
            // Header
            .child(
                div()
                    .text_size(tokens::FONT_TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(pal.fg)
                    .child("MCP"),
            )
            // Section 1: Two clean macOS Switches (HTTP + stdio)
            .child(
                v_flex()
                    .rounded(tokens::RADIUS_LG)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.surface)
                    // Row 1: HTTP MCP Switch
                    .child(
                        v_flex()
                            .p(tokens::SPACE_3)
                            .gap(tokens::SPACE_2)
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_3)
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(px(2.))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(crate::i18n::tr("启用 HTTP MCP 服务")),
                                            )
                                            .child(
                                                h_flex()
                                                    .items_center()
                                                    .gap(tokens::SPACE_2)
                                                    .child(
                                                        div()
                                                            .id("mcp-http-url-inline")
                                                            .font_family(mono.clone())
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .text_color(if http_running {
                                                                pal.green
                                                            } else {
                                                                pal.muted
                                                            })
                                                            .cursor_pointer()
                                                            .on_click(cx.listener(
                                                                move |this, _, _window, cx| {
                                                                    copy_text_to_clipboard(
                                                                        &http_url_copy,
                                                                        cx,
                                                                    );
                                                                    this.mcp_status_msg = Some((
                                                                        true,
                                                                        crate::i18n::tr(
                                                                            "已复制本地回环 HTTP MCP 地址",
                                                                        )
                                                                        .to_string(),
                                                                    ));
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(SharedString::from(
                                                                if http_running {
                                                                    crate::tr_fmt!(
                                                                        "运行中 · {http_url}",
                                                                        "Running · {http_url}"
                                                                    )
                                                                } else {
                                                                    http_url.clone()
                                                                },
                                                            )),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(tokens::SPACE_2)
                                            .child(
                                                Button::new("mcp-http-adv-toggle")
                                                    .ghost()
                                                    .small()
                                                    .icon(IconName::Settings)
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            this.mcp_http_advanced_open =
                                                                !this.mcp_http_advanced_open;
                                                            cx.notify();
                                                        },
                                                    )),
                                            )
                                            .child(make_switch("mcp-http-switch", http_running).on_click(
                                                cx.listener(|this, _, _window, cx| {
                                                    this.toggle_mcp_http(cx);
                                                }),
                                            )),
                                    ),
                            )
                            .when(self.mcp_http_advanced_open, |el| {
                                el.child(
                                    h_flex()
                                        .pt(tokens::SPACE_2)
                                        .border_t_1()
                                        .border_color(pal.border)
                                        .items_end()
                                        .gap(tokens::SPACE_2)
                                        .child(
                                            v_flex()
                                                .w(px(110.))
                                                .gap(px(4.))
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_CAPTION)
                                                        .text_color(pal.muted)
                                                        .child(crate::i18n::tr("127.0.0.1 端口")),
                                                )
                                                .child(wf_input(&self.mcp_http_port_input)),
                                        )
                                        .child(
                                            v_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .gap(px(4.))
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_CAPTION)
                                                        .text_color(pal.muted)
                                                        .child(crate::i18n::tr("Bearer Token")),
                                                )
                                                .child(wf_input(&self.mcp_http_token_input)),
                                        )
                                        .when(http_running, |b| {
                                            b.child(
                                                Button::new("mcp-apply-http")
                                                    .outline()
                                                    .small()
                                                    .label(crate::i18n::tr("应用"))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.start_mcp_http_server(cx);
                                                    })),
                                            )
                                        })
                                        .child(
                                            Button::new("mcp-gen-token")
                                                .outline()
                                                .small()
                                                .label(crate::i18n::tr("生成"))
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    let tok = generate_random_token();
                                                    this.mcp_http_token_input.update(
                                                        cx,
                                                        |inp, cx| {
                                                            inp.set_value(tok.clone(), window, cx);
                                                        },
                                                    );
                                                    this.mcp_local_settings.http_token = tok;
                                                    let _ =
                                                        save_mcp_settings(&this.mcp_local_settings);
                                                    if this.mcp_http_handle.is_some() {
                                                        this.start_mcp_http_server(cx);
                                                    } else {
                                                        cx.notify();
                                                    }
                                                })),
                                        )
                                        .child(
                                            Button::new("mcp-clear-token")
                                                .ghost()
                                                .small()
                                                .label(crate::i18n::tr("清空"))
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.mcp_http_token_input.update(
                                                        cx,
                                                        |inp, cx| {
                                                            inp.set_value("", window, cx);
                                                        },
                                                    );
                                                    this.mcp_local_settings.http_token.clear();
                                                    let _ =
                                                        save_mcp_settings(&this.mcp_local_settings);
                                                    if this.mcp_http_handle.is_some() {
                                                        this.start_mcp_http_server(cx);
                                                    } else {
                                                        cx.notify();
                                                    }
                                                })),
                                        ),
                                )
                            }),
                    )
                    // Row 2: stdio MCP Switch
                    .child(
                        h_flex()
                            .p(tokens::SPACE_3)
                            .border_t_1()
                            .border_color(pal.border)
                            .justify_between()
                            .items_center()
                            .gap(tokens::SPACE_3)
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_BODY)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("启用 stdio MCP 服务")),
                                    )
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .child(crate::i18n::tr(
                                                "无需打开客户端，按需拉起分析抓包文件或无头抓包",
                                            )),
                                    ),
                            )
                            .child(make_switch("mcp-stdio-switch", stdio_enabled).on_click(
                                cx.listener(|this, _, _window, cx| {
                                    this.toggle_mcp_stdio(cx);
                                }),
                            )),
                    ),
            )
            // Section 2: Connect Clients (Motty-inspired focused card)
            .child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr("接入客户端")),
                    )
                    .child(
                        v_flex()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.surface)
                            // Mode segmented row
                            .child(
                                h_flex()
                                    .p(tokens::SPACE_3)
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_2)
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("接入方式")),
                                    )
                                    .child(
                                        h_flex()
                                            .p(tokens::SPACE_0_5)
                                            .gap(px(2.))
                                            .rounded(tokens::RADIUS_LG)
                                            .border_1()
                                            .border_color(pal.border)
                                            .bg(pal.workspace)
                                            .child(
                                                seg_btn(
                                                    "mcp-mode-http",
                                                    crate::i18n::tr("Wirefin 会话 (HTTP)"),
                                                    install_mode == McpTransportMode::Http,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.mcp_install_mode = McpTransportMode::Http;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                seg_btn(
                                                    "mcp-mode-stdio",
                                                    crate::i18n::tr("无需打开 Wirefin (stdio)"),
                                                    install_mode == McpTransportMode::Stdio,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.mcp_install_mode = McpTransportMode::Stdio;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                seg_btn(
                                                    "mcp-mode-both",
                                                    crate::i18n::tr("双模式"),
                                                    install_mode == McpTransportMode::Both,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.mcp_install_mode = McpTransportMode::Both;
                                                    cx.notify();
                                                })),
                                            ),
                                    ),
                            )
                            // Custom command path row (when stdio or both)
                            .when(
                                matches!(
                                    install_mode,
                                    McpTransportMode::Stdio | McpTransportMode::Both
                                ),
                                |el| {
                                    el.child(
                                        h_flex()
                                            .p(tokens::SPACE_3)
                                            .border_t_1()
                                            .border_color(pal.border)
                                            .justify_between()
                                            .items_center()
                                            .gap(tokens::SPACE_3)
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.fg)
                                                    .child(crate::i18n::tr("命令路径")),
                                            )
                                            .child(
                                                div()
                                                    .w(px(280.))
                                                    .child(wf_input(&self.mcp_cli_path_input)),
                                            ),
                                    )
                                },
                            )
                            // Client picker + live formatted code box
                            .child(
                                v_flex()
                                    .p(tokens::SPACE_3)
                                    .border_t_1()
                                    .border_color(pal.border)
                                    .gap(tokens::SPACE_2)
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.fg)
                                                    .child(crate::i18n::tr("客户端配置")),
                                            )
                                            .child(
                                                h_flex()
                                                    .items_center()
                                                    .gap(tokens::SPACE_1)
                                                    .child(
                                                        Button::new("mcp-copy-script")
                                                            .ghost()
                                                            .small()
                                                            .label(crate::i18n::tr("复制安装脚本"))
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    copy_text_to_clipboard(
                                                                        script_cmd,
                                                                        cx,
                                                                    );
                                                                    this.mcp_status_msg = Some((
                                                                        true,
                                                                        crate::tr_fmt!(
                                                                            "已复制：{script_cmd}",
                                                                            "Copied: {script_cmd}"
                                                                        ),
                                                                    ));
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    )
                                                    .child(
                                                        Button::new("mcp-refresh-clients")
                                                            .ghost()
                                                            .small()
                                                            .icon(IconName::RefreshCw)
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    this.refresh_mcp_clients(cx);
                                                                },
                                                            )),
                                                    ),
                                            ),
                                    )
                                    // Dropdown trigger
                                    .child(
                                        h_flex()
                                            .id("mcp-client-dropdown-btn")
                                            .h(tokens::CONTROL_H_MD)
                                            .px(tokens::SPACE_3)
                                            .justify_between()
                                            .items_center()
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(if self.mcp_client_dropdown_open {
                                                pal.primary
                                            } else {
                                                pal.border
                                            })
                                            .bg(pal.workspace)
                                            .cursor_pointer()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.mcp_client_dropdown_open =
                                                    !this.mcp_client_dropdown_open;
                                                cx.notify();
                                            }))
                                            .child(
                                                h_flex()
                                                    .items_center()
                                                    .gap(tokens::SPACE_2)
                                                    .child(
                                                        div()
                                                            .w(px(7.))
                                                            .h(px(7.))
                                                            .rounded_full()
                                                            .bg(if selected_any_installed {
                                                                pal.green
                                                            } else if selected_status
                                                                .as_ref()
                                                                .is_some_and(|s| s.detected)
                                                            {
                                                                pal.primary
                                                            } else {
                                                                pal.muted.opacity(0.4)
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_COMPACT)
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(pal.fg)
                                                            .child(SharedString::from(
                                                                selected_client_label,
                                                            )),
                                                    )
                                                    .when_some(selected_status.as_ref(), |el, st| {
                                                        el.when(
                                                            st.stdio_installed || st.http_installed,
                                                            |el| {
                                                                let tag = match (
                                                                    st.stdio_installed,
                                                                    st.http_installed,
                                                                ) {
                                                                    (true, true) => "stdio + http",
                                                                    (true, false) => "stdio",
                                                                    _ => "http",
                                                                };
                                                                el.child(
                                                                    div()
                                                                        .px(tokens::SPACE_1)
                                                                        .py(px(1.))
                                                                        .rounded(tokens::RADIUS_SM)
                                                                        .bg(pal.green_bg)
                                                                        .text_size(
                                                                            tokens::FONT_MICRO,
                                                                        )
                                                                        .text_color(pal.green)
                                                                        .child(tag),
                                                                )
                                                            },
                                                        )
                                                    }),
                                            )
                                            .child(wf_icon_colored(
                                                IconName::ChevronDown,
                                                tokens::ICON_XS,
                                                pal.muted,
                                            )),
                                    )
                                    .when(self.mcp_client_dropdown_open, |el| el.child(client_menu))
                                    // Live code preview box
                                    .child(
                                        v_flex()
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(pal.border)
                                            .bg(pal.workspace)
                                            .child(
                                                h_flex()
                                                    .px(tokens::SPACE_3)
                                                    .py(tokens::SPACE_2)
                                                    .justify_between()
                                                    .items_center()
                                                    .border_b_1()
                                                    .border_color(pal.border)
                                                    .child(
                                                        div()
                                                            .font_family(mono.clone())
                                                            .text_size(tokens::FONT_MICRO)
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.muted)
                                                            .child(preview_fmt),
                                                    )
                                                    .child(
                                                        h_flex()
                                                            .items_center()
                                                            .gap(tokens::SPACE_1)
                                                            .child(
                                                                Button::new("mcp-copy-preview")
                                                                    .outline()
                                                                    .small()
                                                                    .label(crate::i18n::tr(
                                                                        "复制配置",
                                                                    ))
                                                                    .on_click(cx.listener(
                                                                        move |this, _, _, cx| {
                                                                            this.persist_mcp_custom_cli_path(cx);
                                                                            copy_text_to_clipboard(&preview_body_copy, cx);
                                                                            this.mcp_status_msg = Some((
                                                                                true,
                                                                                crate::i18n::tr("已复制客户端配置").to_string(),
                                                                            ));
                                                                            cx.notify();
                                                                        },
                                                                    )),
                                                            )
                                                            .when_some(
                                                                selected_client,
                                                                |el, kind| {
                                                                    el.child(
                                                                        Button::new(
                                                                            "mcp-write-selected",
                                                                        )
                                                                        .primary()
                                                                        .small()
                                                                        .label(
                                                                            if selected_any_installed
                                                                            {
                                                                                crate::i18n::tr(
                                                                                    "更新写入",
                                                                                )
                                                                            } else {
                                                                                crate::i18n::tr(
                                                                                    "一键写入",
                                                                                )
                                                                            },
                                                                        )
                                                                        .on_click(cx.listener(
                                                                            move |this, _, _, cx| {
                                                                                this.persist_mcp_custom_cli_path(cx);
                                                                                let opts = this
                                                                                    .current_mcp_install_options(
                                                                                        cx,
                                                                                        this.mcp_install_mode,
                                                                                    );
                                                                                match install_mcp_for_client(kind, &opts) {
                                                                                    Ok(path) => {
                                                                                        this.mcp_clients = detect_mcp_clients();
                                                                                        this.mcp_status_msg = Some((
                                                                                            true,
                                                                                            crate::tr_fmt!(
                                                                                                "已写入 {}：{}",
                                                                                                "Installed for {}: {}",
                                                                                                kind.display_name(),
                                                                                                path.display()
                                                                                            ),
                                                                                        ));
                                                                                    }
                                                                                    Err(err) => {
                                                                                        this.mcp_status_msg = Some((
                                                                                            false,
                                                                                            crate::tr_fmt!(
                                                                                                "写入失败：{err}",
                                                                                                "Install failed: {err}"
                                                                                            ),
                                                                                        ));
                                                                                    }
                                                                                }
                                                                                cx.notify();
                                                                            },
                                                                        )),
                                                                    )
                                                                    .when(
                                                                        selected_any_installed,
                                                                        |el| {
                                                                            el.child(
                                                                                Button::new(
                                                                                    "mcp-remove-selected",
                                                                                )
                                                                                .ghost()
                                                                                .small()
                                                                                .label(
                                                                                    crate::i18n::tr(
                                                                                        "卸载",
                                                                                    ),
                                                                                )
                                                                                .on_click(cx.listener(
                                                                                    move |this, _, _, cx| {
                                                                                        match uninstall_mcp_for_client(
                                                                                            kind,
                                                                                            McpTransportMode::Both,
                                                                                        ) {
                                                                                            Ok(path) => {
                                                                                                this.mcp_clients = detect_mcp_clients();
                                                                                                this.mcp_status_msg = Some((
                                                                                                    true,
                                                                                                    crate::tr_fmt!(
                                                                                                        "已从 {} 卸载：{}",
                                                                                                        "Uninstalled from {}: {}",
                                                                                                        kind.display_name(),
                                                                                                        path.display()
                                                                                                    ),
                                                                                                ));
                                                                                            }
                                                                                            Err(err) => {
                                                                                                this.mcp_status_msg = Some((
                                                                                                    false,
                                                                                                    crate::tr_fmt!(
                                                                                                        "卸载失败：{err}",
                                                                                                        "Uninstall failed: {err}"
                                                                                                    ),
                                                                                                ));
                                                                                            }
                                                                                        }
                                                                                        cx.notify();
                                                                                    },
                                                                                )),
                                                                            )
                                                                        },
                                                                    )
                                                                },
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .p(tokens::SPACE_3)
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .text_color(pal.fg)
                                                    .child(SharedString::from(preview_body)),
                                            ),
                                    )
                                    .when_some(self.mcp_status_msg.clone(), |el, (ok, msg)| {
                                        el.child(
                                            div()
                                                .px(tokens::SPACE_3)
                                                .py(tokens::SPACE_2)
                                                .rounded(tokens::RADIUS_MD)
                                                .bg(if ok { pal.green_bg } else { pal.red_bg })
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(if ok { pal.green } else { pal.red })
                                                .child(SharedString::from(msg)),
                                        )
                                    }),
                            ),
                    ),
            )
            // Section 3: Capabilities & Security (Wirefin-adapted counterpart to Motty's "能做什么")
            .child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr("能力与安全")),
                    )
                    .child(
                        v_flex()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.surface)
                            // stdio live capture permission
                            .child(
                                h_flex()
                                    .p(tokens::SPACE_3)
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_2)
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("stdio 抓包权限")),
                                    )
                                    .child(
                                        h_flex()
                                            .p(tokens::SPACE_0_5)
                                            .gap(px(2.))
                                            .rounded(tokens::RADIUS_LG)
                                            .border_1()
                                            .border_color(pal.border)
                                            .bg(pal.workspace)
                                            .child(
                                                seg_btn(
                                                    "mcp-cap-readonly",
                                                    crate::i18n::tr("仅分析文件 (12)"),
                                                    !stdio_allow_capture,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.set_mcp_stdio_allow_capture(false, cx);
                                                })),
                                            )
                                            .child(
                                                seg_btn(
                                                    "mcp-cap-live",
                                                    crate::i18n::tr("允许实时抓包 (16)"),
                                                    stdio_allow_capture,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.set_mcp_stdio_allow_capture(true, cx);
                                                })),
                                            ),
                                    ),
                            )
                            // Secret redaction toggle
                            .child(
                                h_flex()
                                    .p(tokens::SPACE_3)
                                    .border_t_1()
                                    .border_color(pal.border)
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_2)
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(crate::i18n::tr("自动脱敏敏感凭据")),
                                    )
                                    .child(make_switch("mcp-redact-switch", redact_secrets).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.toggle_mcp_redact_secrets(cx);
                                        }),
                                    )),
                            )
                            // Collapsible 16 tools catalog
                            .child(
                                v_flex()
                                    .border_t_1()
                                    .border_color(pal.border)
                                    .child(
                                        h_flex()
                                            .id("mcp-tools-collapse")
                                            .p(tokens::SPACE_3)
                                            .justify_between()
                                            .items_center()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.mcp_tools_expanded = !this.mcp_tools_expanded;
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.fg)
                                                    .child(crate::i18n::tr("已暴露工具（16）")),
                                            )
                                            .child(wf_icon_colored(
                                                if self.mcp_tools_expanded {
                                                    IconName::ChevronDown
                                                } else {
                                                    IconName::ChevronRight
                                                },
                                                tokens::ICON_XS,
                                                pal.muted,
                                            )),
                                    )
                                    .when(self.mcp_tools_expanded, |el| {
                                        el.child(
                                            v_flex()
                                                .px(tokens::SPACE_3)
                                                .pb(tokens::SPACE_3)
                                                .gap(px(5.))
                                                .font_family(mono)
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(pal.muted)
                                                .child(crate::i18n::tr("• open_capture          打开并分析 .pcap / .pcapng（含 DSB 密钥）"))
                                                .child(crate::i18n::tr("• get_capture_summary   全局抓包总览、协议分布与最慢/异常流"))
                                                .child(crate::i18n::tr("• list_flows            按协议/异常/关键词筛选与排序会话链"))
                                                .child(crate::i18n::tr("• get_flow_timeline     获取阶段时序、延迟热点、断口与 DNS 关联"))
                                                .child(crate::i18n::tr("• get_flow_transactions 提取 9 大协议解码事务（JSON/SQL/Protobuf/报错）"))
                                                .child(crate::i18n::tr("• search_payloads       全抓包深度搜索 URL/SQL/Redis/Kafka/ORA/JSON"))
                                                .child(crate::i18n::tr("• get_expert_findings   全量网络与 L7 协议异常诊断排行"))
                                                .child(crate::i18n::tr("• get_packet_layers     获取 L7→L1 分层字段与解码载荷"))
                                                .child(crate::i18n::tr("• get_packet_hex        获取原始帧或重组流 Hex+ASCII"))
                                                .child(crate::i18n::tr("• follow_stream         导出重组流（json / text / hex）"))
                                                .child(crate::i18n::tr("• get_dns_correlations  查询前置 DNS 解析或下游关联流"))
                                                .child(crate::i18n::tr("• compare_flows         对比两条会话延迟、重传与事务差异"))
                                                .child(crate::i18n::tr("• list_interfaces       列出本机网卡与 BPF 抓包权限状态"))
                                                .child(crate::i18n::tr("• capture_live          定向定时/定包无头实时抓包并立即分析"))
                                                .child(crate::i18n::tr("• start_capture         后台非阻塞开始抓包（边复现边抓）"))
                                                .child(crate::i18n::tr("• stop_capture          停止后台抓包、落盘 .pcapng 并立即分析")),
                                        )
                                    }),
                            ),
                    ),
            )
    }

    fn render_shortcuts_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        #[cfg(target_os = "macos")]
        let (
            k_open,
            k_cap,
            k_iface,
            k_exp_flow,
            k_exp_flt,
            k_clear,
            k_search,
            k_stages,
            k_time,
            k_theme,
            k_layout,
            k_follow,
            k_expert,
            k_stats,
            k_trend,
            k_keys,
            k_mcp,
            k_ai,
            k_ai_float,
            k_ai_send,
            k_settings,
            k_help,
            k_quit,
        ) = (
            "⌘O",
            "⌘R",
            "⌘I",
            "⌘⇧E",
            "⌘⌥E",
            "⌘⇧W",
            "⌘F  /  /",
            "⌘⇧S",
            "⌘⇧D",
            "⌘⇧T  /  T",
            "⌘⇧0",
            "⌘⇧F",
            "⌘⇧X",
            "⌘⇧G",
            "⌘⇧L",
            "⌘⇧K",
            "⌘⇧M",
            "⌘⇧A  /  A",
            "⌘⌥A",
            "Enter  /  ⇧Enter",
            "⌘,",
            "⌘/",
            "⌘Q",
        );
        #[cfg(not(target_os = "macos"))]
        let (
            k_open,
            k_cap,
            k_iface,
            k_exp_flow,
            k_exp_flt,
            k_clear,
            k_search,
            k_stages,
            k_time,
            k_theme,
            k_layout,
            k_follow,
            k_expert,
            k_stats,
            k_trend,
            k_keys,
            k_mcp,
            k_ai,
            k_ai_float,
            k_ai_send,
            k_settings,
            k_help,
            k_quit,
        ) = (
            "Ctrl+O",
            "Ctrl+R",
            "Ctrl+I",
            "Ctrl+Shift+E",
            "Ctrl+Alt+E",
            "Ctrl+Shift+W",
            "Ctrl+F  /  /",
            "Ctrl+Shift+S",
            "Ctrl+Shift+D",
            "Ctrl+Shift+T  /  T",
            "Ctrl+Shift+0",
            "Ctrl+Shift+F",
            "Ctrl+Shift+X",
            "Ctrl+Shift+G",
            "Ctrl+Shift+L",
            "Ctrl+Shift+K",
            "Ctrl+Shift+M",
            "Ctrl+Shift+A  /  A",
            "Ctrl+Alt+A",
            "Enter  /  Shift+Enter",
            "Ctrl+,",
            "Ctrl+/",
            "Ctrl+Q",
        );

        let group_card = |title: &'static str, rows: Vec<(&'static str, &'static str)>| {
            let mut card = v_flex()
                .p(tokens::SPACE_3)
                .gap(tokens::SPACE_2)
                .rounded(tokens::RADIUS_LG)
                .border_1()
                .border_color(pal.border)
                .bg(pal.surface);
            for (keys, desc) in rows {
                card = card.child(Self::shortcut_row(keys, desc, cx));
            }
            v_flex()
                .gap(tokens::SPACE_1_5)
                .child(
                    div()
                        .text_size(tokens::FONT_CAPTION)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(pal.muted)
                        .child(title),
                )
                .child(card)
        };

        v_flex()
            .gap(tokens::SPACE_4)
            .max_w(px(620.))
            .child(
                div()
                    .text_size(tokens::FONT_TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(pal.fg)
                    .child(crate::i18n::tr("键盘快捷键")),
            )
            .child(group_card(
                crate::i18n::tr("文件与捕获"),
                vec![
                    (k_open, crate::i18n::tr("打开抓包文件 (.pcap / .pcapng)")),
                    (k_cap, crate::i18n::tr("开始 / 停止实时抓包")),
                    (k_iface, crate::i18n::tr("选择网卡与 BPF 过滤")),
                    (k_exp_flow, crate::i18n::tr("导出当前会话 (.pcapng)")),
                    (k_exp_flt, crate::i18n::tr("导出已筛选会话 (.pcapng)")),
                    (k_clear, crate::i18n::tr("清空当前捕获")),
                ],
            ))
            .child(group_card(
                crate::i18n::tr("视图与导航"),
                vec![
                    (k_search, crate::i18n::tr("聚焦过滤搜索")),
                    ("P", crate::i18n::tr("置顶 / 取消置顶当前会话")),
                    (k_stages, crate::i18n::tr("折叠 / 展开全部阶段")),
                    (k_time, crate::i18n::tr("切换时间轴显示格式")),
                    (k_theme, crate::i18n::tr("切换深浅色主题")),
                    (k_layout, crate::i18n::tr("重置工作区布局")),
                ],
            ))
            .child(group_card(
                crate::i18n::tr("深度分析工具"),
                vec![
                    (k_follow, crate::i18n::tr("追踪流 (Follow Stream)")),
                    (k_expert, crate::i18n::tr("专家异常信息")),
                    (k_stats, crate::i18n::tr("协议与端点统计")),
                    (k_trend, crate::i18n::tr("TCP 趋势图")),
                    (k_keys, crate::i18n::tr("导入解密密钥 (TLS / TLCP)")),
                    (k_mcp, crate::i18n::tr("MCP 服务设置")),
                ],
            ))
            .child(group_card(
                crate::i18n::tr("AI 助手与系统"),
                vec![
                    (k_ai, crate::i18n::tr("显示 / 收起 AI 助手面板")),
                    (k_ai_float, crate::i18n::tr("切换 AI 悬浮 / 停靠窗口")),
                    (k_ai_send, crate::i18n::tr("AI 对话发送消息 / 换行")),
                    (k_settings, crate::i18n::tr("打开系统设置")),
                    (k_help, crate::i18n::tr("键盘快捷键一览")),
                    (
                        "Esc",
                        crate::i18n::tr("关闭菜单 / 下拉 / 弹窗 / 清除 Hex 锁定 / 收起包详情"),
                    ),
                    (k_quit, crate::i18n::tr("退出 Wirefin")),
                ],
            ))
    }

    fn render_flows(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let bg = pal.shell;
        let border = pal.border;
        let muted = pal.muted;
        let active_bg = pal.surface_selected;
        let mono = cx.theme().mono_font_family.clone();
        let err_color = pal.red;
        let warn_color = pal.amber;
        let ok_color = pal.green;

        let (flows, _df_status) = self.compute_visible_flows();
        let count_text = if flows.len() != self.flows.len() {
            format!("{} / {}", flows.len(), self.flows.len())
        } else {
            format!("{}", flows.len())
        };
        let excluded_hosts: Vec<String> = self.filter.excluded_hosts.iter().cloned().collect();
        let only_hosts: Vec<String> = self.filter.only_hosts.iter().cloned().collect();

        // Cross-flow DNS correlation set for the currently selected flow
        let (linked_dns_id, linked_flow_ids): (Option<FlowId>, BTreeSet<FlowId>) =
            if let Some(cur) = self.current_flow() {
                if cur.app_proto == AppProto::Dns {
                    (
                        None,
                        find_flows_using_dns(&self.flows, cur).into_iter().collect(),
                    )
                } else {
                    (find_correlated_dns_flow(&self.flows, cur), BTreeSet::new())
                }
            } else {
                (None, BTreeSet::new())
            };

        let render_single_flow_row = |flow: &FlowChain, indented: bool, cx: &mut Context<Self>| {
            let fid = flow.id;
            let selected = self.selection.selected_flow == Some(fid);
            let pinned = self.pinned_flows.contains(&fid);
            let is_dns_link = linked_dns_id == Some(fid);
            let is_flow_link = linked_flow_ids.contains(&fid);
            let is_linked = is_dns_link || is_flow_link;
            let meta = summarize_flow_meta(flow);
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
            let drag_label = flow.service_name.clone();
            let proto = flow.app_proto.label();
            let (proto_fg, proto_bg, proto_bd) = proto_badge_colors(flow.app_proto, dark);
            let http_req_badge = (meta.http_req_count > 0).then(|| {
                if meta.http_req_count == 1 {
                    "1 req".to_string()
                } else {
                    format!("{} reqs", meta.http_req_count)
                }
            });
            let http_err_status = meta.worst_http_status.filter(|&c| c >= 400);
            let link_badge = if is_dns_link {
                Some(self.t("flows.dns_linked"))
            } else if is_flow_link {
                Some(self.t("flows.flow_linked"))
            } else {
                None
            };

            let row_tint = if selected {
                active_bg
            } else if is_linked {
                pal.blue_bg
            } else {
                match flow.severity {
                    Severity::Error => pal.red_bg,
                    Severity::Warn => pal.amber_bg,
                    Severity::Ok => bg,
                }
            };
            let row_border = if selected {
                pal.primary
            } else if is_linked {
                pal.blue_bd
            } else {
                pal.transparent
            };

            h_flex()
                .id(("flow-row", fid.0))
                .ml(if indented { px(14.) } else { px(6.) })
                .mr(px(6.))
                .my(px(2.))
                .pl(px(8.))
                .pr(px(4.))
                .py(px(7.))
                .gap(px(6.))
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(row_border)
                .bg(row_tint)
                .hover(|s| {
                    if selected {
                        s.bg(active_bg)
                    } else {
                        s.bg(pal.surface_hover)
                    }
                })
                .cursor_pointer()
                .on_drag(
                    AiDragPayload::Flow {
                        flow_id: fid,
                        label: drag_label,
                        proto,
                    },
                    move |payload, cursor_offset, _window, cx| {
                        cx.new(|_| AiDragPreview {
                            payload: payload.clone(),
                            dark,
                            cursor_offset,
                        })
                    },
                )
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.select_flow(fid, cx);
                }))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, ev: &MouseDownEvent, _window, cx| {
                        this.select_flow(fid, cx);
                        this.flow_ctx_pos = Some(ev.position);
                        this.open_menu = Some("flow_ctx");
                        cx.notify();
                    }),
                )
                .child(div().size(px(7.)).rounded_full().bg(dot_color))
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(3.))
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(SharedString::from(title)),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(SharedString::from(dur)),
                                )
                                .child(
                                    div()
                                        .id(("pin-flow", fid.0))
                                        .w(px(18.))
                                        .h(px(18.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .rounded(tokens::RADIUS_SM)
                                        .cursor_pointer()
                                        .hover(|s| s.bg(pal.surface_hover))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.toggle_pin(fid, cx);
                                        }))
                                        .child({
                                            let pin_color = if pinned { pal.brand } else { muted };
                                            wf_icon_colored(
                                                IconName::Pin,
                                                tokens::ICON_XS,
                                                pin_color,
                                            )
                                        }),
                                ),
                        )
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(SharedString::from(subtitle)),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .items_center()
                                        .gap_1()
                                        .when_some(link_badge, |el, lbl| {
                                            el.child(pill_badge(
                                                lbl,
                                                pal.blue,
                                                pal.blue_bg,
                                                pal.blue_bd,
                                            ))
                                        })
                                        .when_some(http_req_badge, |el, req_txt| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(4.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .border_1()
                                                    .border_color(border)
                                                    .bg(pal.surface)
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .text_color(muted)
                                                    .child(SharedString::from(req_txt)),
                                            )
                                        })
                                        .when_some(http_err_status, |el, code| {
                                            let is_5xx = code >= 500;
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(4.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .border_1()
                                                    .border_color(if is_5xx {
                                                        pal.red_bd
                                                    } else {
                                                        pal.amber_bd
                                                    })
                                                    .bg(if is_5xx {
                                                        pal.red_bg
                                                    } else {
                                                        pal.amber_bg
                                                    })
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(if is_5xx {
                                                        err_color
                                                    } else {
                                                        warn_color
                                                    })
                                                    .child(SharedString::from(code.to_string())),
                                            )
                                        })
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .px(px(5.))
                                                .py(px(1.))
                                                .rounded(tokens::RADIUS_SM)
                                                .border_1()
                                                .border_color(proto_bd)
                                                .bg(proto_bg)
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_COMPACT)
                                                .text_color(proto_fg)
                                                .child(proto),
                                        )
                                        .when_some(flag_text, |el, flag| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(4.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .bg(pal.red_bg)
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(err_color)
                                                    .child(SharedString::from(flag)),
                                            )
                                        }),
                                ),
                        ),
                )
        };

        let total_flows_for_scroll = flows.len();
        let mut list = v_flex()
            .id("flows-scroll")
            .flex_1()
            .h_full()
            .min_w_0()
            .min_h_0()
            .track_scroll(&self.flows_scroll)
            .overflow_y_scroll()
            .on_scroll(cx.listener(move |this, _ev, _window, cx| {
                if total_flows_for_scroll > this.flows_render_limit.max(60) {
                    let max_y = this.flows_scroll.max_offset().y;
                    let cur_y = -this.flows_scroll.offset().y;
                    if max_y <= px(0.) || cur_y + px(220.) >= max_y {
                        this.flows_render_limit = this
                            .flows_render_limit
                            .max(60)
                            .saturating_add(120)
                            .min(total_flows_for_scroll);
                        cx.notify();
                    }
                }
            }));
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
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::MEDIUM)
                            .child(crate::i18n::tr("没有匹配的会话")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(muted)
                            .text_center()
                            .child(crate::i18n::tr(
                                "当前筛选条件下无匹配会话，请点击「清除筛选」或切回「全部」。",
                            )),
                    ),
            );
        } else if self.flow_group_mode == "flat" {
            let flow_limit = self.flows_render_limit.max(60);
            let total_visible_flows = flows.len();
            for flow in flows.iter().copied().take(flow_limit) {
                list = list.child(render_single_flow_row(flow, false, cx));
            }
            if total_visible_flows > flow_limit {
                let _hidden = total_visible_flows - flow_limit;
                list = list.child(
                    h_flex()
                        .id("flows-more-row")
                        .px_3()
                        .py_2()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .border_t_1()
                        .border_color(border)
                        .bg(pal.shell)
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(SharedString::from(format!(
                                    "已显示 {flow_limit} / {total_visible_flows} · 向下滚动自动展开"
                                ))),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new("flows-load-more")
                                        .outline()
                                        .small()
                                        .label("+120")
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.flows_render_limit =
                                                this.flows_render_limit.saturating_add(120);
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("flows-load-all")
                                        .ghost()
                                        .small()
                                        .label(crate::i18n::tr("全部"))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.flows_render_limit = total_visible_flows;
                                            cx.notify();
                                        })),
                                ),
                        ),
                );
            }
        } else {
            // Grouped by Service (unifying DNS + TCP/HTTP/HTTPS by service/domain) or by Process
            let mut group_order: Vec<String> = Vec::new();
            let mut group_map: HashMap<String, Vec<&FlowChain>> = HashMap::new();
            let unknown_proc = self.t("flows.unknown_proc");
            for flow in &flows {
                let key = if self.flow_group_mode == "process" {
                    flow.process
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| unknown_proc.to_string())
                } else {
                    let server_ip = flow.key.server.ip.to_string();
                    if flow.service_name.is_empty() || flow.service_name == server_ip {
                        // Try unifying IP-only flow with its resolved DNS domain!
                        find_correlated_dns_flow(&self.flows, flow)
                            .and_then(|dns_id| self.flows.iter().find(|f| f.id == dns_id))
                            .map(|dns_f| dns_f.service_name.clone())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| server_ip)
                    } else {
                        flow.service_name.clone()
                    }
                };
                if !group_map.contains_key(&key) {
                    group_order.push(key.clone());
                }
                group_map.entry(key).or_default().push(flow);
            }

            let mut rendered_rows = 0usize;
            let row_budget = self.flows_render_limit.max(80);
            for (gi, gkey) in group_order.into_iter().enumerate() {
                let Some(members) = group_map.get(&gkey) else {
                    continue;
                };
                let collapsed = self.collapsed_flow_groups.contains(&gkey);
                let has_err = members.iter().any(|f| f.severity == Severity::Error);
                let has_warn = !has_err && members.iter().any(|f| f.severity == Severity::Warn);
                let g_dot = if has_err {
                    err_color
                } else if has_warn {
                    warn_color
                } else {
                    ok_color
                };
                let gkey_toggle = gkey.clone();
                let count_badge = format!("{}", members.len());

                list = list.child(
                    h_flex()
                        .id(("flow-grp", gi))
                        .h(px(28.))
                        .px(tokens::SPACE_2)
                        .mt(if gi > 0 { tokens::SPACE_1 } else { px(0.) })
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .justify_between()
                        .border_t_1()
                        .border_b_1()
                        .border_color(border)
                        .bg(pal.surface)
                        .hover(|s| s.bg(pal.surface_hover))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            if !this.collapsed_flow_groups.remove(&gkey_toggle) {
                                this.collapsed_flow_groups.insert(gkey_toggle.clone());
                            }
                            cx.notify();
                        }))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(tokens::SPACE_1_5)
                                .items_center()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(if collapsed { "▸" } else { "▾" }),
                                )
                                .child(div().size(px(6.)).rounded_full().bg(g_dot))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(gkey)),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(5.))
                                .py(px(1.))
                                .rounded(tokens::RADIUS_SM)
                                .bg(pal.shell)
                                .border_1()
                                .border_color(border)
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(muted)
                                .child(SharedString::from(count_badge)),
                        ),
                );

                if !collapsed {
                    for flow in members {
                        if rendered_rows >= row_budget {
                            break;
                        }
                        list = list.child(render_single_flow_row(flow, true, cx));
                        rendered_rows += 1;
                    }
                }
            }
        }

        const MAX_FLOW_DOTS: usize = 36;
        let flow_rail = if flows.is_empty() {
            None
        } else {
            let n = flows.len();
            let dot_count = n.min(MAX_FLOW_DOTS);
            let mut pill = v_flex()
                .id("flows-dot-rail")
                .relative()
                .w(px(14.))
                .py(px(5.))
                .items_center()
                .justify_center()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(border)
                .bg(pal.surface);
            for di in 0..dot_count {
                let idx = if dot_count <= 1 {
                    0
                } else {
                    di * (n - 1) / (dot_count - 1)
                };
                let target_flow = flows[idx];
                let target_id = target_flow.id;
                let is_sel = self.selection.selected_flow == Some(target_id);
                let is_hovered = self.hovered_flow_dot == Some(di);
                let tip_label = format!(
                    "{} · {}",
                    target_flow.title,
                    format_duration_ns(target_flow.duration_ns())
                );
                let ratio = if dot_count <= 1 {
                    0.0_f32
                } else {
                    di as f32 / (dot_count - 1) as f32
                };
                let dot_sz = if is_sel || is_hovered {
                    px(6.)
                } else {
                    px(3.5)
                };
                let dot_bg = if is_sel {
                    pal.fg
                } else if is_hovered {
                    pal.brand
                } else {
                    match target_flow.severity {
                        Severity::Error => err_color,
                        Severity::Warn => warn_color,
                        Severity::Ok => ok_color,
                    }
                };
                pill = pill.child(
                    div()
                        .id(("flow-dot", di))
                        .relative()
                        .w(px(12.))
                        .h(px(6.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .on_hover(cx.listener(move |this, hovered: &bool, _window, cx| {
                            if *hovered {
                                this.hovered_flow_dot = Some(di);
                            } else if this.hovered_flow_dot == Some(di) {
                                this.hovered_flow_dot = None;
                            }
                            cx.notify();
                        }))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            let max_y = this.flows_scroll.max_offset().y;
                            this.flows_scroll
                                .set_offset(point(px(0.), -(max_y * ratio)));
                            this.select_flow(target_id, cx);
                        }))
                        .child(
                            div()
                                .w(dot_sz)
                                .h(dot_sz)
                                .rounded(tokens::RADIUS_XS)
                                .bg(dot_bg),
                        )
                        .when(is_hovered, |el| {
                            el.child(
                                div()
                                    .absolute()
                                    .right(px(18.))
                                    .w(px(210.))
                                    .px_2()
                                    .py(px(4.))
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(pal.border_strong)
                                    .bg(pal.surface)
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg)
                                    .truncate()
                                    .child(SharedString::from(tip_label)),
                            )
                        }),
                );
            }
            Some(
                v_flex()
                    .h_full()
                    .justify_center()
                    .flex_shrink_0()
                    .pr_1()
                    .child(pill),
            )
        };
        v_flex()
            .size_full()
            .overflow_hidden()
            .bg(bg)
            .child(
                h_flex()
                    .h(px(36.))
                    .px_3()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .id("pane-drag-flows")
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .cursor_grab()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    this.dragging_pane = Some(PaneKind::Flows);
                                    cx.notify();
                                }),
                            )
                            .on_drag(
                                PaneDragPayload(PaneKind::Flows),
                                |payload, cursor_offset, _, cx| {
                                    cx.new(|_| PaneDragPreview {
                                        pane: payload.0,
                                        cursor_offset,
                                    })
                                },
                            )
                            .child(wf_icon_colored(
                                IconName::GripVertical,
                                tokens::ICON_XS,
                                muted,
                            ))
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("FLOWS"),
                            )
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(count_text)),
                            ),
                    )
                    .child(
                        Button::new("sort-order")
                            .ghost()
                            .small()
                            .label(SharedString::from(format!(
                                "⇅ {}",
                                sort_order_label(self.sort_order)
                            )))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.sort_order = next_sort_order(this.sort_order);
                                cx.notify();
                            })),
                    ),
            )
            .child(
                v_flex()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .w_full()
                            .p(px(2.))
                            .gap(px(2.))
                            .rounded(tokens::RADIUS_MD)
                            .bg(pal.workspace)
                            .border_1()
                            .border_color(border)
                            .child(self.filter_pill(
                                "f-all",
                                self.t("filter.all"),
                                !self.filter.only_errors && self.filter.proto_filter.is_none(),
                                |f| {
                                    f.only_errors = false;
                                    f.proto_filter = None;
                                },
                                cx,
                            ))
                            .child(self.filter_pill(
                                "f-err",
                                self.t("filter.errors"),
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
                    .child(
                        segmented_track(pal)
                            .w_full()
                            .child(
                                segmented_item(
                                    "flow-grp-flat",
                                    self.t("flows.group.flat"),
                                    self.flow_group_mode == "flat",
                                    pal,
                                )
                                .flex_1()
                                .flex()
                                .justify_center()
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.flow_group_mode = "flat";
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                segmented_item(
                                    "flow-grp-service",
                                    self.t("flows.group.service"),
                                    self.flow_group_mode == "service",
                                    pal,
                                )
                                .flex_1()
                                .flex()
                                .justify_center()
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.flow_group_mode = "service";
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                segmented_item(
                                    "flow-grp-process",
                                    self.t("flows.group.process"),
                                    self.flow_group_mode == "process",
                                    pal,
                                )
                                .flex_1()
                                .flex()
                                .justify_center()
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.flow_group_mode = "process";
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .when(self.filter.has_active_chips(), |el| {
                        el.child(
                            h_flex().justify_end().child(
                                Button::new("clear-filters")
                                    .ghost()
                                    .small()
                                    .label(crate::i18n::tr("清除筛选"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.filter.clear_all();
                                        this.search_input.update(cx, |input, cx| {
                                            input.set_value("", window, cx);
                                        });
                                        this.reconcile_selection();
                                        cx.notify();
                                    })),
                            ),
                        )
                    })
                    .when(!only_hosts.is_empty() || !excluded_hosts.is_empty(), |el| {
                        el.child(
                            h_flex()
                                .flex_wrap()
                                .gap_1()
                                .children(only_hosts.into_iter().enumerate().map(|(i, host)| {
                                    let label = crate::tr_fmt!("仅 {host} ✕", "Only {host} ✕");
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
                                        let label = crate::tr_fmt!("恢复 {host}", "Restore {host}");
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
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .items_stretch()
                    .child(list)
                    .when_some(flow_rail, |el, rail| el.child(rail)),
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
        let pal = ui_palette(cx.theme().mode.is_dark());
        div()
            .id(id)
            .flex_1()
            .h(px(26.))
            .px(px(6.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(tokens::RADIUS_MD)
            .cursor_pointer()
            .whitespace_nowrap()
            .text_size(tokens::FONT_CAPTION)
            .font_weight(if active {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            })
            .text_color(if active { pal.fg } else { pal.muted })
            .bg(if active { pal.surface } else { pal.transparent })
            .border_1()
            .border_color(if active { pal.border } else { pal.transparent })
            .when(active, |el| el.shadow_xs())
            .when(!active, |el| {
                el.hover(move |s| s.text_color(pal.fg).bg(pal.surface_hover))
            })
            .on_click(cx.listener(move |this, _, _window, cx| {
                mutate(&mut this.filter);
                this.reconcile_selection();
                cx.notify();
            }))
            .child(label)
    }

    fn render_display_filter_bar(
        &self,
        search_focused: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let df_status = crate::display_filter::parse_display_filter(&self.filter.search_text);
        let has_text = !self.filter.search_text.trim().is_empty();
        let suggestions: Vec<_> = if search_focused && has_text && !self.df_sug_dismissed {
            crate::display_filter::suggest_completions(&self.filter.search_text)
                .into_iter()
                .take(10)
                .collect()
        } else {
            Vec::new()
        };
        let show_dropdown = !suggestions.is_empty();
        let selected_idx = if suggestions.is_empty() {
            0
        } else {
            self.df_sug_index.min(suggestions.len() - 1)
        };
        let kb_suggestions: Vec<String> =
            suggestions.iter().map(|s| s.insert_text.clone()).collect();

        let border_col = match &df_status {
            DisplayFilterStatus::Expr(_) => pal.green,
            DisplayFilterStatus::Invalid(_) => pal.red,
            _ if search_focused => pal.primary,
            _ => pal.border,
        };

        let mut dropdown_rows = v_flex()
            .id("df-autocomplete-list")
            .w_full()
            .max_h(px(236.))
            .overflow_y_scroll()
            .gap(px(1.));

        for (idx, sug) in suggestions.iter().enumerate() {
            let insert = sug.insert_text.clone();
            let label = sug.label.clone();
            let desc = crate::i18n::tr(sug.desc);
            let is_active = idx == selected_idx;
            let kind_color = match sug.kind {
                "field" => pal.primary,
                "proto" => pal.brand,
                "op" => pal.amber,
                "value" => pal.green,
                _ => pal.fg,
            };
            let kind_tag = match sug.kind {
                "field" => "FIELD",
                "proto" => "PROTO",
                "op" => "OP",
                "value" => "VAL",
                _ => "LOGIC",
            };
            let row_bg = if is_active {
                pal.primary
            } else {
                pal.transparent
            };
            let label_fg = if is_active {
                pal.primary_fg
            } else {
                kind_color
            };
            let desc_fg = if is_active { pal.primary_fg } else { pal.muted };
            let tag_fg = if is_active { pal.primary_fg } else { pal.faint };

            dropdown_rows = dropdown_rows.child(
                h_flex()
                    .id(("df-sug", idx))
                    .h(tokens::MENU_ITEM_H)
                    .px(tokens::MENU_ITEM_PX)
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .justify_between()
                    .rounded(tokens::RADIUS_MD)
                    .bg(row_bg)
                    .cursor_pointer()
                    .hover(move |s| s.bg(pal.primary).text_color(pal.primary_fg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            let next_val = insert.clone();
                            this.filter.search_text = next_val.clone();
                            this.df_sug_index = 0;
                            this.df_sug_dismissed = false;
                            this.search_input.update(cx, |input, cx| {
                                input.set_value(next_val, window, cx);
                            });
                            let handle = this.search_input.read(cx).focus_handle(cx);
                            handle.focus(window, cx);
                            this.reconcile_selection();
                            cx.notify();
                        }),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(label_fg)
                                    .child(SharedString::from(label)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(desc_fg)
                                    .child(desc),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_MICRO)
                            .text_color(tag_fg)
                            .child(kind_tag),
                    ),
            );
        }

        h_flex()
            .w_full()
            .px(tokens::SPACE_3)
            .py(tokens::SPACE_1_5)
            .items_center()
            .gap(tokens::SPACE_2)
            .bg(pal.shell)
            .border_b_1()
            .border_color(pal.border)
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(tokens::FONT_CAPTION)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(pal.muted)
                    .child(crate::i18n::tr("显示过滤")),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(border_col)
                    .bg(pal.surface)
                    .capture_key_down(cx.listener(move |this, ev: &KeyDownEvent, window, cx| {
                        if !show_dropdown || kb_suggestions.is_empty() {
                            return;
                        }
                        let key = ev.keystroke.key.as_str();
                        match key {
                            "down" => {
                                this.df_sug_index = (this.df_sug_index + 1) % kb_suggestions.len();
                                cx.stop_propagation();
                                cx.notify();
                            }
                            "up" => {
                                this.df_sug_index = if this.df_sug_index == 0 {
                                    kb_suggestions.len() - 1
                                } else {
                                    this.df_sug_index - 1
                                };
                                cx.stop_propagation();
                                cx.notify();
                            }
                            "tab" | "enter" => {
                                let pick = this.df_sug_index.min(kb_suggestions.len() - 1);
                                let next_val = kb_suggestions[pick].clone();
                                this.filter.search_text = next_val.clone();
                                this.df_sug_index = 0;
                                this.df_sug_dismissed = false;
                                this.search_input.update(cx, |input, cx| {
                                    input.set_value(next_val, window, cx);
                                });
                                this.reconcile_selection();
                                cx.stop_propagation();
                                cx.notify();
                            }
                            "escape" => {
                                this.df_sug_dismissed = true;
                                cx.stop_propagation();
                                cx.notify();
                            }
                            _ => {}
                        }
                    }))
                    .child(
                        wf_input(&self.search_input)
                            .appearance(false)
                            .bordered(false),
                    )
                    .when(show_dropdown, |el| {
                        el.child(
                            deferred(
                                v_flex()
                                    .id("df-autocomplete-popover")
                                    .occlude()
                                    .absolute()
                                    .top_full()
                                    .left_0()
                                    .mt(tokens::MENU_OFFSET)
                                    .w(px(440.))
                                    .max_w(px(540.))
                                    .p(tokens::MENU_PADDING)
                                    .gap(tokens::SPACE_1)
                                    .rounded(tokens::RADIUS_POPOVER)
                                    .border_1()
                                    .border_color(pal.border_strong)
                                    .bg(pal.surface)
                                    .shadow_md()
                                    .child(dropdown_rows)
                                    .child(
                                        h_flex()
                                            .px(tokens::MENU_ITEM_PX)
                                            .pt(tokens::SPACE_1)
                                            .pb(tokens::SPACE_0_5)
                                            .border_t_1()
                                            .border_color(pal.border)
                                            .text_size(tokens::FONT_MICRO)
                                            .text_color(pal.faint)
                                            .child(self.t("filter.autocomplete.hint")),
                                    ),
                            )
                            .with_priority(20),
                        )
                    }),
            )
            .when_some(
                match &df_status {
                    DisplayFilterStatus::Expr(_) => Some((
                        crate::i18n::tr("规则生效").to_string(),
                        pal.green,
                        pal.green_bg,
                    )),
                    DisplayFilterStatus::Invalid(err) => Some((err.clone(), pal.red, pal.red_bg)),
                    _ => None,
                },
                |el, (msg, fg_col, bg_col)| {
                    el.child(
                        div()
                            .flex_shrink_0()
                            .max_w(px(280.))
                            .px(tokens::SPACE_2)
                            .py(tokens::SPACE_1)
                            .rounded(tokens::RADIUS_SM)
                            .bg(bg_col)
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(fg_col)
                            .truncate()
                            .child(msg),
                    )
                },
            )
            .when(has_text, |el| {
                el.child(
                    Button::new("df-clear-btn")
                        .ghost()
                        .small()
                        .label(crate::i18n::tr("清空"))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.filter.search_text.clear();
                            this.df_sug_dismissed = false;
                            this.df_sug_index = 0;
                            this.search_input.update(cx, |input, cx| {
                                input.set_value("", window, cx);
                            });
                            this.reconcile_selection();
                            cx.notify();
                        })),
                )
            })
    }

    fn render_timeflow(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let bg = pal.workspace;
        let border = pal.border;
        let muted = pal.muted;
        let mono = cx.theme().mono_font_family.clone();
        let err_color = pal.red;
        let warn_color = pal.amber;
        let active_bg = pal.surface_selected;

        let Some(flow) = self.current_flow() else {
            return v_flex()
                .size_full()
                .bg(bg)
                .child(
                    div()
                        .id("pane-drag-timeflow-empty")
                        .cursor_grab()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _window, cx| {
                                this.dragging_pane = Some(PaneKind::Timeflow);
                                cx.notify();
                            }),
                        )
                        .on_drag(
                            PaneDragPayload(PaneKind::Timeflow),
                            |payload, cursor_offset, _, cx| {
                                cx.new(|_| PaneDragPreview {
                                    pane: payload.0,
                                    cursor_offset,
                                })
                            },
                        )
                        .child(Self::panel_header(
                            "TIMEFLOW",
                            crate::i18n::tr("阶段时序"),
                            cx,
                        )),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .px_8()
                        .child(
                            div()
                                .text_size(tokens::FONT_BODY)
                                .font_weight(FontWeight::MEDIUM)
                                .child(crate::i18n::tr("请选择一条会话")),
                        )
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(crate::i18n::tr(
                                    "左栏点击会话链即可查看双向时序与中断断口。",
                                )),
                        ),
                );
        };

        let total_ns = flow.duration_ns().max(1);
        let service_name = flow.service_name.clone();
        let deep = self.current_flow_deep();
        let tx_count = deep.map(|d| d.protocol_txs.len()).unwrap_or(0);
        let active_tf_mode: &'static str =
            if self.timeflow_view_mode == "transactions" && tx_count > 0 {
                "transactions"
            } else {
                "packets"
            };
        let flow_summary = format!(
            "{} · {} · {} pkts",
            flow.app_proto.label(),
            format_duration_ns(flow.duration_ns()),
            flow.packet_count()
        );
        let selected_pkt_id = self.selection.selected_packet;
        let selected_pkt = selected_pkt_id.and_then(|pid| flow.find_packet(pid));
        let selected_from_client = selected_pkt.map(|p| packet_endpoints(flow, p).2);
        let selected_pair = selected_pkt.and_then(|p| p.pair_id);
        let linked_dns_flow = find_correlated_dns_flow(&self.flows, flow)
            .and_then(|dns_id| self.flows.iter().find(|f| f.id == dns_id))
            .map(|dns_f| (dns_f.id, format_duration_ns(dns_f.duration_ns())));

        let pkt_limit = self.timeflow_pkt_limit.max(50);
        // 仅扫描已展开阶段且处于渲染窗口内的包，避免大抓包文件下每次重绘遍历全部包
        let mut peer_map: HashMap<u64, Vec<(PacketId, u64)>> = HashMap::new();
        let mut max_delta_ns: u64 = 0;
        for stage in &flow.stages {
            if self.collapsed_stages.contains(&stage.id) {
                continue;
            }
            let total_in_stage = stage.packets.len();
            let slice = if total_in_stage > pkt_limit {
                if self.capture_running {
                    &stage.packets[total_in_stage - pkt_limit..]
                } else {
                    &stage.packets[..pkt_limit]
                }
            } else {
                &stage.packets[..]
            };
            for pkt in slice {
                if pkt.delta_prev_ns > max_delta_ns {
                    max_delta_ns = pkt.delta_prev_ns;
                }
                if let Some(pair_id) = pkt.pair_id {
                    peer_map
                        .entry(pair_id)
                        .or_default()
                        .push((pkt.id, pkt.frame_no));
                }
            }
        }
        let out_color = pal.blue;
        let in_color = pal.green;
        let pair_bg = pal.pair_bg;
        let bar_track_bg = pal.bar_track;
        let wf_col_w: f32 = 122.0;
        let max_delta_ms = (max_delta_ns as f64 / 1_000_000.0).max(10.0);

        let max_stage_pkts = flow
            .stages
            .iter()
            .filter(|s| !self.collapsed_stages.contains(&s.id))
            .map(|s| s.packets.len())
            .max()
            .unwrap_or(0);
        let mut timeline = v_flex()
            .id("timeflow-scroll")
            .flex_1()
            .h_full()
            .min_w_0()
            .min_h_0()
            .track_scroll(&self.timeflow_scroll)
            .overflow_y_scroll()
            .on_scroll(cx.listener(move |this, _ev, _window, cx| {
                if max_stage_pkts > this.timeflow_pkt_limit.max(50) {
                    let max_y = this.timeflow_scroll.max_offset().y;
                    let cur_y = -this.timeflow_scroll.offset().y;
                    if max_y <= px(0.) || cur_y + px(220.) >= max_y {
                        this.timeflow_pkt_limit = this
                            .timeflow_pkt_limit
                            .max(50)
                            .saturating_add(200)
                            .min(max_stage_pkts);
                        cx.notify();
                    }
                }
            }));

        if active_tf_mode == "transactions" {
            if let Some(d) = deep {
                let max_tx_dur_ms = d
                    .protocol_txs
                    .iter()
                    .filter_map(|tx| tx.duration_ns)
                    .max()
                    .map(|ns| (ns as f64 / 1_000_000.0).max(10.0))
                    .unwrap_or(10.0);

                for tx in &d.protocol_txs {
                    let tx_idx = tx.index;
                    let is_tx_sel = self.selected_tx_index == Some(tx_idx)
                        || selected_pkt_id.is_some_and(|pid| tx.contains_packet(pid));
                    let tx_id_label = tx.tag.clone();
                    let op = tx.operation.as_str();
                    let target_txt = tx.target.clone();
                    let resp_size = tx.response_size;
                    let dur_ns = tx.duration_ns.unwrap_or(0);
                    let dur_ms = dur_ns as f64 / 1_000_000.0;
                    let dur_text = if tx.duration_ns.is_some() {
                        format_duration_ns(dur_ns)
                    } else {
                        "—".to_string()
                    };
                    let (m_fg, m_bg, m_bd) = match op {
                        "POST" | "INSERT" | "Produce" | "SET" | "HSET" | "CONNECT" => {
                            (pal.green, pal.green_bg, pal.green_bd)
                        }
                        "PUT" | "PATCH" | "UPDATE" | "ALTER" | "PING" | "PONG" | "Handshake" => {
                            (pal.amber, pal.amber_bg, pal.amber_bd)
                        }
                        "DELETE" | "DROP" | "CLOSE" | "ABORT" | "DEL" => {
                            (err_color, pal.red_bg, pal.red_bd)
                        }
                        "gRPC" | "TEXT" | "BINARY" => (pal.violet, pal.violet_bg, pal.violet_bd),
                        _ => (pal.blue, pal.blue_bg, pal.blue_bd),
                    };
                    let st_label = if tx.status_text.is_empty() {
                        "—".to_string()
                    } else {
                        tx.status_text.clone()
                    };
                    let (st_fg, st_bg, st_bd) = match tx.severity {
                        TxSeverity::Error => (err_color, pal.red_bg, pal.red_bd),
                        TxSeverity::Warn => (warn_color, pal.amber_bg, pal.amber_bd),
                        TxSeverity::Ok => {
                            if st_label == "…" || st_label == "—" {
                                (muted, pal.surface, border)
                            } else {
                                (in_color, pal.green_bg, pal.green_bd)
                            }
                        }
                    };
                    let bar_track_w: f32 = 58.0;
                    let bar_ratio = if dur_ns == 0 {
                        0.0
                    } else {
                        ((1.0 + dur_ms * 10.0).log10() / (1.0 + max_tx_dur_ms * 10.0).log10())
                            .clamp(0.08, 1.0) as f32
                    };
                    let bar_w = if dur_ns == 0 {
                        4.0
                    } else {
                        (bar_ratio * bar_track_w).max(5.0)
                    };
                    let bar_col = match (tx.severity, classify_latency(dur_ns)) {
                        (TxSeverity::Error, _) | (_, LatencyLevel::Severe) => err_color,
                        (TxSeverity::Warn, _) | (_, LatencyLevel::Elevated) => warn_color,
                        _ => pal.blue,
                    };
                    let target_pkt = tx
                        .response
                        .as_ref()
                        .and_then(|r| r.packet_ids.first().copied())
                        .or_else(|| tx.first_packet());
                    let row_bg = if is_tx_sel {
                        active_bg
                    } else if tx.severity == TxSeverity::Error {
                        pal.red_bg
                    } else if tx.severity == TxSeverity::Warn {
                        pal.amber_bg
                    } else {
                        bg
                    };

                    timeline = timeline.child(
                        h_flex()
                            .id(("tx-row", tx_idx))
                            .h(px(34.))
                            .pl_3()
                            .pr_6()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(border)
                            .bg(row_bg)
                            .hover(|s| {
                                if is_tx_sel {
                                    s.bg(active_bg)
                                } else {
                                    s.bg(pal.surface_hover)
                                }
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                if let Some(pid) = target_pkt {
                                    this.select_packet(pid, cx);
                                }
                                this.selected_tx_index = Some(tx_idx);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .w(px(46.))
                                    .flex_shrink_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(tx_id_label)),
                            )
                            .child(div().w(px(64.)).flex_shrink_0().child(pill_badge(
                                op.to_string(),
                                m_fg,
                                m_bg,
                                m_bd,
                            )))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(target_txt)),
                            )
                            .child(
                                div()
                                    .w(px(74.))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_center()
                                    .child(pill_badge(st_label, st_fg, st_bg, st_bd)),
                            )
                            .child(
                                div()
                                    .w(px(58.))
                                    .flex_shrink_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .text_right()
                                    .child(SharedString::from(if resp_size > 0 {
                                        format_bytes(resp_size as u64)
                                    } else {
                                        "—".to_string()
                                    })),
                            )
                            .child(
                                h_flex()
                                    .w(px(wf_col_w))
                                    .flex_shrink_0()
                                    .gap(px(8.))
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(56.))
                                            .flex_shrink_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_right()
                                            .text_color(bar_col)
                                            .child(SharedString::from(dur_text)),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .w(px(bar_track_w))
                                            .h(px(6.))
                                            .flex_shrink_0()
                                            .rounded(tokens::RADIUS_XS)
                                            .bg(bar_track_bg)
                                            .child(
                                                div()
                                                    .absolute()
                                                    .top_0()
                                                    .left_0()
                                                    .w(px(bar_w))
                                                    .h(px(6.))
                                                    .rounded(tokens::RADIUS_XS)
                                                    .bg(bar_col),
                                            ),
                                    ),
                            ),
                    );
                }
            }
        } else {
            for stage in &flow.stages {
                let sid = stage.id;
                let collapsed = self.collapsed_stages.contains(&sid);
                let chevron = if collapsed { "▸" } else { "▾" };
                let st_title = stage.title.clone();
                let hidden_ack_in_stage = if self.timeflow_hide_pure_ack {
                    stage.packets.iter().filter(|p| is_pure_tcp_ack(p)).count()
                } else {
                    0
                };
                let st_meta = if hidden_ack_in_stage > 0 {
                    format!(
                        "{} · {} pkts ({})",
                        format_duration_ns(stage.duration_ns()),
                        stage.packets.len().saturating_sub(hidden_ack_in_stage),
                        self.t("timeflow.ack_hidden")
                            .replace("{0}", &hidden_ack_in_stage.to_string())
                    )
                } else {
                    format!(
                        "{} · {} pkts",
                        format_duration_ns(stage.duration_ns()),
                        stage.packets.len()
                    )
                };
                let st_start_ns = stage.packets.first().map(|p| p.rel_ns).unwrap_or(0);
                let st_end_ns = stage
                    .packets
                    .last()
                    .map(|p| p.rel_ns)
                    .unwrap_or(st_start_ns);
                let st_start_r = (st_start_ns as f32 / total_ns as f32).clamp(0.0, 1.0);
                let st_end_r = (st_end_ns as f32 / total_ns as f32).clamp(st_start_r, 1.0);
                let st_seg_w = ((st_end_r - st_start_r) * wf_col_w).max(6.0);
                let st_left_px = (st_start_r * wf_col_w).min(wf_col_w - st_seg_w).max(0.0);
                let mut st_err_cnt = 0usize;
                let mut st_retrans_cnt = 0usize;
                for p in &stage.packets {
                    match p.direction {
                        Direction::Error => st_err_cnt += 1,
                        Direction::Retransmission => st_retrans_cnt += 1,
                        _ => {}
                    }
                }
                let st_has_break = stage.break_event.is_some();
                let st_has_err = st_has_break || st_err_cnt > 0;
                let st_has_warn = !st_has_err && st_retrans_cnt > 0;
                let st_bar_color = if st_has_err {
                    err_color
                } else if st_retrans_cnt > 0 {
                    warn_color
                } else {
                    pal.brand
                };
                let st_row_bg = if st_has_err {
                    pal.red_bg
                } else if st_has_warn {
                    pal.amber_bg
                } else {
                    pal.shell
                };

                timeline = timeline.child(
                    h_flex()
                        .id(("stage-hdr", sid.0))
                        .h(px(30.))
                        .px_4()
                        .gap_3()
                        .items_center()
                        .border_b_1()
                        .border_color(border)
                        .bg(st_row_bg)
                        .hover(|s| s.bg(pal.surface_hover))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.toggle_stage(sid, cx);
                        }))
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .min_w_0()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(tokens::FONT_COMPACT)
                                                .text_color(muted)
                                                .child(chevron),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(tokens::FONT_COMPACT)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(if st_has_err {
                                                    err_color
                                                } else if st_has_warn {
                                                    warn_color
                                                } else {
                                                    pal.fg
                                                })
                                                .child(SharedString::from(st_title)),
                                        )
                                        .when(st_has_break, |el| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .border_1()
                                                    .border_color(pal.red_bd)
                                                    .bg(pal.red_bg)
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(err_color)
                                                    .child(crate::i18n::tr("✕ 断口")),
                                            )
                                        })
                                        .when(st_err_cnt > 0, |el| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .border_1()
                                                    .border_color(pal.red_bd)
                                                    .bg(pal.red_bg)
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(err_color)
                                                    .child(SharedString::from(format!(
                                                        "✕ {st_err_cnt} 异常"
                                                    ))),
                                            )
                                        })
                                        .when(st_retrans_cnt > 0, |el| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.))
                                                    .py(px(1.))
                                                    .rounded(tokens::RADIUS_SM)
                                                    .border_1()
                                                    .border_color(pal.border_strong)
                                                    .bg(pal.amber_bg)
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(warn_color)
                                                    .child(SharedString::from(format!(
                                                        "↻ {st_retrans_cnt} 重传"
                                                    ))),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(SharedString::from(st_meta)),
                                ),
                        )
                        .child(
                            div()
                                .relative()
                                .w(px(wf_col_w))
                                .h(px(8.))
                                .flex_shrink_0()
                                .rounded(tokens::RADIUS_SM)
                                .bg(bar_track_bg)
                                .child(
                                    div()
                                        .absolute()
                                        .top_0()
                                        .left(px(st_left_px))
                                        .w(px(st_seg_w))
                                        .h(px(8.))
                                        .rounded(tokens::RADIUS_SM)
                                        .bg(st_bar_color),
                                ),
                        ),
                );

                if collapsed {
                    continue;
                }

                let total_in_stage = stage.packets.len();
                let visible_slice = if total_in_stage > pkt_limit {
                    if self.capture_running {
                        &stage.packets[total_in_stage - pkt_limit..]
                    } else {
                        &stage.packets[..pkt_limit]
                    }
                } else {
                    &stage.packets[..]
                };

                let visible_pkts: Vec<&DecodedPacket> = visible_slice
                    .iter()
                    .filter(|p| !self.timeflow_hide_pure_ack || !is_pure_tcp_ack(p))
                    .collect();

                // Compute Request → Response bracket rail span for this stage
                let mut bracket_start: Option<usize> = None;
                let mut bracket_end: Option<usize> = None;
                for (ri, pkt) in visible_pkts.iter().enumerate() {
                    if let Some(role) = deep.and_then(|d| d.packet_tx_role(pkt.id)) {
                        match role {
                            PacketTxRole::RequestHead { .. } => {
                                if bracket_start.is_none() {
                                    bracket_start = Some(ri);
                                }
                            }
                            PacketTxRole::ResponseHead { .. }
                            | PacketTxRole::ResponseCont { .. } => {
                                bracket_end = Some(ri);
                            }
                            PacketTxRole::RequestCont { .. } => {}
                        }
                    }
                }
                // Fallback to pair_id correlation (TCP 3-way handshake / TLS handshake / DNS / single-packet HTTP)
                if bracket_start.is_none() || bracket_end.is_none() {
                    let mut pair_first: HashMap<u64, usize> = HashMap::new();
                    let mut active_pair: Option<u64> = None;
                    for (ri, pkt) in visible_pkts.iter().enumerate() {
                        if let Some(pr) = pkt.pair_id {
                            if let Some(target_pr) = active_pair {
                                if pr == target_pr {
                                    bracket_end = Some(ri);
                                }
                            } else if let Some(&first_i) = pair_first.get(&pr) {
                                active_pair = Some(pr);
                                bracket_start = Some(first_i);
                                bracket_end = Some(ri);
                            } else {
                                pair_first.insert(pr, ri);
                            }
                        }
                    }
                }
                let bracket_span = match (bracket_start, bracket_end) {
                    (Some(s), Some(e)) if s < e => Some((s, e)),
                    _ => None,
                };
                let bracket_active = bracket_span.is_some_and(|(s, e)| {
                    visible_pkts[s..=e]
                        .iter()
                        .any(|p| selected_pkt_id == Some(p.id))
                });
                let bracket_line_col = if !bracket_active {
                    pal.border_strong
                } else if st_has_err {
                    err_color
                } else if st_has_warn {
                    warn_color
                } else {
                    pal.blue
                };

                for (ri, pkt) in visible_pkts.iter().enumerate() {
                    let pid = pkt.id;
                    let is_selected = selected_pkt_id == Some(pid);
                    let is_paired =
                        selected_pair.is_some() && pkt.pair_id == selected_pair && !is_selected;
                    let is_ack = is_pure_tcp_ack(pkt);
                    let tx_role = deep.and_then(|d| d.packet_tx_role(pid));
                    let is_cont = matches!(
                        tx_role,
                        Some(PacketTxRole::RequestCont { .. } | PacketTxRole::ResponseCont { .. })
                    );
                    let (pkt_src, pkt_dst, _) = packet_endpoints(flow, pkt);
                    let route_tip = format!("{pkt_src} → {pkt_dst}");
                    let display_summary = match tx_role {
                        Some(PacketTxRole::RequestCont { tx_index })
                            if pkt.summary.starts_with("TCP ") =>
                        {
                            format!(
                                "↪ HTTP #{} {} ({}B)",
                                tx_index + 1,
                                self.t("timeflow.cont.req"),
                                pkt.wire_len
                            )
                        }
                        Some(PacketTxRole::ResponseCont { tx_index })
                            if pkt.summary.starts_with("TCP ") =>
                        {
                            format!(
                                "↪ HTTP #{} {} ({}B)",
                                tx_index + 1,
                                self.t("timeflow.cont.resp"),
                                pkt.wire_len
                            )
                        }
                        _ => pkt.summary.clone(),
                    };
                    let ts_text = format_timestamp(
                        pkt.timestamp_ns,
                        pkt.rel_ns,
                        pkt.delta_prev_ns,
                        self.time_mode,
                    );
                    let glyph_color = match pkt.direction {
                        Direction::Outbound => out_color,
                        Direction::Inbound => in_color,
                        Direction::Error => err_color,
                        Direction::Retransmission => warn_color,
                    };
                    let delta_ms = pkt.delta_prev_ns as f64 / 1_000_000.0;
                    let delta_text = format!("+{}", format_duration_ns(pkt.delta_prev_ns));
                    let heat_track_w: f32 = 58.0;
                    let heat_ratio = if pkt.delta_prev_ns == 0 {
                        0.0_f32
                    } else {
                        let num = (1.0 + delta_ms * 10.0).log10();
                        let den = (1.0 + max_delta_ms * 10.0).log10();
                        (num / den).clamp(0.06, 1.0) as f32
                    };
                    let heat_w = if pkt.delta_prev_ns == 0 {
                        4.0
                    } else {
                        (heat_ratio * heat_track_w).max(5.0)
                    };
                    let pkt_sev = highest_packet_severity(pkt, flow.duration_ns());
                    let lat_level = classify_latency(pkt.delta_prev_ns);
                    let heat_color = match (pkt_sev, lat_level) {
                        (Some(ExpertSeverity::Error), _) | (_, LatencyLevel::Severe) => err_color,
                        (Some(ExpertSeverity::Warning), _) | (_, LatencyLevel::Elevated) => {
                            warn_color
                        }
                        _ => match pkt.direction {
                            Direction::Outbound if delta_ms >= 1.0 => out_color,
                            Direction::Inbound if delta_ms >= 1.0 => in_color,
                            _ => pal.faint,
                        },
                    };
                    let delta_text_color = match (pkt_sev, lat_level) {
                        (Some(ExpertSeverity::Error), _) | (_, LatencyLevel::Severe) => err_color,
                        (Some(ExpertSeverity::Warning), _) | (_, LatencyLevel::Elevated) => {
                            warn_color
                        }
                        _ => muted,
                    };
                    let pair_btn = pkt.pair_id.and_then(|pair_id| {
                        peer_map
                            .get(&pair_id)
                            .and_then(|list| list.iter().copied().find(|(id, _)| *id != pid))
                    });
                    let row_bg = if is_selected {
                        active_bg
                    } else if is_paired {
                        pair_bg
                    } else {
                        match pkt.direction {
                            Direction::Error => pal.red_bg,
                            Direction::Retransmission => pal.amber_bg,
                            _ => bg,
                        }
                    };

                    // Build lightweight 12px hairline bracket rail (┌ / │ / ├ / └, no circles)
                    let mut rail_cell = div().relative().w(px(12.)).h_full().flex_shrink_0();
                    if let Some((bs, be)) = bracket_span {
                        if ri == bs {
                            rail_cell = rail_cell
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(4.))
                                        .top(px(14.))
                                        .bottom_0()
                                        .w(px(1.5))
                                        .bg(bracket_line_col),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(4.))
                                        .top(px(14.))
                                        .w(px(6.))
                                        .h(px(1.5))
                                        .bg(bracket_line_col),
                                );
                        } else if ri == be {
                            rail_cell = rail_cell
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(4.))
                                        .top_0()
                                        .h(px(15.5))
                                        .w(px(1.5))
                                        .bg(bracket_line_col),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(4.))
                                        .top(px(14.))
                                        .w(px(6.))
                                        .h(px(1.5))
                                        .bg(bracket_line_col),
                                );
                        } else if ri > bs && ri < be {
                            rail_cell = rail_cell
                                .child(
                                    div()
                                        .absolute()
                                        .left(px(4.))
                                        .top_0()
                                        .bottom_0()
                                        .w(px(1.5))
                                        .bg(bracket_line_col),
                                )
                                .when(is_cont, |el| {
                                    el.child(
                                        div()
                                            .absolute()
                                            .left(px(5.5))
                                            .top(px(14.))
                                            .w(px(4.5))
                                            .h(px(1.5))
                                            .bg(bracket_line_col),
                                    )
                                });
                        }
                    }

                    let drag_flow_id = flow.id;
                    let drag_frame_no = pkt.frame_no;
                    let drag_summary = display_summary.clone();
                    let summary_color = if is_ack {
                        pal.faint
                    } else if is_cont {
                        muted
                    } else {
                        pal.fg
                    };
                    timeline = timeline.child(
                        h_flex()
                            .id(("pkt-row", pid.0))
                            .h(px(30.))
                            .pl_2()
                            .pr_6()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(border)
                            .bg(row_bg)
                            .hover(|s| {
                                if is_selected {
                                    s.bg(active_bg)
                                } else {
                                    s.bg(pal.surface_hover)
                                }
                            })
                            .cursor_pointer()
                            .on_drag(
                                AiDragPayload::Packet {
                                    flow_id: drag_flow_id,
                                    packet_id: pid,
                                    frame_no: drag_frame_no,
                                    summary: drag_summary,
                                },
                                move |payload, cursor_offset, _window, cx| {
                                    cx.new(|_| AiDragPreview {
                                        payload: payload.clone(),
                                        dark,
                                        cursor_offset,
                                    })
                                },
                            )
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.select_packet(pid, cx);
                            }))
                            .child(rail_cell)
                            .child(
                                div()
                                    .w(px(48.))
                                    .flex_shrink_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(if is_ack { pal.faint } else { muted })
                                    .child(SharedString::from(format!("#{}", pkt.frame_no))),
                            )
                            .child(
                                div()
                                    .w(px(68.))
                                    .flex_shrink_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(if is_ack { pal.faint } else { muted })
                                    .child(SharedString::from(ts_text)),
                            )
                            .child(
                                div()
                                    .id(("pkt-dir", pid.0))
                                    .w(px(24.))
                                    .flex_shrink_0()
                                    .flex()
                                    .justify_center()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(if is_ack { pal.faint } else { glyph_color })
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(route_tip.clone()).build(window, cx)
                                    })
                                    .child(pkt.direction.glyph()),
                            )
                            .child(
                                div()
                                    .w(px(48.))
                                    .flex_shrink_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(if is_ack { pal.faint } else { muted })
                                    .text_right()
                                    .child(SharedString::from(format!("{}B", pkt.wire_len))),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(summary_color)
                                    .child(SharedString::from(display_summary)),
                            )
                            .when_some(pair_btn, |el, (peer_id, peer_no)| {
                                el.child(
                                    div()
                                        .id(("pair-jump", pid.0))
                                        .flex_shrink_0()
                                        .truncate()
                                        .px(px(6.))
                                        .py(px(2.))
                                        .rounded(tokens::RADIUS_SM)
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .cursor_pointer()
                                        .hover(|s| s.bg(pal.surface_hover).text_color(pal.fg))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.select_packet(peer_id, cx);
                                        }))
                                        .child(SharedString::from(format!("↔ #{peer_no}"))),
                                )
                            })
                            .child(
                                h_flex()
                                    .w(px(wf_col_w))
                                    .flex_shrink_0()
                                    .gap(px(8.))
                                    .items_center()
                                    .child(
                                        div()
                                            .w(px(56.))
                                            .flex_shrink_0()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_right()
                                            .text_color(delta_text_color)
                                            .child(SharedString::from(delta_text)),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .w(px(heat_track_w))
                                            .h(px(6.))
                                            .flex_shrink_0()
                                            .rounded(tokens::RADIUS_XS)
                                            .bg(bar_track_bg)
                                            .child(
                                                div()
                                                    .absolute()
                                                    .top_0()
                                                    .left_0()
                                                    .w(px(heat_w))
                                                    .h(px(6.))
                                                    .rounded(tokens::RADIUS_XS)
                                                    .bg(heat_color),
                                            ),
                                    ),
                            ),
                    );
                }

                if total_in_stage > pkt_limit {
                    let hidden = total_in_stage - pkt_limit;
                    let hint = if self.capture_running {
                        format!(
                            "仅渲染最新 {pkt_limit} / 共 {total_in_stage} 个包（已折叠更早的 {hidden} 个包以保证流畅）"
                        )
                    } else {
                        format!(
                            "已显示 {pkt_limit} / 共 {total_in_stage} 个包（剩余 {hidden} 个包未展开）"
                        )
                    };
                    timeline = timeline.child(
                        h_flex()
                            .id(("stage-more", sid.0))
                            .h(px(32.))
                            .px_4()
                            .justify_between()
                            .items_center()
                            .border_b_1()
                            .border_color(border)
                            .bg(pal.shell)
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(hint)),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(
                                        Button::new(("stage-load-more", sid.0))
                                            .outline()
                                            .small()
                                            .label(crate::i18n::tr("加载更多 (+200)"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.timeflow_pkt_limit =
                                                    this.timeflow_pkt_limit.saturating_add(200);
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new(("stage-load-all", sid.0))
                                            .ghost()
                                            .small()
                                            .label(crate::i18n::tr("显示全部"))
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                this.timeflow_pkt_limit = total_in_stage;
                                                cx.notify();
                                            })),
                                    ),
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
                            .bg(pal.red_bg)
                            .child(
                                div()
                                    .w(px(34.))
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(err_color)
                                    .child("┄┄┄"),
                            )
                            .child(
                                div()
                                    .w(px(72.))
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(err_color)
                                    .child(SharedString::from(brk_ts)),
                            )
                            .child(
                                div()
                                    .w(px(16.))
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(err_color)
                                    .child("✕"),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(err_color)
                                    .child(SharedString::from(brk.summary.clone())),
                            ),
                    );
                }
            }
        }

        let server_ip = flow.key.server.ip.to_string();
        let show_distinct_service = !service_name.is_empty() && service_name != server_ip;
        let proto_label = flow.app_proto.label();
        let meta_stats = format!(
            "{} · {} pkts",
            format_duration_ns(flow.duration_ns()),
            flow.packet_count()
        );
        let client_ep_str = flow.key.client.to_string();
        let server_ep_str = flow.key.server.to_string();
        let (dir_arrow, dir_arrow_col) = match selected_from_client {
            Some(true) => ("→", out_color),
            Some(false) => ("←", in_color),
            None => ("↔", muted),
        };
        let hide_ack_active = self.timeflow_hide_pure_ack;
        let hide_ack_tip = self.t("timeflow.hide_ack_tip");
        let tx_tab_label = format!("{} ({tx_count})", self.t("timeflow.view.transactions"));
        let _ = flow_summary;

        v_flex()
            .size_full()
            .min_w_0()
            .overflow_hidden()
            .bg(bg)
            .child(
                h_flex()
                    .h(px(36.))
                    .px_3()
                    .gap(tokens::SPACE_1_5)
                    .min_w_0()
                    .overflow_hidden()
                    .justify_between()
                    .items_center()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .id("pane-drag-timeflow")
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .cursor_grab()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    this.dragging_pane = Some(PaneKind::Timeflow);
                                    cx.notify();
                                }),
                            )
                            .on_drag(
                                PaneDragPayload(PaneKind::Timeflow),
                                |payload, cursor_offset, _, cx| {
                                    cx.new(|_| PaneDragPreview {
                                        pane: payload.0,
                                        cursor_offset,
                                    })
                                },
                            )
                            .child(wf_icon_colored(
                                IconName::GripVertical,
                                tokens::ICON_XS,
                                muted,
                            ))
                            .when(show_distinct_service, |el| {
                                el.child(
                                    div()
                                        .max_w(px(150.))
                                        .truncate()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(service_name.clone())),
                                )
                            })
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_1)
                                    .items_center()
                                    .child(
                                        div()
                                            .size(px(6.))
                                            .flex_shrink_0()
                                            .rounded_full()
                                            .bg(out_color),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(if selected_from_client == Some(true) {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if selected_from_client == Some(true) {
                                                out_color
                                            } else {
                                                pal.fg
                                            })
                                            .child(SharedString::from(client_ep_str)),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(dir_arrow_col)
                                            .child(dir_arrow),
                                    )
                                    .child(
                                        div()
                                            .size(px(6.))
                                            .flex_shrink_0()
                                            .rounded_full()
                                            .bg(in_color),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(if selected_from_client == Some(false) {
                                                FontWeight::SEMIBOLD
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if selected_from_client == Some(false) {
                                                in_color
                                            } else {
                                                pal.fg
                                            })
                                            .child(SharedString::from(server_ep_str)),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(5.))
                                    .py(px(1.))
                                    .rounded(tokens::RADIUS_SM)
                                    .border_1()
                                    .border_color(border)
                                    .bg(pal.surface)
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.blue)
                                    .child(proto_label),
                            )
                            .when_some(linked_dns_flow, |el, (dns_id, dns_dur)| {
                                el.child(
                                    div()
                                        .id("btn-jump-dns")
                                        .flex_shrink_0()
                                        .px(px(5.))
                                        .py(px(1.))
                                        .rounded(tokens::RADIUS_SM)
                                        .border_1()
                                        .border_color(pal.blue_bd)
                                        .bg(pal.blue_bg)
                                        .cursor_pointer()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.blue)
                                        .hover(|s| s.bg(pal.surface_hover))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.select_flow(dns_id, cx);
                                        }))
                                        .child(SharedString::from(format!("DNS · {dns_dur}"))),
                                )
                            })
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(meta_stats)),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .when(tx_count > 0, |el| {
                                el.child(
                                    segmented_track(pal)
                                        .child(
                                            segmented_item(
                                                "tf-mode-packets",
                                                self.t("timeflow.view.packets"),
                                                active_tf_mode == "packets",
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _window, cx| {
                                                    this.timeflow_view_mode = "packets";
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            segmented_item(
                                                "tf-mode-transactions",
                                                tx_tab_label.clone(),
                                                active_tf_mode == "transactions",
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _window, cx| {
                                                    this.timeflow_view_mode = "transactions";
                                                    cx.notify();
                                                }),
                                            ),
                                        ),
                                )
                            })
                            .when(active_tf_mode == "packets", |el| {
                                el.child(
                                    div()
                                        .id("btn-hide-ack")
                                        .h(px(26.))
                                        .px(px(7.))
                                        .flex()
                                        .items_center()
                                        .rounded(tokens::RADIUS_MD)
                                        .border_1()
                                        .border_color(if hide_ack_active {
                                            pal.blue_bd
                                        } else {
                                            border
                                        })
                                        .bg(if hide_ack_active {
                                            pal.blue_bg
                                        } else {
                                            pal.surface
                                        })
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(if hide_ack_active { pal.blue } else { pal.fg })
                                        .hover(|s| s.bg(pal.surface_hover))
                                        .tooltip(move |window, cx| {
                                            Tooltip::new(hide_ack_tip).build(window, cx)
                                        })
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.timeflow_hide_pure_ack =
                                                !this.timeflow_hide_pure_ack;
                                            cx.notify();
                                        }))
                                        .child(self.t("timeflow.hide_ack")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-follow-stream")
                                    .h(px(26.))
                                    .px(px(7.))
                                    .flex()
                                    .items_center()
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(border)
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg)
                                    .hover(|s| s.bg(pal.surface_hover))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.follow_stream_open = true;
                                        cx.notify();
                                    }))
                                    .child(self.t("detail.follow_stream")),
                            )
                            .child(
                                div()
                                    .id("btn-tcp-trend")
                                    .h(px(26.))
                                    .px(px(7.))
                                    .flex()
                                    .items_center()
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(border)
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg)
                                    .hover(|s| s.bg(pal.surface_hover))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.tcp_trend_open = true;
                                        cx.notify();
                                    }))
                                    .child(self.t("detail.trend")),
                            )
                            .child(
                                div()
                                    .id("time-mode")
                                    .h(px(26.))
                                    .px(px(7.))
                                    .flex()
                                    .items_center()
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(border)
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(pal.fg)
                                    .hover(|s| s.bg(pal.surface_hover))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.time_mode = next_time_mode(this.time_mode);
                                        cx.notify();
                                    }))
                                    .child(time_mode_label(self.time_mode)),
                            ),
                    ),
            )
            .child(if active_tf_mode == "transactions" {
                h_flex()
                    .h(px(28.))
                    .pl_3()
                    .pr_6()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(border)
                    .bg(pal.shell)
                    .text_size(tokens::FONT_CAPTION)
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(muted)
                    .child(
                        div()
                            .w(px(46.))
                            .flex_shrink_0()
                            .truncate()
                            .child(self.t("timeflow.col.tx")),
                    )
                    .child(
                        div()
                            .w(px(64.))
                            .flex_shrink_0()
                            .truncate()
                            .child(self.t("timeflow.col.method")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .child(self.t("timeflow.col.path")),
                    )
                    .child(
                        div()
                            .w(px(74.))
                            .flex_shrink_0()
                            .flex()
                            .justify_center()
                            .child(self.t("timeflow.col.status")),
                    )
                    .child(
                        div()
                            .w(px(58.))
                            .flex_shrink_0()
                            .truncate()
                            .text_right()
                            .child(self.t("timeflow.col.size")),
                    )
                    .child(
                        div()
                            .w(px(122.))
                            .flex_shrink_0()
                            .truncate()
                            .text_right()
                            .child(self.t("timeflow.col.duration")),
                    )
            } else {
                h_flex()
                    .h(px(28.))
                    .pl_2()
                    .pr_6()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(border)
                    .bg(pal.shell)
                    .text_size(tokens::FONT_CAPTION)
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(muted)
                    .child(div().w(px(12.)).flex_shrink_0())
                    .child(
                        div()
                            .w(px(48.))
                            .flex_shrink_0()
                            .truncate()
                            .child(self.t("detail.col_seq")),
                    )
                    .child(
                        div()
                            .w(px(68.))
                            .flex_shrink_0()
                            .truncate()
                            .child(self.t("detail.col_time")),
                    )
                    .child(
                        div()
                            .w(px(24.))
                            .flex_shrink_0()
                            .flex()
                            .justify_center()
                            .child(self.t("detail.col_dir")),
                    )
                    .child(
                        div()
                            .w(px(48.))
                            .flex_shrink_0()
                            .truncate()
                            .text_right()
                            .child(self.t("detail.col_len")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .child(self.t("detail.col_summary")),
                    )
                    .child(
                        div()
                            .w(px(122.))
                            .flex_shrink_0()
                            .truncate()
                            .text_right()
                            .child(self.t("detail.col_delta")),
                    )
            })
            .child({
                const MAX_TF_DOTS: usize = 36;
                let mut tf_items: Vec<&DecodedPacket> = Vec::new();
                for st in &flow.stages {
                    for p in &st.packets {
                        tf_items.push(p);
                    }
                }
                let tf_rail = if tf_items.is_empty() {
                    None
                } else {
                    let n = tf_items.len();
                    let dot_count = n.min(MAX_TF_DOTS);
                    let mut pill = v_flex()
                        .id("timeflow-dot-rail")
                        .relative()
                        .w(px(14.))
                        .py(px(5.))
                        .items_center()
                        .justify_center()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(border)
                        .bg(pal.surface);
                    for di in 0..dot_count {
                        let idx = if dot_count <= 1 {
                            0
                        } else {
                            di * (n - 1) / (dot_count - 1)
                        };
                        let target_pkt = tf_items[idx];
                        let target_pid = target_pkt.id;
                        let is_sel = selected_pkt_id == Some(target_pid);
                        let is_hovered = self.hovered_tf_dot == Some(di);
                        let tip_label = format!(
                            "#{} · +{} · {}",
                            target_pkt.frame_no,
                            format_duration_ns(target_pkt.rel_ns),
                            target_pkt.summary
                        );
                        let ratio = if dot_count <= 1 {
                            0.0_f32
                        } else {
                            di as f32 / (dot_count - 1) as f32
                        };
                        let dot_sz = if is_sel || is_hovered {
                            px(6.)
                        } else {
                            px(3.5)
                        };
                        let dot_bg = if is_sel {
                            pal.fg
                        } else if is_hovered {
                            pal.brand
                        } else {
                            match target_pkt.direction {
                                Direction::Error => err_color,
                                Direction::Retransmission => warn_color,
                                Direction::Outbound => out_color,
                                Direction::Inbound => in_color,
                            }
                        };
                        pill = pill.child(
                            div()
                                .id(("tf-dot", di))
                                .relative()
                                .w(px(12.))
                                .h(px(6.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .on_hover(cx.listener(move |this, hovered: &bool, _window, cx| {
                                    if *hovered {
                                        this.hovered_tf_dot = Some(di);
                                    } else if this.hovered_tf_dot == Some(di) {
                                        this.hovered_tf_dot = None;
                                    }
                                    cx.notify();
                                }))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    let max_y = this.timeflow_scroll.max_offset().y;
                                    this.timeflow_scroll
                                        .set_offset(point(px(0.), -(max_y * ratio)));
                                    this.select_packet(target_pid, cx);
                                }))
                                .child(
                                    div()
                                        .w(dot_sz)
                                        .h(dot_sz)
                                        .rounded(tokens::RADIUS_XS)
                                        .bg(dot_bg),
                                )
                                .when(is_hovered, |el| {
                                    el.child(
                                        div()
                                            .absolute()
                                            .right(px(18.))
                                            .w(px(250.))
                                            .px_2()
                                            .py(px(4.))
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(pal.border_strong)
                                            .bg(pal.surface)
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.fg)
                                            .truncate()
                                            .child(SharedString::from(tip_label)),
                                    )
                                }),
                        );
                    }
                    Some(
                        v_flex()
                            .h_full()
                            .justify_center()
                            .flex_shrink_0()
                            .pr_1()
                            .child(pill),
                    )
                };
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .items_stretch()
                    .child(timeline)
                    .when_some(tf_rail, |el, rail| el.child(rail))
            })
    }

    fn render_packet(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let bg = pal.workspace;
        let border = pal.border;
        let muted = pal.muted;
        let mono = cx.theme().mono_font_family.clone();
        let active_bg = pal.surface_selected;

        let Some(pkt) = self.current_packet() else {
            return v_flex().size_full().bg(bg);
        };
        let deep = self.current_flow_deep();
        let payload_inspect = deep.and_then(|d| {
            d.packet_payload_for_side(pkt, self.payload_side_override)
                .or_else(|| {
                    self.selected_tx_index
                        .and_then(|idx| d.transaction_payload_for(idx, self.payload_side_override))
                })
        });
        let extra_layers: Vec<LayerNode> = deep
            .map(|d| d.extra_layers_for_packet(pkt.id))
            .unwrap_or_default();
        let peer_info = self
            .current_flow()
            .and_then(|f| f.find_peer(pkt.id))
            .map(|p| (p.id, p.frame_no));
        let curl_cmd = payload_inspect
            .as_ref()
            .and_then(|p| p.curl.clone())
            .or_else(|| self.current_flow().and_then(|f| build_curl_command(f, pkt)));

        let reassembled_hex = deep.and_then(|d| d.reassembled_bytes_for_packet(pkt));
        let decrypted_hex = deep
            .and_then(|d| d.decrypted_by_packet.get(&pkt.id).map(Vec::as_slice))
            .filter(|b| !b.is_empty());
        let active_hex_source: &'static str = match self.packet_hex_source {
            "decrypted" if decrypted_hex.is_some() => "decrypted",
            "reassembled" if reassembled_hex.is_some() => "reassembled",
            _ => "frame",
        };
        let (hex_bytes, hex_source_desc): (&[u8], Option<String>) = match active_hex_source {
            "decrypted" => (
                decrypted_hex.unwrap_or(&pkt.raw_bytes),
                Some(format!(
                    "{} · {} B",
                    deep.and_then(|d| d.decrypted_cipher).unwrap_or("Decrypted"),
                    decrypted_hex.map(|b| b.len()).unwrap_or(0)
                )),
            ),
            "reassembled" => match &reassembled_hex {
                Some((slice, lbl)) => (*slice, Some(lbl.clone())),
                None => (&pkt.raw_bytes, None),
            },
            _ => (&pkt.raw_bytes, None),
        };
        let has_extra_hex_tabs = reassembled_hex.is_some() || decrypted_hex.is_some();
        let raw_hex = format_raw_hex(hex_bytes);
        let pkt_no = pkt.frame_no;
        let header_title = format!(
            "#{} · +{} · {}B",
            pkt.frame_no,
            format_duration_ns(pkt.rel_ns),
            pkt.wire_len
        );
        let active_focus = self.selection.active_hex_focus();
        let focus_range = if active_hex_source == "frame" {
            active_focus.map(|f| f.range)
        } else {
            None
        };
        let focus_label = if let Some(desc) = hex_source_desc {
            desc
        } else {
            active_focus.map(|f| f.label.clone()).unwrap_or_else(|| {
                crate::tr_fmt!(
                    "Hex ({} B) · 点击字段或字节联动高亮",
                    "Hex ({} B) · Click field or byte to highlight",
                    pkt.raw_bytes.len()
                )
            })
        };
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

        // 统一诊断提示条（与中栏 TIMEFLOW 和专家信息同源：RST / TLS / DNS / HTTP 4xx-5xx / 重传 / ≥100ms 延迟 / ≥500ms 卡顿）
        let flow_dur_ns = self.current_flow().map(|f| f.duration_ns()).unwrap_or(0);
        for finding in diagnose_packet(pkt, flow_dur_ns) {
            let is_err = finding.severity == ExpertSeverity::Error;
            let (a_fg, a_bg, a_bd, a_icon) = if is_err {
                (pal.red, pal.red_bg, pal.red_bd, IconName::CircleAlert)
            } else {
                (
                    pal.amber,
                    pal.amber_bg,
                    pal.amber_bd,
                    IconName::TriangleAlert,
                )
            };
            tree = tree.child(
                h_flex()
                    .h(tokens::CONTROL_H_MD)
                    .px(tokens::SPACE_3)
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(a_bd)
                    .bg(a_bg)
                    .child(wf_icon_colored(a_icon, tokens::ICON_SM, a_fg))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(a_fg)
                            .child(SharedString::from(finding.title)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(a_fg)
                            .child(SharedString::from(finding.detail)),
                    ),
            );
        }

        // Wireshark 风格帧概览卡片：汇总方向、真实源→目标流向、协议、时间偏移、线长/捕获长度与关联进程
        let pkt_route = self.current_flow().map(|f| packet_endpoints(f, pkt));
        let from_client = pkt_route
            .map(|(_, _, fc)| fc)
            .unwrap_or(pkt.direction != Direction::Inbound);
        let dir_label = format!(
            "{} {}",
            pkt.direction.glyph(),
            match pkt.direction {
                Direction::Outbound => crate::i18n::tr("出站 (Client → Server)"),
                Direction::Inbound => crate::i18n::tr("入站 (Server → Client)"),
                Direction::Retransmission => {
                    if from_client {
                        crate::i18n::tr("重传 (Client → Server)")
                    } else {
                        crate::i18n::tr("重传 (Server → Client)")
                    }
                }
                Direction::Error => {
                    if from_client {
                        crate::i18n::tr("异常 (Client → Server)")
                    } else {
                        crate::i18n::tr("异常 (Server → Client)")
                    }
                }
            }
        );
        let dir_color = match pkt.direction {
            Direction::Outbound => pal.blue,
            Direction::Inbound => pal.green,
            Direction::Retransmission => pal.amber,
            Direction::Error => pal.red,
        };
        let abs_ts_text = format_timestamp(
            pkt.timestamp_ns,
            pkt.rel_ns,
            pkt.delta_prev_ns,
            TimeDisplayMode::AbsoluteWallClock,
        );
        let rel_ts_text = format!("+{}", format_duration_ns(pkt.rel_ns));
        let delta_ts_text = format!("+{}", format_duration_ns(pkt.delta_prev_ns));
        let len_text = crate::tr_fmt!(
            "{} B / 捕获 {} B",
            "{} B / captured {} B",
            pkt.wire_len,
            pkt.raw_bytes.len()
        );
        let flow_ctx_info = self.current_flow().map(|f| {
            let proc_str = f
                .process
                .as_ref()
                .map(|p| format!("{} (PID {})", p.name, p.pid));
            let svc = if !f.service_name.is_empty() {
                f.service_name.clone()
            } else {
                f.key.server.ip.to_string()
            };
            (f.app_proto.label(), svc, proc_str)
        });
        tree = tree.child(
            v_flex()
                .px_3()
                .py_2()
                .gap_1()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(border)
                .bg(pal.shell)
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(SharedString::from(crate::tr_fmt!(
                                    "Frame #{} 概览",
                                    "Frame #{} Overview",
                                    pkt.frame_no
                                ))),
                        )
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(dir_color)
                                .font_weight(FontWeight::MEDIUM)
                                .child(dir_label),
                        ),
                )
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.fg)
                        .child(SharedString::from(pkt.summary.clone())),
                )
                .when_some(pkt_route, |el, (src_ep, dst_ep, is_client_src)| {
                    let src_dot_col = if is_client_src { pal.blue } else { pal.green };
                    let dst_dot_col = if is_client_src { pal.green } else { pal.blue };
                    let arrow_col = if is_client_src { pal.blue } else { pal.green };
                    el.child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .w(px(58.))
                                    .flex_shrink_0()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(self.t("packet.route_label")),
                            )
                            .child(
                                h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(tokens::SPACE_1_5)
                                    .items_center()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .child(
                                        div()
                                            .size(px(6.))
                                            .flex_shrink_0()
                                            .rounded_full()
                                            .bg(src_dot_col),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(SharedString::from(src_ep.to_string())),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(arrow_col)
                                            .child("→"),
                                    )
                                    .child(
                                        div()
                                            .size(px(6.))
                                            .flex_shrink_0()
                                            .rounded_full()
                                            .bg(dst_dot_col),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_color(pal.fg)
                                            .child(SharedString::from(dst_ep.to_string())),
                                    ),
                            ),
                    )
                })
                .when_some(flow_ctx_info, |el, (proto_lbl, svc_text, proc_opt)| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .w(px(58.))
                                    .flex_shrink_0()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(crate::i18n::tr("会话")),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(format!("{proto_lbl} · {svc_text}"))),
                            ),
                    )
                    .when_some(proc_opt, |el2, p_txt| {
                        el2.child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .w(px(58.))
                                        .flex_shrink_0()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(crate::i18n::tr("进程")),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(p_txt)),
                                ),
                        )
                    })
                })
                .child({
                    let lat_level = classify_latency(pkt.delta_prev_ns);
                    let (delta_col, delta_weight) = match lat_level {
                        LatencyLevel::Severe => (pal.red, FontWeight::SEMIBOLD),
                        LatencyLevel::Elevated => (pal.amber, FontWeight::SEMIBOLD),
                        LatencyLevel::Normal => (pal.fg, FontWeight::NORMAL),
                    };
                    let share_tag = latency_share_pct(pkt.delta_prev_ns, flow_dur_ns)
                        .filter(|&pct| pct >= 15)
                        .map(|pct| crate::tr_fmt!("占 {pct}%", "{pct}% of flow"));

                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .w(px(58.))
                                .flex_shrink_0()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(crate::i18n::tr("时间")),
                        )
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .flex_wrap()
                                .items_center()
                                .gap(tokens::SPACE_1_5)
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .child(
                                    div()
                                        .text_color(pal.fg)
                                        .child(SharedString::from(format!("Δ0 {rel_ts_text}"))),
                                )
                                .child(div().text_color(pal.faint).child("·"))
                                .child(
                                    div()
                                        .font_weight(delta_weight)
                                        .text_color(delta_col)
                                        .child(SharedString::from(format!("Δt {delta_ts_text}"))),
                                )
                                .when_some(share_tag, |el, tag| {
                                    let (tag_fg, tag_bg, tag_bd) = match lat_level {
                                        LatencyLevel::Severe => (pal.red, pal.red_bg, pal.red_bd),
                                        LatencyLevel::Elevated => {
                                            (pal.amber, pal.amber_bg, pal.amber_bd)
                                        }
                                        LatencyLevel::Normal => {
                                            (pal.muted, pal.surface, pal.border)
                                        }
                                    };
                                    el.child(
                                        pill_badge(tag, tag_fg, tag_bg, tag_bd)
                                            .font_family(mono.clone()),
                                    )
                                })
                                .child(div().text_color(pal.faint).child("·"))
                                .child(
                                    div()
                                        .text_color(muted)
                                        .child(SharedString::from(abs_ts_text)),
                                ),
                        )
                })
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .w(px(58.))
                                .flex_shrink_0()
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(crate::i18n::tr("长度")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(pal.fg)
                                .child(SharedString::from(len_text)),
                        )
                        .when_some(peer_info, |el, (peer_id, peer_no)| {
                            el.child(
                                div()
                                    .id("overview-peer-jump")
                                    .flex_shrink_0()
                                    .px(px(6.))
                                    .py(px(1.))
                                    .rounded(tokens::RADIUS_SM)
                                    .border_1()
                                    .border_color(border)
                                    .bg(pal.surface)
                                    .cursor_pointer()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.blue)
                                    .hover(|s| s.bg(pal.surface_hover))
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        this.select_packet(peer_id, cx);
                                    }))
                                    .child(SharedString::from(format!("↔ #{peer_no}"))),
                            )
                        }),
                ),
        );

        // 结构化载荷查看器（自动解析 HTTP/1.1 chunked+gzip、解密后 HTTP/2 HPACK、JSON / Form / Multipart / Headers）
        if let Some(ref inspect) = payload_inspect {
            tree = tree.child(self.render_payload_inspector_card(
                pkt.id,
                inspect,
                pal,
                dark,
                mono.clone(),
                cx,
            ));
        }

        // 内层在上、外层在下（已解密/已重组 L7 → 原生 L7 → L4 TCP/UDP → L3 IP → L2 Ethernet → L1 Frame）
        let mut combined_layers: Vec<(usize, &LayerNode, bool)> =
            Vec::with_capacity(extra_layers.len() + pkt.layers.len());
        for (ei, layer) in extra_layers.iter().enumerate() {
            combined_layers.push((10_000 + ei, layer, true));
        }
        for (orig_idx, layer) in pkt.layers.iter().enumerate() {
            combined_layers.push((orig_idx, layer, false));
        }

        for (display_idx, (layer_uid, layer, is_extra)) in combined_layers.into_iter().enumerate() {
            let level = layer.level;
            let layer_source = layer.source;
            let layer_anomaly = layer.fields.iter().find_map(|f| {
                classify_field_anomaly(&layer.title, &f.name, &f.value, pkt.direction)
            });
            let has_anomaly = layer_anomaly.is_some();
            let anomaly_is_err = layer_anomaly.is_some_and(|(is_err, _)| is_err);
            // 若该层存在异常且用户未手动折叠，优先展开以便排障
            let open = if has_anomaly && !self.toggled_layers.contains(&level) {
                true
            } else if is_extra {
                self.is_layer_open(0, level)
            } else {
                self.is_layer_open(layer_uid, level)
            };
            let l_range = layer.byte_range;
            let l_label = format!("{} · {}", level.label(), layer.title);
            let is_layer_focused =
                matches!(layer_source, ByteSource::Frame) && focus_range == Some(l_range);
            let (layer_fg, layer_bg, layer_bd) = layer_badge_colors(level, dark);
            let card_border = if has_anomaly {
                if anomaly_is_err {
                    pal.red_bd
                } else {
                    pal.amber
                }
            } else if matches!(layer_source, ByteSource::Decrypted { .. }) {
                pal.green_bd
            } else {
                border
            };
            let hdr_bg = if is_layer_focused {
                active_bg
            } else if has_anomaly {
                if anomaly_is_err {
                    pal.red_bg
                } else {
                    pal.amber_bg
                }
            } else if matches!(layer_source, ByteSource::Decrypted { .. }) {
                pal.green_bg
            } else {
                cx.theme().sidebar
            };

            let mut card = v_flex()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(card_border)
                .child(
                    h_flex()
                        .id(("layer-hdr", layer_uid))
                        .px_2()
                        .py_1()
                        .justify_between()
                        .when(open, |el| el.rounded_t(tokens::RADIUS_SM))
                        .when(!open, |el| el.rounded(tokens::RADIUS_SM))
                        .bg(hdr_bg)
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.toggle_layer(level, cx);
                            match layer_source {
                                ByteSource::Frame => {
                                    this.packet_hex_source = "frame";
                                    this.pin_hex_range(l_range, l_label.clone(), cx);
                                }
                                ByteSource::Decrypted { .. } => {
                                    this.packet_hex_source = "decrypted";
                                    cx.notify();
                                }
                                ByteSource::Reassembled { .. } => {
                                    this.packet_hex_source = "reassembled";
                                    cx.notify();
                                }
                            }
                        }))
                        .child(
                            h_flex()
                                .gap_2()
                                .min_w_0()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(if open { "▾" } else { "▸" }),
                                )
                                .child(
                                    div()
                                        .px(px(5.))
                                        .rounded(tokens::RADIUS_SM)
                                        .border_1()
                                        .border_color(layer_bd)
                                        .bg(layer_bg)
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(layer_fg)
                                        .child(level.label()),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(SharedString::from(layer.title.clone())),
                                )
                                .when_some(layer_anomaly, |el, (is_err, tag)| {
                                    el.child(
                                        div()
                                            .flex_shrink_0()
                                            .px(px(5.))
                                            .rounded(tokens::RADIUS_SM)
                                            .bg(if is_err { pal.red_bg } else { pal.amber_bg })
                                            .border_1()
                                            .border_color(if is_err {
                                                pal.red_bd
                                            } else {
                                                pal.amber
                                            })
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(if is_err { pal.red } else { pal.amber })
                                            .child(tag),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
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
                    let fsrc = field.source;
                    let flabel = format!("{} · {}: {}", level.label(), field.name, field.value);
                    let f_focused = matches!(fsrc, ByteSource::Frame) && focus_range == Some(fr);
                    let field_anom = classify_field_anomaly(
                        &layer.title,
                        &field.name,
                        &field.value,
                        pkt.direction,
                    );
                    let row_bg = if f_focused {
                        active_bg
                    } else if let Some((is_err, _)) = field_anom {
                        if is_err { pal.red_bg } else { pal.amber_bg }
                    } else {
                        bg
                    };
                    let val_color = if let Some((is_err, _)) = field_anom {
                        if is_err { pal.red } else { pal.amber }
                    } else {
                        pal.fg
                    };

                    let is_long_field = field.value.len() > 40 || field.value.contains('\n');
                    if is_long_field {
                        let copy_val = field.value.clone();
                        card = card.child(
                            v_flex()
                                .id(("field-row", layer_uid * 1000 + fi))
                                .px_3()
                                .py(px(4.))
                                .gap(px(2.))
                                .border_t_1()
                                .border_color(border)
                                .bg(row_bg)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _window, cx| match fsrc {
                                    ByteSource::Frame => {
                                        this.packet_hex_source = "frame";
                                        this.pin_hex_range(fr, flabel.clone(), cx);
                                    }
                                    ByteSource::Decrypted { .. } => {
                                        this.packet_hex_source = "decrypted";
                                        cx.notify();
                                    }
                                    ByteSource::Reassembled { .. } => {
                                        this.packet_hex_source = "reassembled";
                                        cx.notify();
                                    }
                                }))
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_COMPACT)
                                                        .text_color(if field_anom.is_some() {
                                                            val_color
                                                        } else {
                                                            muted
                                                        })
                                                        .child(SharedString::from(
                                                            field.name.clone(),
                                                        )),
                                                )
                                                .when_some(field_anom, |el, (is_err, tag)| {
                                                    el.child(
                                                        div()
                                                            .px(px(4.))
                                                            .rounded(tokens::RADIUS_XS)
                                                            .border_1()
                                                            .border_color(if is_err {
                                                                pal.red_bd
                                                            } else {
                                                                pal.amber
                                                            })
                                                            .text_size(tokens::FONT_COMPACT)
                                                            .text_color(val_color)
                                                            .child(tag),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .id(("field-copy", layer_uid * 1000 + fi))
                                                .flex_shrink_0()
                                                .px(px(5.))
                                                .rounded(tokens::RADIUS_XS)
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(muted)
                                                .cursor_pointer()
                                                .hover(|s| {
                                                    s.bg(pal.surface_hover).text_color(pal.fg)
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        copy_text_to_clipboard(&copy_val, cx);
                                                        this.update_status =
                                                            crate::i18n::tr("已复制字段完整值")
                                                                .to_string();
                                                        cx.notify();
                                                    },
                                                ))
                                                .child(crate::i18n::tr("复制")),
                                        ),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(if field_anom.is_some() {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(val_color)
                                        .child(SharedString::from(field.value.clone())),
                                ),
                        );
                    } else {
                        card = card.child(
                            h_flex()
                                .id(("field-row", layer_uid * 1000 + fi))
                                .px_3()
                                .py(px(3.))
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .border_t_1()
                                .border_color(border)
                                .bg(row_bg)
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _, _window, cx| match fsrc {
                                    ByteSource::Frame => {
                                        this.packet_hex_source = "frame";
                                        this.pin_hex_range(fr, flabel.clone(), cx);
                                    }
                                    ByteSource::Decrypted { .. } => {
                                        this.packet_hex_source = "decrypted";
                                        cx.notify();
                                    }
                                    ByteSource::Reassembled { .. } => {
                                        this.packet_hex_source = "reassembled";
                                        cx.notify();
                                    }
                                }))
                                .child(
                                    h_flex()
                                        .gap(px(6.))
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(tokens::FONT_COMPACT)
                                                .text_color(if field_anom.is_some() {
                                                    val_color
                                                } else {
                                                    muted
                                                })
                                                .child(SharedString::from(field.name.clone())),
                                        )
                                        .when_some(field_anom, |el, (is_err, tag)| {
                                            el.child(
                                                div()
                                                    .px(px(4.))
                                                    .rounded(tokens::RADIUS_XS)
                                                    .border_1()
                                                    .border_color(if is_err {
                                                        pal.red_bd
                                                    } else {
                                                        pal.amber
                                                    })
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(val_color)
                                                    .child(tag),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(if field_anom.is_some() {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(val_color)
                                        .text_right()
                                        .child(SharedString::from(field.value.clone())),
                                ),
                        );
                    }
                }
            }
            let indent = (display_idx.min(4) as f32) * 10.0;
            tree = tree.child(
                div()
                    .pl(px(indent))
                    .when(display_idx > 0, |el| el.border_l_2().border_color(layer_bd))
                    .child(card),
            );
        }

        if payload_inspect.is_none()
            && let Some(ref preview) = pkt.payload_preview
            && !preview.trim().is_empty()
        {
            let truncated_preview = if preview.len() > 800 {
                let mut end = 800;
                while !preview.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}…", &preview[..end])
            } else {
                preview.clone()
            };
            tree = tree.child(
                v_flex()
                    .mt_1()
                    .px_3()
                    .py_2()
                    .gap_1()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(border)
                    .bg(pal.shell)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(muted)
                            .child(crate::i18n::tr("载荷预览 (Payload Preview)")),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.fg)
                            .child(SharedString::from(truncated_preview)),
                    ),
            );
        }

        // Bottom-docked Hex + ASCII grid（支持原始帧 / 重组流 / 解密明文多源切换，单次窗口化最多渲染 64 行 / 1024B 防掉帧）
        let all_hex_rows = build_hex_rows(hex_bytes);
        const MAX_HEX_ROWS: usize = 64;
        let total_hex_rows = all_hex_rows.len();
        let hex_start_row = if total_hex_rows <= MAX_HEX_ROWS {
            0
        } else if let Some(r) = focus_range {
            let center_row = r.start / 16;
            center_row
                .saturating_sub(MAX_HEX_ROWS / 2)
                .min(total_hex_rows - MAX_HEX_ROWS)
        } else {
            0
        };
        let hex_end_row = (hex_start_row + MAX_HEX_ROWS).min(total_hex_rows);
        let hex_truncated = total_hex_rows > MAX_HEX_ROWS;
        let hex_rows = &all_hex_rows[hex_start_row..hex_end_row];
        let mut hex_grid = v_flex()
            .id("hex-scroll")
            .h(px(190.))
            .overflow_y_scroll()
            .p_2()
            .gap(px(1.));

        for row in hex_rows {
            let addr = format!("{:04x}", row.base_offset);
            let mut byte_cells = h_flex().gap(px(1.5)).flex_shrink_0();
            let mut ascii_cells = h_flex().flex_shrink_0();
            for col in 0..16usize {
                if col == 8 {
                    byte_cells = byte_cells.child(div().w(px(5.)));
                }
                if let Some((offset, b)) = row.bytes.get(col).copied() {
                    let focused = focus_range.is_some_and(|r| r.contains(offset));
                    let cell_bg = if focused { pal.hex_focus } else { bg };
                    let hex_is_frame = active_hex_source == "frame";
                    byte_cells = byte_cells.child(
                        div()
                            .id(("hex-b", offset))
                            .w(px(15.))
                            .flex()
                            .justify_center()
                            .rounded(tokens::RADIUS_XS)
                            .bg(cell_bg)
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .when(hex_is_frame, |el| {
                                el.cursor_pointer().on_click(cx.listener(
                                    move |this, _, _window, cx| {
                                        if let Some(p) = this.current_packet()
                                            && let Some(hit) = p.resolve_hex_offset(offset)
                                        {
                                            this.pin_hex_range(hit.byte_range, hit.label(), cx);
                                        }
                                    },
                                ))
                            })
                            .child(SharedString::from(format!("{b:02x}"))),
                    );
                    ascii_cells = ascii_cells.child(
                        div()
                            .w(px(6.5))
                            .bg(cell_bg)
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(if focused {
                                cx.theme().foreground
                            } else {
                                muted
                            })
                            .child(SharedString::from(ascii_glyph(b).to_string())),
                    );
                } else {
                    byte_cells = byte_cells.child(div().w(px(15.)));
                    ascii_cells = ascii_cells.child(div().w(px(6.5)));
                }
            }
            hex_grid = hex_grid.child(
                h_flex()
                    .gap(tokens::SPACE_1_5)
                    .child(
                        div()
                            .w(px(32.))
                            .flex_shrink_0()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(muted)
                            .child(SharedString::from(addr)),
                    )
                    .child(byte_cells)
                    .child(ascii_cells),
            );
        }
        if hex_truncated {
            hex_grid = hex_grid.child(
                div()
                    .pt_1()
                    .font_family(mono.clone())
                    .text_size(tokens::FONT_COMPACT)
                    .text_color(muted)
                    .child(SharedString::from(format!(
                        "仅渲染 0x{:04x}–0x{:04x} / 共 {} 字节（大帧已窗口化防掉帧）",
                        hex_start_row * 16,
                        (hex_end_row * 16).min(hex_bytes.len()),
                        hex_bytes.len()
                    ))),
            );
        }

        v_flex()
            .size_full()
            .min_w_0()
            .overflow_hidden()
            .bg(bg)
            .child(
                h_flex()
                    .h(px(36.))
                    .px_3()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .child(
                        h_flex()
                            .id("pane-drag-packet")
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .cursor_grab()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    this.dragging_pane = Some(PaneKind::Packet);
                                    cx.notify();
                                }),
                            )
                            .on_drag(
                                PaneDragPayload(PaneKind::Packet),
                                |payload, cursor_offset, _, cx| {
                                    cx.new(|_| PaneDragPreview {
                                        pane: payload.0,
                                        cursor_offset,
                                    })
                                },
                            )
                            .child(wf_icon_colored(
                                IconName::GripVertical,
                                tokens::ICON_XS,
                                muted,
                            ))
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(SharedString::from(header_title)),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .when_some(curl_cmd, |el, cmd| {
                                el.child(
                                    Button::new("drawer-copy-curl")
                                        .ghost()
                                        .small()
                                        .label("cURL")
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            copy_text_to_clipboard(&cmd, cx);
                                            this.update_status = crate::tr_fmt!(
                                                "已复制 #{pkt_no} cURL",
                                                "Copied #{pkt_no} cURL"
                                            );
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                Button::new("drawer-copy-hex")
                                    .ghost()
                                    .small()
                                    .label("Hex")
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        copy_text_to_clipboard(&raw_hex, cx);
                                        this.update_status = crate::tr_fmt!(
                                            "已复制 #{pkt_no} Raw Hex",
                                            "Copied #{pkt_no} Raw Hex"
                                        );
                                        cx.notify();
                                    })),
                            )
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
            .child(tree)
            .child(
                v_flex()
                    .border_t_1()
                    .border_color(border)
                    .bg(cx.theme().sidebar)
                    .child(
                        h_flex()
                            .h(if has_extra_hex_tabs {
                                tokens::CONTROL_H_MD
                            } else {
                                px(26.)
                            })
                            .px_3()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .justify_between()
                            .border_b_1()
                            .border_color(border)
                            .when(has_extra_hex_tabs, |el| {
                                el.child(
                                    segmented_track(pal)
                                        .flex_shrink_0()
                                        .child(
                                            segmented_item(
                                                "hex-src-frame",
                                                self.t("hex.source.frame"),
                                                active_hex_source == "frame",
                                                pal,
                                            )
                                            .on_click(
                                                cx.listener(|this, _, _window, cx| {
                                                    this.packet_hex_source = "frame";
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .when(reassembled_hex.is_some(), |tr| {
                                            tr.child(
                                                segmented_item(
                                                    "hex-src-reassembled",
                                                    self.t("hex.source.reassembled"),
                                                    active_hex_source == "reassembled",
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.packet_hex_source = "reassembled";
                                                    cx.notify();
                                                })),
                                            )
                                        })
                                        .when(decrypted_hex.is_some(), |tr| {
                                            tr.child(
                                                segmented_item(
                                                    "hex-src-decrypted",
                                                    self.t("hex.source.decrypted"),
                                                    active_hex_source == "decrypted",
                                                    pal,
                                                )
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.packet_hex_source = "decrypted";
                                                    cx.notify();
                                                })),
                                            )
                                        }),
                                )
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(focus_label)),
                            )
                            .when(!focus_offset_text.is_empty(), |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(muted)
                                        .child(SharedString::from(focus_offset_text)),
                                )
                            }),
                    )
                    .child(hex_grid),
            )
    }

    fn render_payload_inspector_card(
        &self,
        pkt_id: PacketId,
        inspect: &PacketPayloadInspect,
        pal: UiPalette,
        dark: bool,
        mono: SharedString,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let has_headers = !inspect.headers.is_empty() || !inspect.query_params.is_empty();
        let has_tx_json = inspect.transaction_json.is_some();
        let has_raw = inspect.raw_text.as_ref().is_some_and(|s| !s.is_empty());

        let active_tab: &'static str = match self.packet_payload_tab {
            "headers" if has_headers => "headers",
            "tx_json" if has_tx_json => "tx_json",
            "raw" if has_raw => "raw",
            _ => "pretty",
        };

        let is_decrypted = inspect.badges.iter().any(|b| b.starts_with("已解密"));
        let card_bd = if is_decrypted {
            pal.green_bd
        } else {
            pal.border
        };
        let hdr_bg = if is_decrypted {
            pal.green_bg
        } else {
            pal.surface
        };
        let title_col = if is_decrypted { pal.green } else { pal.fg };

        let (copy_text, copy_label): (Option<String>, &'static str) = match active_tab {
            "tx_json" => (
                inspect.transaction_json.clone(),
                self.t("payload.copy_json"),
            ),
            "headers" => {
                let mut lines = Vec::new();
                for (k, v) in &inspect.query_params {
                    lines.push(format!("?{k}={v}"));
                }
                for (k, v) in &inspect.headers {
                    lines.push(format!("{k}: {v}"));
                }
                (
                    (!lines.is_empty()).then(|| lines.join("\n")),
                    self.t("payload.copy_body"),
                )
            }
            "raw" => (inspect.raw_text.clone(), self.t("payload.copy_body")),
            _ => match &inspect.payload {
                DecodedPayload::Json { pretty, .. } => {
                    (Some(pretty.clone()), self.t("payload.copy_json"))
                }
                DecodedPayload::FormUrlEncoded { as_json, .. } => {
                    (Some(as_json.clone()), self.t("payload.copy_json"))
                }
                DecodedPayload::Multipart { summary_json, .. } => {
                    (Some(summary_json.clone()), self.t("payload.copy_json"))
                }
                DecodedPayload::Text { text, .. } => {
                    (Some(text.clone()), self.t("payload.copy_body"))
                }
                _ => (
                    inspect.transaction_json.clone(),
                    self.t("payload.copy_json"),
                ),
            },
        };

        let mut badges_row = h_flex().flex_wrap().items_center().gap(tokens::SPACE_1);
        for badge in &inspect.badges {
            let (bfg, bbg, bbd) = if badge.starts_with("已解密") {
                (pal.green, pal.green_bg, pal.green_bd)
            } else if badge.starts_with("HTTP/") || badge == "JSON" {
                (pal.blue, pal.blue_bg, pal.blue_bd)
            } else if badge == "chunked"
                || badge.starts_with("gzip")
                || badge.starts_with("deflate")
            {
                (pal.amber, pal.amber_bg, pal.amber_bd)
            } else {
                (pal.muted, pal.shell, pal.border)
            };
            badges_row = badges_row.child(pill_badge(badge.clone(), bfg, bbg, bbd));
        }

        let headers_tab_label = if inspect.headers.is_empty() {
            format!(
                "{} ({})",
                self.t("payload.tab.headers"),
                inspect.query_params.len()
            )
        } else {
            format!(
                "{} ({})",
                self.t("payload.tab.headers"),
                inspect.headers.len()
            )
        };

        let show_tabs = has_headers || has_tx_json || has_raw;
        let tab_bar = if show_tabs {
            Some(
                h_flex()
                    .w_full()
                    .px_3()
                    .py(tokens::SPACE_1)
                    .items_center()
                    .border_b_1()
                    .border_color(pal.border)
                    .bg(pal.surface)
                    .child(
                        segmented_track(pal)
                            .child(
                                segmented_item(
                                    "payload-tab-pretty",
                                    self.t("payload.tab.pretty"),
                                    active_tab == "pretty",
                                    pal,
                                )
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.packet_payload_tab = "pretty";
                                        cx.notify();
                                    },
                                )),
                            )
                            .when(has_headers, |tr| {
                                tr.child(
                                    segmented_item(
                                        "payload-tab-headers",
                                        headers_tab_label.clone(),
                                        active_tab == "headers",
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.packet_payload_tab = "headers";
                                            cx.notify();
                                        },
                                    )),
                                )
                            })
                            .when(has_tx_json, |tr| {
                                tr.child(
                                    segmented_item(
                                        "payload-tab-tx-json",
                                        self.t("payload.tab.tx_json"),
                                        active_tab == "tx_json",
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.packet_payload_tab = "tx_json";
                                            cx.notify();
                                        },
                                    )),
                                )
                            })
                            .when(has_raw, |tr| {
                                tr.child(
                                    segmented_item(
                                        "payload-tab-raw",
                                        self.t("payload.tab.raw"),
                                        active_tab == "raw",
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.packet_payload_tab = "raw";
                                            cx.notify();
                                        },
                                    )),
                                )
                            }),
                    ),
            )
        } else {
            None
        };

        let mut content = v_flex().w_full().p(tokens::SPACE_2).gap(tokens::SPACE_1_5);
        let side_key: usize = match inspect.is_request_side {
            Some(true) => 1,
            Some(false) => 2,
            None => 0,
        };
        let pid_usize = (pkt_id.0 as usize).wrapping_mul(4).wrapping_add(side_key);

        let show_tx_pair_bar =
            inspect.tx_index.is_some() && (inspect.has_request || inspect.has_response);
        let viewed_side_first_pkt = match inspect.is_request_side {
            Some(true) => inspect.req_first_pkt,
            Some(false) => inspect.resp_first_pkt,
            None => None,
        };
        let jump_side_pkt = viewed_side_first_pkt.filter(|&target| target != pkt_id);
        let resp_side_label = match inspect.tx_status_label.as_deref() {
            Some(lbl) => format!("{} · {lbl}", self.t("packet.side.response")),
            None => match inspect.tx_status {
                Some(code) => format!("{} · {code}", self.t("packet.side.response")),
                None => self.t("packet.side.response").to_string(),
            },
        };
        let tx_pair_bar = if show_tx_pair_bar {
            Some(
                h_flex()
                    .w_full()
                    .px_3()
                    .py(tokens::SPACE_1)
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(pal.border)
                    .bg(pal.shell)
                    .child(
                        segmented_track(pal)
                            .when(inspect.has_request, |tr| {
                                tr.child(
                                    segmented_item(
                                        "payload-side-req",
                                        self.t("packet.side.request"),
                                        inspect.is_request_side == Some(true),
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.payload_side_override = Some(true);
                                            cx.notify();
                                        },
                                    )),
                                )
                            })
                            .when(inspect.has_response, |tr| {
                                tr.child(
                                    segmented_item(
                                        "payload-side-resp",
                                        resp_side_label.clone(),
                                        inspect.is_request_side == Some(false),
                                        pal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _window, cx| {
                                            this.payload_side_override = Some(false);
                                            cx.notify();
                                        },
                                    )),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .when_some(inspect.tx_duration_ns, |el, dur_ns| {
                                el.child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(format_duration_ns(dur_ns))),
                                )
                            })
                            .when_some(jump_side_pkt, |el, target_pid| {
                                el.child(
                                    div()
                                        .id(("payload-jump-side", pid_usize))
                                        .px(px(6.))
                                        .py(px(1.))
                                        .rounded(tokens::RADIUS_SM)
                                        .border_1()
                                        .border_color(pal.border)
                                        .bg(pal.surface)
                                        .cursor_pointer()
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.blue)
                                        .hover(|s| s.bg(pal.surface_hover))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.select_packet(target_pid, cx);
                                        }))
                                        .child(self.t("packet.jump_frame")),
                                )
                            }),
                    ),
            )
        } else {
            None
        };

        match active_tab {
            "headers" => {
                if !inspect.query_params.is_empty() {
                    content = content.child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.blue)
                            .child(self.t("payload.query_title")),
                    );
                    let mut q_box = v_flex()
                        .w_full()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.workspace);
                    for (qi, (qk, qv)) in inspect.query_params.iter().enumerate() {
                        q_box = q_box.child(
                            h_flex()
                                .w_full()
                                .px_2()
                                .py(tokens::SPACE_1)
                                .gap(tokens::SPACE_2)
                                .items_start()
                                .when(qi > 0, |el| el.border_t_1().border_color(pal.border))
                                .child(
                                    div()
                                        .w(px(110.))
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.blue)
                                        .child(SharedString::from(qk.clone())),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(qv.clone())),
                                ),
                        );
                    }
                    content = content.child(q_box);
                }
                if !inspect.headers.is_empty() {
                    content = content.child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.muted)
                            .child(self.t("payload.headers_title")),
                    );
                    let mut h_box = v_flex()
                        .w_full()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.workspace);
                    for (hi, (hk, hv)) in inspect.headers.iter().enumerate() {
                        h_box = h_box.child(
                            h_flex()
                                .w_full()
                                .px_2()
                                .py(tokens::SPACE_1)
                                .gap(tokens::SPACE_2)
                                .items_start()
                                .when(hi > 0, |el| el.border_t_1().border_color(pal.border))
                                .child(
                                    div()
                                        .w(px(130.))
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(hk.clone())),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(hv.clone())),
                                ),
                        );
                    }
                    content = content.child(h_box);
                }
            }
            "tx_json" => {
                if let Some(ref tx_json) = inspect.transaction_json {
                    let fenced = format!("```json\n{}\n```", clip_string_chars(tx_json, 24_000));
                    content = content.child(
                        TextView::markdown(
                            ("pkt-tx-json-md", pid_usize),
                            SharedString::from(fenced),
                        )
                        .selectable(true)
                        .selection_format(SelectionFormat::Plain)
                        .style(ai_markdown_style(dark))
                        .w_full()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.fg),
                    );
                }
            }
            "raw" => {
                if let Some(ref raw) = inspect.raw_text {
                    let fenced = format!("```text\n{}\n```", clip_string_chars(raw, 20_000));
                    content = content.child(
                        TextView::markdown(("pkt-raw-md", pid_usize), SharedString::from(fenced))
                            .selectable(true)
                            .selection_format(SelectionFormat::Plain)
                            .style(ai_markdown_style(dark))
                            .w_full()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.fg),
                    );
                }
            }
            _ => match &inspect.payload {
                DecodedPayload::Json { pretty, .. } => {
                    let fenced = format!("```json\n{}\n```", clip_string_chars(pretty, 20_000));
                    content = content.child(
                        TextView::markdown(("pkt-json-md", pid_usize), SharedString::from(fenced))
                            .selectable(true)
                            .selection_format(SelectionFormat::Plain)
                            .style(ai_markdown_style(dark))
                            .w_full()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.fg),
                    );
                }
                DecodedPayload::FormUrlEncoded { pairs, .. } => {
                    let mut f_box = v_flex()
                        .w_full()
                        .rounded(tokens::RADIUS_SM)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.workspace);
                    for (fi, (fk, fv)) in pairs.iter().enumerate() {
                        f_box = f_box.child(
                            h_flex()
                                .w_full()
                                .px_2()
                                .py(tokens::SPACE_1)
                                .gap(tokens::SPACE_2)
                                .items_start()
                                .when(fi > 0, |el| el.border_t_1().border_color(pal.border))
                                .child(
                                    div()
                                        .w(px(120.))
                                        .flex_shrink_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.blue)
                                        .child(SharedString::from(fk.clone())),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.fg)
                                        .child(SharedString::from(fv.clone())),
                                ),
                        );
                    }
                    content = content.child(f_box);
                }
                DecodedPayload::Multipart {
                    boundary, parts, ..
                } => {
                    content = content.child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(SharedString::from(format!(
                                "boundary={boundary} · {} parts",
                                parts.len()
                            ))),
                    );
                    for part in parts {
                        let meta = match (&part.filename, &part.content_type) {
                            (Some(f), Some(ct)) => format!("{f} · {ct} · {} B", part.size),
                            (Some(f), None) => format!("{f} · {} B", part.size),
                            (None, Some(ct)) => format!("{ct} · {} B", part.size),
                            (None, None) => format!("{} B", part.size),
                        };
                        content = content.child(
                            v_flex()
                                .w_full()
                                .px_2()
                                .py(tokens::SPACE_1_5)
                                .gap(tokens::SPACE_1)
                                .rounded(tokens::RADIUS_SM)
                                .border_1()
                                .border_color(pal.border)
                                .bg(pal.workspace)
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .gap(tokens::SPACE_2)
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_COMPACT)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(pal.fg)
                                                .child(SharedString::from(part.name.clone())),
                                        )
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(pal.muted)
                                                .child(SharedString::from(meta)),
                                        ),
                                )
                                .when_some(part.text_preview.clone(), |el, preview| {
                                    el.child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.fg)
                                            .child(SharedString::from(clip_string_chars(
                                                &preview, 2000,
                                            ))),
                                    )
                                }),
                        );
                    }
                }
                DecodedPayload::Text { subtype, text } => {
                    let lang = match subtype.as_str() {
                        "sql" | "xml" | "html" | "javascript" | "css" | "yaml" => subtype.as_str(),
                        _ => "text",
                    };
                    let fenced = format!("```{lang}\n{}\n```", clip_string_chars(text, 16_000));
                    content = content.child(
                        TextView::markdown(("pkt-text-md", pid_usize), SharedString::from(fenced))
                            .selectable(true)
                            .selection_format(SelectionFormat::Plain)
                            .style(ai_markdown_style(dark))
                            .w_full()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.fg),
                    );
                }
                DecodedPayload::Binary {
                    mime,
                    size,
                    magic_hint,
                } => {
                    let hint = magic_hint
                        .as_deref()
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    content = content.child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.muted)
                            .child(SharedString::from(format!(
                                "Binary · {mime}{hint} · {size} B"
                            ))),
                    );
                }
                DecodedPayload::Empty => {
                    if !inspect.query_params.is_empty() {
                        let mut q_box = v_flex()
                            .w_full()
                            .rounded(tokens::RADIUS_SM)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.workspace);
                        for (qi, (qk, qv)) in inspect.query_params.iter().enumerate() {
                            q_box = q_box.child(
                                h_flex()
                                    .w_full()
                                    .px_2()
                                    .py(tokens::SPACE_1)
                                    .gap(tokens::SPACE_2)
                                    .items_start()
                                    .when(qi > 0, |el| el.border_t_1().border_color(pal.border))
                                    .child(
                                        div()
                                            .w(px(110.))
                                            .flex_shrink_0()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.blue)
                                            .child(SharedString::from(qk.clone())),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.fg)
                                            .child(SharedString::from(qv.clone())),
                                    ),
                            );
                        }
                        content = content.child(q_box);
                    }
                    content = content.child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(self.t("payload.empty_body")),
                    );
                }
            },
        }

        v_flex()
            .w_full()
            .rounded(tokens::RADIUS_MD)
            .border_1()
            .border_color(card_bd)
            .bg(pal.shell)
            .child(
                v_flex()
                    .w_full()
                    .px_3()
                    .py(tokens::SPACE_1_5)
                    .gap(tokens::SPACE_1)
                    .rounded_t(tokens::RADIUS_SM)
                    .border_b_1()
                    .border_color(pal.border)
                    .bg(hdr_bg)
                    .child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .gap(tokens::SPACE_2)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono)
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(title_col)
                                    .child(SharedString::from(inspect.title.clone())),
                            )
                            .when_some(copy_text, |el, val| {
                                el.child(
                                    Clipboard::new(("pkt-payload-copy", pid_usize))
                                        .value(SharedString::from(val))
                                        .label(copy_label),
                                )
                            }),
                    )
                    .when(!inspect.badges.is_empty(), |el| el.child(badges_row)),
            )
            .when_some(tx_pair_bar, |el, bar| el.child(bar))
            .when_some(tab_bar, |el, bar| el.child(bar))
            .when_some(inspect.note.clone(), |el, note| {
                el.child(
                    h_flex()
                        .w_full()
                        .px_3()
                        .py(tokens::SPACE_1)
                        .gap(tokens::SPACE_1_5)
                        .items_center()
                        .border_b_1()
                        .border_color(pal.amber_bd)
                        .bg(pal.amber_bg)
                        .child(wf_icon_colored(
                            IconName::TriangleAlert,
                            tokens::ICON_XS,
                            pal.amber,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.amber)
                                .child(SharedString::from(note)),
                        ),
                )
            })
            .child(content)
    }

    #[allow(dead_code)]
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

    fn render_ai(&self, is_floating: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();

        let active_target = self.effective_ai_target();
        let (target_kind_badge, short_model) = match active_target {
            Some(DefaultAiTarget::Cli { ref agent_id }) => {
                let name = self
                    .ai_settings
                    .cli_agents
                    .iter()
                    .find(|a| a.id == *agent_id)
                    .map(|a| a.display_name.clone())
                    .unwrap_or_else(|| crate::i18n::tr("未检测到 CLI").to_string());
                ("CLI", name)
            }
            Some(DefaultAiTarget::Api {
                ref provider_id,
                ref model,
            }) => {
                let _ = provider_id;
                ("API", model.clone())
            }
            None => ("AI", crate::i18n::tr("未选择模型/CLI").to_string()),
        };

        let current_prompt = self.ai_prompt_input.read(cx).value().to_string();
        let live_mentions = self.resolve_mentioned_attachments(&current_prompt);
        let has_context_chips = !self.ai_attachments.is_empty() || !live_mentions.is_empty();

        let digest_preview = if self.ai_digest_expanded {
            let (d, _) = self.build_ai_context_digest(&current_prompt);
            if d.is_empty() {
                self.t("ai.digest.empty").to_string()
            } else {
                d
            }
        } else {
            String::new()
        };

        let quick_prompts: [(&'static str, IconName, &'static str, &'static str); 4] = [
            (
                "qp-root",
                IconName::Bug,
                crate::i18n::tr("诊断根因"),
                crate::i18n::tr(
                    "分析当前上下文会话/报文是否存在异常或中断，给出最可能的根因和验证步骤。",
                ),
            ),
            (
                "qp-lat",
                IconName::Gauge,
                crate::i18n::tr("分析耗时"),
                crate::i18n::tr("拆解当前上下文各阶段耗时，找出延迟瓶颈并给出优化建议。"),
            ),
            (
                "qp-sec",
                IconName::ShieldCheck,
                crate::i18n::tr("安全检查"),
                crate::i18n::tr(
                    "检查当前上下文的协议、加密状态与异常行为，指出潜在安全或配置风险。",
                ),
            ),
            (
                "qp-sum",
                IconName::FileText,
                crate::i18n::tr("交互总结"),
                crate::i18n::tr("用 3-5 条要点简明总结这次网络交互的完整过程和结果。"),
            ),
        ];

        let mut quick_row_top = h_flex().w_full().gap(tokens::SPACE_2);
        let mut quick_row_bot = h_flex().w_full().gap(tokens::SPACE_2);
        for (idx, (qid, icon, label, prompt_text)) in quick_prompts.into_iter().enumerate() {
            let card = h_flex()
                .id(qid)
                .flex_1()
                .min_w_0()
                .px(tokens::SPACE_3)
                .py(tokens::SPACE_2)
                .gap(tokens::SPACE_2)
                .items_center()
                .rounded(tokens::RADIUS_LG)
                .border_1()
                .border_color(pal.border)
                .bg(pal.surface)
                .cursor_pointer()
                .hover(|s| s.bg(pal.surface_hover).border_color(pal.border_strong))
                .on_click(cx.listener(move |this, _, window, cx| {
                    let typed = this.ai_prompt_input.read(cx).value().to_string();
                    let (digest, has_explicit) = this.build_ai_context_digest(&typed);
                    if digest.is_empty() {
                        this.ai_messages.push(AiChatMessage {
                            role: AiChatRole::Assistant,
                            meta: "Wirefin".to_string(),
                            thinking: String::new(),
                            thinking_ms: None,
                            text: this.t("ai.hint.no_context").to_string(),
                        });
                        let handle = this.ai_prompt_input.read(cx).focus_handle(cx);
                        handle.focus(window, cx);
                        cx.notify();
                        return;
                    }
                    let q = if typed.trim().is_empty() {
                        prompt_text.to_string()
                    } else {
                        this.ai_prompt_input.update(cx, |inp, cx| {
                            inp.set_value("", window, cx);
                        });
                        format!("{} {}", typed.trim(), prompt_text)
                    };
                    this.send_ai_question(q, digest, has_explicit, cx);
                }))
                .child(wf_icon_colored(icon, tokens::ICON_SM, pal.violet))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(tokens::FONT_COMPACT)
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.fg)
                        .child(label),
                );
            if idx < 2 {
                quick_row_top = quick_row_top.child(card);
            } else {
                quick_row_bot = quick_row_bot.child(card);
            }
        }

        let mut chat_stream = v_flex()
            .id("ai-digest-scroll")
            .track_scroll(&self.ai_chat_scroll)
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(tokens::SPACE_4)
            .gap(tokens::SPACE_3);

        // Clean empty state vs. uncluttered chat thread
        if self.ai_messages.is_empty() && !self.ai_in_flight {
            chat_stream = chat_stream.child(
                v_flex()
                    .flex_1()
                    .w_full()
                    .justify_center()
                    .items_center()
                    .gap(tokens::SPACE_4)
                    .py(tokens::SPACE_6)
                    .child(
                        v_flex()
                            .items_center()
                            .gap(tokens::SPACE_2)
                            .child(
                                div()
                                    .relative()
                                    .w(px(40.))
                                    .h(px(40.))
                                    .child(brand_icon(px(40.)))
                                    .child(
                                        div()
                                            .absolute()
                                            .right(px(-3.))
                                            .bottom(px(-3.))
                                            .w(px(18.))
                                            .h(px(18.))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded_full()
                                            .border_1()
                                            .border_color(pal.violet_bd)
                                            .bg(pal.surface)
                                            .child(wf_icon_colored(
                                                IconName::Sparkles,
                                                px(10.),
                                                pal.violet,
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(tokens::FONT_SUBHEAD)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(self.t("ai.welcome.title")),
                            )
                            .child(
                                div()
                                    .text_center()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.muted)
                                    .child(self.t("ai.welcome.subtitle")),
                            ),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .max_w(px(320.))
                            .gap(tokens::SPACE_2)
                            .child(quick_row_top)
                            .child(quick_row_bot),
                    ),
            );
        } else {
            for (mi, msg) in self.ai_messages.iter().enumerate() {
                match msg.role {
                    AiChatRole::User => {
                        chat_stream = chat_stream.child(
                            h_flex().justify_end().child(
                                div()
                                    .max_w(px(280.))
                                    .px(tokens::SPACE_3)
                                    .py(tokens::SPACE_2)
                                    .rounded(tokens::RADIUS_LG)
                                    .border_1()
                                    .border_color(pal.primary_bd)
                                    .bg(pal.surface_selected)
                                    .text_size(tokens::FONT_BODY)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(msg.text.clone())),
                            ),
                        );
                    }
                    AiChatRole::Assistant => {
                        let is_this_streaming =
                            self.ai_in_flight && self.ai_stream_msg_idx == Some(mi);
                        let has_thinking = !msg.thinking.trim().is_empty();
                        let has_content = !msg.text.trim().is_empty();
                        let is_thinking_now = is_this_streaming && has_thinking && !has_content;
                        let is_collapsed = self.ai_collapsed_thinking.contains(&mi);
                        let copy_plain = markdown_to_plain_text(&msg.text);

                        let mut msg_col = v_flex().w_full().gap(tokens::SPACE_2).child(
                            h_flex()
                                .w_full()
                                .justify_between()
                                .items_center()
                                .gap(tokens::SPACE_2)
                                .child(
                                    h_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(tokens::SPACE_1_5)
                                        .items_center()
                                        .child(wf_icon_colored(
                                            IconName::Sparkles,
                                            tokens::ICON_XS,
                                            pal.violet,
                                        ))
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(tokens::FONT_CAPTION)
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(pal.muted)
                                                .child(SharedString::from(msg.meta.clone())),
                                        )
                                        .when(is_this_streaming, |el| {
                                            el.child(pill_badge(
                                                if is_thinking_now {
                                                    self.t("ai.thinking.streaming")
                                                } else if has_content {
                                                    self.t("ai.stream.generating")
                                                } else {
                                                    self.t("ai.stream.connecting")
                                                },
                                                pal.violet,
                                                pal.violet_bg,
                                                pal.violet_bd,
                                            ))
                                        }),
                                )
                                .when(has_content, |el| {
                                    el.child(
                                        Clipboard::new(("ai-copy-msg", mi))
                                            .value(SharedString::from(copy_plain))
                                            .label(self.t("ai.msg.copy"))
                                            .tooltip(self.t("ai.msg.copy_tip")),
                                    )
                                }),
                        );

                        // Collapsible Chain-of-Thought panel (expanded by default so reasoning is immediately visible)
                        if has_thinking {
                            let think_title = if is_thinking_now {
                                if let Some(ms) = msg.thinking_ms {
                                    format!(
                                        "{} ({:.1}s)",
                                        self.t("ai.thinking.streaming"),
                                        ms as f64 / 1000.0
                                    )
                                } else {
                                    self.t("ai.thinking.streaming").to_string()
                                }
                            } else if let Some(ms) = msg.thinking_ms {
                                format!(
                                    "{} · {:.1}s",
                                    self.t("ai.thinking.title"),
                                    ms as f64 / 1000.0
                                )
                            } else {
                                self.t("ai.thinking.title").to_string()
                            };

                            let think_copy = msg.thinking.clone();
                            let mut think_box = v_flex()
                                .w_full()
                                .rounded(tokens::RADIUS_MD)
                                .border_1()
                                .border_color(if is_thinking_now {
                                    pal.violet_bd
                                } else {
                                    pal.border
                                })
                                .bg(pal.shell)
                                .overflow_hidden()
                                .child(
                                    h_flex()
                                        .id(("ai-think-toggle", mi))
                                        .w_full()
                                        .px(tokens::SPACE_3)
                                        .py(tokens::SPACE_1_5)
                                        .gap(tokens::SPACE_1_5)
                                        .items_center()
                                        .justify_between()
                                        .cursor_pointer()
                                        .hover(|s| s.bg(pal.surface_hover))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            if !this.ai_collapsed_thinking.remove(&mi) {
                                                this.ai_collapsed_thinking.insert(mi);
                                            }
                                            cx.notify();
                                        }))
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .gap(tokens::SPACE_1_5)
                                                .items_center()
                                                .child(wf_icon_colored(
                                                    IconName::Brain,
                                                    tokens::ICON_XS,
                                                    if is_thinking_now {
                                                        pal.violet
                                                    } else {
                                                        pal.muted
                                                    },
                                                ))
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_size(tokens::FONT_CAPTION)
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(if is_thinking_now {
                                                            pal.violet
                                                        } else {
                                                            pal.muted
                                                        })
                                                        .child(SharedString::from(think_title)),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .gap(tokens::SPACE_1)
                                                .items_center()
                                                .child(
                                                    Clipboard::new(("ai-copy-think", mi))
                                                        .value(SharedString::from(think_copy))
                                                        .tooltip(
                                                            self.t("ai.msg.copy_thinking_tip"),
                                                        ),
                                                )
                                                .child(wf_icon_colored(
                                                    if is_collapsed {
                                                        IconName::ChevronRight
                                                    } else {
                                                        IconName::ChevronDown
                                                    },
                                                    tokens::ICON_XS,
                                                    pal.muted,
                                                )),
                                        ),
                                );

                            if !is_collapsed {
                                think_box = think_box.child(
                                    div()
                                        .id(("ai-think-body", mi))
                                        .w_full()
                                        .max_h(px(220.))
                                        .overflow_y_scroll()
                                        .px(tokens::SPACE_3)
                                        .py(tokens::SPACE_2)
                                        .border_t_1()
                                        .border_color(pal.border)
                                        .child(
                                            TextView::markdown(
                                                ("ai-think-md", mi),
                                                SharedString::from(msg.thinking.clone()),
                                            )
                                            .selectable(true)
                                            .selection_format(SelectionFormat::Plain)
                                            .stream_fade(is_thinking_now)
                                            .style(ai_thinking_markdown_style(dark))
                                            .w_full()
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.muted)
                                            .line_height(rems(1.45)),
                                        ),
                                );
                            }
                            msg_col = msg_col.child(think_box);
                        }

                        // Main rendered response (rich Markdown, native text selection, code block copy)
                        if has_content {
                            let md_view = TextView::markdown(
                                ("ai-md", mi),
                                SharedString::from(msg.text.clone()),
                            )
                            .selectable(true)
                            .selection_format(SelectionFormat::Plain)
                            .stream_fade(is_this_streaming)
                            .style(ai_markdown_style(dark))
                            .code_block_actions(move |cb, _window, _cx| {
                                let code_str = cb.code();
                                let hash_id = code_str.len().wrapping_mul(31).wrapping_add(mi);
                                Clipboard::new(("ai-code-copy", hash_id)).value(code_str)
                            })
                            .w_full()
                            .text_size(tokens::FONT_BODY)
                            .text_color(pal.fg)
                            .line_height(rems(1.5));
                            msg_col = msg_col.child(div().w_full().min_w_0().child(md_view));
                        } else if is_this_streaming && !has_thinking {
                            msg_col = msg_col.child(
                                h_flex()
                                    .px(tokens::SPACE_3)
                                    .py(tokens::SPACE_2)
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .rounded(tokens::RADIUS_MD)
                                    .border_1()
                                    .border_color(pal.violet_bd)
                                    .bg(pal.violet_bg)
                                    .child(status_dot(pal.violet))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.violet)
                                            .child(self.t("ai.stream.connecting")),
                                    ),
                            );
                        }

                        chat_stream = chat_stream.child(msg_col);
                    }
                    AiChatRole::Error => {
                        chat_stream =
                            chat_stream.child(
                                v_flex()
                                    .p(tokens::SPACE_3)
                                    .gap(tokens::SPACE_2)
                                    .rounded(tokens::RADIUS_LG)
                                    .border_1()
                                    .border_color(pal.red_bd)
                                    .bg(pal.red_bg)
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                h_flex()
                                                    .gap(tokens::SPACE_1_5)
                                                    .items_center()
                                                    .child(wf_icon_colored(
                                                        IconName::CircleAlert,
                                                        tokens::ICON_XS,
                                                        pal.red,
                                                    ))
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_COMPACT)
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.red)
                                                            .child(SharedString::from(
                                                                msg.meta.clone(),
                                                            )),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .flex_shrink_0()
                                                    .gap(tokens::SPACE_1)
                                                    .items_center()
                                                    .child(
                                                        Clipboard::new(("ai-copy-err", mi)).value(
                                                            SharedString::from(msg.text.clone()),
                                                        ),
                                                    )
                                                    .child(
                                                        div()
                                                            .id(("ai-err-cfg", mi))
                                                            .px(tokens::SPACE_2)
                                                            .py(tokens::SPACE_0_5)
                                                            .rounded(tokens::RADIUS_SM)
                                                            .border_1()
                                                            .border_color(pal.red_bd)
                                                            .cursor_pointer()
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .text_color(pal.red)
                                                            .hover(|s| s.bg(pal.surface))
                                                            .on_click(cx.listener(
                                                                |this, _, window, cx| {
                                                                    this.settings_tab = "ai";
                                                                    this.ai_settings_subtab =
                                                                        if matches!(
                                                                this.effective_ai_target(),
                                                                Some(DefaultAiTarget::Cli { .. })
                                                            ) {
                                                                            "cli"
                                                                        } else {
                                                                            "providers"
                                                                        };
                                                                    this.open_settings(window, cx);
                                                                },
                                                            ))
                                                            .child(crate::i18n::tr("去配置")),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        TextView::markdown(
                                            ("ai-err-md", mi),
                                            SharedString::from(msg.text.clone()),
                                        )
                                        .selectable(true)
                                        .selection_format(SelectionFormat::Plain)
                                        .w_full()
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.red),
                                    ),
                            );
                    }
                }
            }
        }

        // Attached & #ID-mentioned context chips row (shown ONLY when user explicitly selects or mentions flows/packets)
        let mut context_strip = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .gap(tokens::SPACE_1_5);

        let attachment_meta = |att: AiAttachment| -> (Hsla, Hsla, Hsla, String) {
            match att {
                AiAttachment::Flow(fid) => {
                    let name = self
                        .flows
                        .iter()
                        .find(|f| f.id == fid)
                        .map(|f| format!("#{} {}", f.id.0, f.service_name))
                        .unwrap_or_else(|| format!("Flow #{}", fid.0));
                    (pal.primary, pal.primary_bg, pal.primary_bd, name)
                }
                AiAttachment::Packet { flow_id, packet_id } => {
                    let name = self
                        .flows
                        .iter()
                        .find(|f| f.id == flow_id)
                        .and_then(|f| f.find_packet(packet_id))
                        .map(|p| format!("Frame #{} · {}", p.frame_no, p.summary))
                        .unwrap_or_else(|| format!("Pkt #{}", packet_id.0));
                    (pal.violet, pal.violet_bg, pal.violet_bd, name)
                }
            }
        };

        for (ai_idx, att) in self.ai_attachments.iter().copied().enumerate() {
            let (dot_c, chip_bg, chip_bd, label_text) = attachment_meta(att);
            context_strip = context_strip.child(
                h_flex()
                    .h(tokens::CONTROL_H_XS)
                    .max_w(px(210.))
                    .pl(tokens::SPACE_2)
                    .pr(tokens::SPACE_1)
                    .gap(tokens::SPACE_1)
                    .items_center()
                    .rounded(tokens::RADIUS_SM)
                    .border_1()
                    .border_color(chip_bd)
                    .bg(chip_bg)
                    .child(status_dot(dot_c))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.fg)
                            .child(SharedString::from(label_text)),
                    )
                    .child(
                        div()
                            .id(("ai-att-rm", ai_idx))
                            .w(px(16.))
                            .h(px(16.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(tokens::RADIUS_XS)
                            .cursor_pointer()
                            .text_color(pal.muted)
                            .hover(|s| s.bg(pal.surface_hover).text_color(pal.fg))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.remove_ai_attachment(att, cx);
                            }))
                            .child(wf_icon(IconName::Close, tokens::ICON_XS)),
                    ),
            );
        }

        for att in live_mentions {
            let (accent_c, chip_bg, chip_bd, label_text) = attachment_meta(att);
            context_strip = context_strip.child(
                h_flex()
                    .h(tokens::CONTROL_H_XS)
                    .max_w(px(210.))
                    .px(tokens::SPACE_2)
                    .gap(tokens::SPACE_1)
                    .items_center()
                    .rounded(tokens::RADIUS_SM)
                    .border_1()
                    .border_color(chip_bd)
                    .bg(chip_bg)
                    .child(wf_icon_colored(IconName::Hash, tokens::ICON_XS, accent_c))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.fg)
                            .child(SharedString::from(label_text)),
                    ),
            );
        }

        if !self.ai_attachments.is_empty() {
            context_strip = context_strip.child(
                div()
                    .id("ai-att-clear-all")
                    .h(tokens::CONTROL_H_XS)
                    .px(tokens::SPACE_1_5)
                    .flex()
                    .items_center()
                    .rounded(tokens::RADIUS_SM)
                    .cursor_pointer()
                    .text_size(tokens::FONT_CAPTION)
                    .text_color(pal.muted)
                    .hover(|s| s.bg(pal.surface_hover).text_color(pal.fg))
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.ai_attachments.clear();
                        cx.notify();
                    }))
                    .child(self.t("ai.composer.clear_attachments")),
            );
        }

        let redact_active = self.ai_settings.redaction_enabled;

        v_flex()
            .id("ai-panel-dropzone")
            .size_full()
            .bg(pal.workspace)
            .drag_over::<AiDragPayload>(move |s, _, _, _| {
                s.border_2().border_color(pal.primary).bg(pal.primary_bg)
            })
            .on_drop(cx.listener(|this, payload: &AiDragPayload, window, cx| {
                match payload {
                    AiDragPayload::Flow { flow_id, .. } => {
                        this.attach_ai_item(AiAttachment::Flow(*flow_id), cx);
                    }
                    AiDragPayload::Packet {
                        flow_id, packet_id, ..
                    } => {
                        this.attach_ai_item(
                            AiAttachment::Packet {
                                flow_id: *flow_id,
                                packet_id: *packet_id,
                            },
                            cx,
                        );
                    }
                }
                let handle = this.ai_prompt_input.read(cx).focus_handle(cx);
                handle.focus(window, cx);
            }))
            // Clean 36px pane header matching FLOWS / TIMEFLOW / Packet Inspector (100% Lucide icons)
            .child(
                h_flex()
                    .id(if is_floating {
                        "ai-float-header"
                    } else {
                        "ai-docked-header"
                    })
                    .h(px(36.))
                    .px(tokens::SPACE_3)
                    .flex_shrink_0()
                    .justify_between()
                    .items_center()
                    .border_b_1()
                    .border_color(pal.border)
                    .bg(pal.shell)
                    .when(is_floating, |el| {
                        el.rounded_tl(tokens::RADIUS_MODAL_INNER)
                            .rounded_tr(tokens::RADIUS_MODAL_INNER)
                            .cursor_grab()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, window, cx| {
                                    this.begin_ai_float_drag(FloatDragMode::Move, ev, window, cx);
                                }),
                            )
                    })
                    .child(
                        h_flex()
                            .id("pane-drag-ai")
                            .gap(tokens::SPACE_1_5)
                            .items_center()
                            .when(!is_floating, |el| {
                                el.cursor_grab()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _window, cx| {
                                            this.dragging_pane = Some(PaneKind::Ai);
                                            cx.notify();
                                        }),
                                    )
                                    .on_drag(
                                        PaneDragPayload(PaneKind::Ai),
                                        |payload, cursor_offset, _, cx| {
                                            cx.new(|_| PaneDragPreview {
                                                pane: payload.0,
                                                cursor_offset,
                                            })
                                        },
                                    )
                                    .child(wf_icon_colored(
                                        IconName::GripVertical,
                                        tokens::ICON_XS,
                                        pal.muted,
                                    ))
                            })
                            .child(wf_icon_colored(
                                IconName::Sparkles,
                                tokens::ICON_SM,
                                pal.violet,
                            ))
                            .child(
                                div()
                                    .text_size(tokens::FONT_BODY)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(self.t("ai.panel.title")),
                            ),
                    )
                    .child(
                        h_flex()
                            .relative()
                            .gap(tokens::SPACE_0_5)
                            .items_center()
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .child({
                                let tip = if is_floating {
                                    self.t("ai.window.dock")
                                } else {
                                    self.t("ai.window.float")
                                };
                                toolbar_icon_btn(
                                    "ai-toggle-float",
                                    if is_floating {
                                        IconName::PanelRight
                                    } else {
                                        IconName::PictureInPicture2
                                    },
                                    is_floating,
                                    pal,
                                )
                                .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.toggle_ai_floating(window, cx);
                                }))
                            })
                            .child({
                                let tip = self.t("ai.tip.history");
                                toolbar_icon_btn(
                                    "ai-history-btn",
                                    IconName::Clock,
                                    self.ai_history_open,
                                    pal,
                                )
                                .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.ai_history_open = !this.ai_history_open;
                                    this.ai_model_picker_open = false;
                                    cx.notify();
                                }))
                            })
                            .child({
                                let tip = self.t("ai.tip.new_chat");
                                toolbar_icon_btn("ai-new-chat", IconName::Plus, false, pal)
                                    .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.start_new_ai_session(cx);
                                    }))
                            })
                            .child({
                                let tip = self.t("ai.tip.settings");
                                toolbar_icon_btn(
                                    "ai-open-settings",
                                    IconName::Settings,
                                    false,
                                    pal,
                                )
                                .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.ai_history_open = false;
                                    this.ai_model_picker_open = false;
                                    this.settings_tab = "ai";
                                    this.open_settings(window, cx);
                                }))
                            })
                            .child({
                                let tip = self.t("ai.tip.close");
                                toolbar_icon_btn("ai-close-panel", IconName::Close, false, pal)
                                    .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.ai_open = false;
                                        this.ai_history_open = false;
                                        this.ai_model_picker_open = false;
                                        this.ai_float_dragging = false;
                                        this.float_overlay.update(cx, |ov, cx| ov.cancel(cx));
                                        cx.notify();
                                    }))
                            })
                            .when(self.ai_history_open, |el| {
                                let mut list = v_flex()
                                    .id("ai-history-scroll")
                                    .w_full()
                                    .max_h(px(260.))
                                    .overflow_y_scroll()
                                    .gap(px(2.));
                                if self.ai_sessions.is_empty() {
                                    list = list.child(
                                        div()
                                            .px(tokens::SPACE_2)
                                            .py(tokens::SPACE_4)
                                            .text_center()
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .child(self.t("ai.history.empty")),
                                    );
                                } else {
                                    for (si, sess) in self.ai_sessions.iter().enumerate() {
                                        let sid = sess.id;
                                        let is_cur = self.active_ai_session_id == Some(sid);
                                        let msg_count = sess.messages.len();
                                        let age = format_session_age(sess.updated_at);
                                        let title = sess.title.clone();
                                        list = list.child(
                                            h_flex()
                                                .id(("ai-hist-row", si))
                                                .w_full()
                                                .px(tokens::SPACE_2)
                                                .py(tokens::SPACE_1_5)
                                                .gap(tokens::SPACE_1_5)
                                                .items_center()
                                                .justify_between()
                                                .rounded(tokens::RADIUS_MD)
                                                .bg(if is_cur {
                                                    pal.surface_selected
                                                } else {
                                                    pal.transparent
                                                })
                                                .cursor_pointer()
                                                .hover(|s| s.bg(pal.surface_hover))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        this.select_ai_session(sid, cx);
                                                    }),
                                                )
                                                .child(
                                                    v_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .gap(px(2.))
                                                        .child(
                                                            div()
                                                                .truncate()
                                                                .text_size(tokens::FONT_COMPACT)
                                                                .font_weight(if is_cur {
                                                                    FontWeight::SEMIBOLD
                                                                } else {
                                                                    FontWeight::MEDIUM
                                                                })
                                                                .text_color(pal.fg)
                                                                .child(SharedString::from(title)),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_size(tokens::FONT_MICRO)
                                                                .text_color(pal.muted)
                                                                .child(SharedString::from(format!(
                                                                    "{msg_count} · {age}"
                                                                ))),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id(("ai-hist-del", si))
                                                        .w(px(18.))
                                                        .h(px(18.))
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .rounded(tokens::RADIUS_SM)
                                                        .text_color(pal.muted)
                                                        .hover(|s| {
                                                            s.bg(pal.red_bg).text_color(pal.red)
                                                        })
                                                        .on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(
                                                                move |this, _, _window, cx| {
                                                                    cx.stop_propagation();
                                                                    this.delete_ai_session(sid, cx);
                                                                },
                                                            ),
                                                        )
                                                        .child(wf_icon(
                                                            IconName::Close,
                                                            tokens::ICON_XS,
                                                        )),
                                                ),
                                        );
                                    }
                                }
                                el.child(
                                    deferred(
                                        v_flex()
                                            .id("ai-history-popover")
                                            .occlude()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .absolute()
                                            .top_full()
                                            .right_0()
                                            .mt(tokens::MENU_OFFSET)
                                            .w(px(272.))
                                            .p(tokens::MENU_PADDING)
                                            .gap(tokens::SPACE_1)
                                            .rounded(tokens::RADIUS_POPOVER)
                                            .border_1()
                                            .border_color(pal.border_strong)
                                            .bg(pal.surface)
                                            .shadow_md()
                                            .child(
                                                h_flex()
                                                    .px(tokens::SPACE_2)
                                                    .py(tokens::SPACE_1)
                                                    .justify_between()
                                                    .items_center()
                                                    .border_b_1()
                                                    .border_color(pal.border)
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.fg)
                                                            .child(self.t("ai.history.title")),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_MICRO)
                                                            .text_color(pal.muted)
                                                            .child(SharedString::from(format!(
                                                                "{}",
                                                                self.ai_sessions.len()
                                                            ))),
                                                    ),
                                            )
                                            .child(list),
                                    )
                                    .with_priority(25),
                                )
                            }),
                    ),
            )
            .child(chat_stream)
            // Optional on-demand redacted context preview drawer (hidden by default to keep UI clean)
            .when(self.ai_digest_expanded, |el| {
                el.child(
                    v_flex()
                        .mx(tokens::SPACE_3)
                        .mb(tokens::SPACE_1_5)
                        .max_h(px(140.))
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.shell)
                        .child(
                            div()
                                .id("ai-digest-preview-scroll")
                                .flex_1()
                                .overflow_y_scroll()
                                .p(tokens::SPACE_2)
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.muted)
                                .child(SharedString::from(digest_preview)),
                        ),
                )
            })
            // Single unified spacious multi-line Composer card (no box-inside-a-box border!)
            .child(
                v_flex()
                    .px(tokens::SPACE_3)
                    .pt(tokens::SPACE_2)
                    .pb(tokens::SPACE_3)
                    .child(
                        v_flex()
                            .id("ai-composer-card")
                            .p(tokens::SPACE_2)
                            .gap(tokens::SPACE_2)
                            .rounded(tokens::RADIUS_POPOVER)
                            .border_1()
                            .border_color(pal.border_strong)
                            .bg(pal.surface)
                            .shadow_xs()
                            .drag_over::<AiDragPayload>(move |s, _, _, _| {
                                s.border_color(pal.primary).bg(pal.primary_bg)
                            })
                            .when(has_context_chips, |el| el.child(context_strip))
                            .child(
                                div()
                                    .w_full()
                                    .min_h(px(88.))
                                    .px(tokens::SPACE_0_5)
                                    .child(
                                        wf_textarea(&self.ai_prompt_input)
                                            .appearance(false)
                                            .bordered(false),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_2)
                                    .pt(tokens::SPACE_1)
                                    .border_t_1()
                                    .border_color(pal.border)
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(tokens::SPACE_1)
                                            .items_center()
                                            .child(
                                                div()
                                                    .relative()
                                                    .min_w_0()
                                                    .child(
                                                        h_flex()
                                                            .id("ai-model-pill")
                                                            .h(tokens::CONTROL_H_XS)
                                                            .max_w(px(210.))
                                                            .px(tokens::SPACE_1_5)
                                                            .gap(tokens::SPACE_1)
                                                            .items_center()
                                                            .rounded(tokens::RADIUS_SM)
                                                            .border_1()
                                                            .border_color(if self.ai_model_picker_open {
                                                                pal.primary
                                                            } else {
                                                                pal.border
                                                            })
                                                            .bg(if self.ai_model_picker_open {
                                                                pal.surface_selected
                                                            } else {
                                                                pal.shell
                                                            })
                                                            .cursor_pointer()
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .text_color(pal.fg)
                                                            .hover(|s| s.bg(pal.surface_hover))
                                                            .on_click(cx.listener(
                                                                |this, _, _window, cx| {
                                                                    this.ai_model_picker_open =
                                                                        !this.ai_model_picker_open;
                                                                    this.ai_history_open = false;
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(
                                                                div()
                                                                    .flex_shrink_0()
                                                                    .px(tokens::SPACE_1)
                                                                    .rounded(tokens::RADIUS_XS)
                                                                    .bg(if target_kind_badge == "CLI" {
                                                                        pal.violet_bg
                                                                    } else {
                                                                        pal.blue_bg
                                                                    })
                                                                    .text_size(tokens::FONT_MICRO)
                                                                    .font_weight(FontWeight::SEMIBOLD)
                                                                    .text_color(if target_kind_badge == "CLI" {
                                                                        pal.violet
                                                                    } else {
                                                                        pal.blue
                                                                    })
                                                                    .child(target_kind_badge),
                                                            )
                                                            .child(
                                                                div()
                                                                    .min_w_0()
                                                                    .truncate()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .child(SharedString::from(
                                                                        short_model,
                                                                    )),
                                                            )
                                                            .child(wf_icon(
                                                                IconName::ChevronDown,
                                                                tokens::ICON_XS,
                                                            )),
                                                    )
                                                    .when(self.ai_model_picker_open, |el| {
                                                        let filter_mode = self.ai_picker_filter;
                                                        let show_api = filter_mode == "all" || filter_mode == "api";
                                                        let show_cli = filter_mode == "all" || filter_mode == "cli";
                                                        let cur_target = active_target.clone();

                                                        let filter_bar = segmented_track(pal)
                                                            .w_full()
                                                            .child(
                                                                segmented_item(
                                                                    "ai-pick-flt-all",
                                                                    self.t("ai.picker.all"),
                                                                    filter_mode == "all",
                                                                    pal,
                                                                )
                                                                .flex_1()
                                                                .justify_center()
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(|this, _, _, cx| {
                                                                        cx.stop_propagation();
                                                                        this.ai_picker_filter = "all";
                                                                        cx.notify();
                                                                    }),
                                                                ),
                                                            )
                                                            .child(
                                                                segmented_item(
                                                                    "ai-pick-flt-api",
                                                                    "API",
                                                                    filter_mode == "api",
                                                                    pal,
                                                                )
                                                                .flex_1()
                                                                .justify_center()
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(|this, _, _, cx| {
                                                                        cx.stop_propagation();
                                                                        this.ai_picker_filter = "api";
                                                                        cx.notify();
                                                                    }),
                                                                ),
                                                            )
                                                            .child(
                                                                segmented_item(
                                                                    "ai-pick-flt-cli",
                                                                    "CLI",
                                                                    filter_mode == "cli",
                                                                    pal,
                                                                )
                                                                .flex_1()
                                                                .justify_center()
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(|this, _, _, cx| {
                                                                        cx.stop_propagation();
                                                                        this.ai_picker_filter = "cli";
                                                                        cx.notify();
                                                                    }),
                                                                ),
                                                            );

                                                        let mut picker_list = v_flex()
                                                            .id("ai-model-picker-scroll")
                                                            .w_full()
                                                            .max_h(px(268.))
                                                            .overflow_y_scroll()
                                                            .gap(px(2.));

                                                        let mut total_items = 0usize;
                                                        let mut row_idx = 0usize;

                                                        if show_api {
                                                            let verified_provs: Vec<&ProviderConfig> = self
                                                                .ai_settings
                                                                .providers
                                                                .iter()
                                                                .filter(|p| {
                                                                    p.enabled && p.verified && !p.models.is_empty()
                                                                })
                                                                .collect();
                                                            for prov in verified_provs {
                                                                picker_list = picker_list.child(
                                                                    h_flex()
                                                                        .px(tokens::MENU_ITEM_PX)
                                                                        .pt(tokens::SPACE_1_5)
                                                                        .pb(tokens::SPACE_0_5)
                                                                        .gap(tokens::SPACE_1)
                                                                        .items_center()
                                                                        .child(status_dot(pal.green))
                                                                        .child(
                                                                            div()
                                                                                .text_size(tokens::FONT_MICRO)
                                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                                .text_color(pal.faint)
                                                                                .truncate()
                                                                                .child(SharedString::from(format!(
                                                                                    "{} · API",
                                                                                    prov.display_name
                                                                                ))),
                                                                        ),
                                                                );
                                                                for model in &prov.models {
                                                                    total_items += 1;
                                                                    let idx = row_idx;
                                                                    row_idx += 1;
                                                                    let pid = prov.id.clone();
                                                                    let mname = model.clone();
                                                                    let candidate = DefaultAiTarget::Api {
                                                                        provider_id: pid.clone(),
                                                                        model: mname.clone(),
                                                                    };
                                                                    let is_sel = cur_target.as_ref() == Some(&candidate);
                                                                    let is_global_def = self.ai_settings.is_default_api(&pid, &mname);
                                                                    picker_list = picker_list.child(
                                                                        h_flex()
                                                                            .id(("ai-pick-mod", idx))
                                                                            .h(tokens::MENU_ITEM_H)
                                                                            .px(tokens::MENU_ITEM_PX)
                                                                            .gap(tokens::SPACE_1_5)
                                                                            .items_center()
                                                                            .justify_between()
                                                                            .rounded(tokens::RADIUS_MD)
                                                                            .bg(if is_sel {
                                                                                pal.surface_selected
                                                                            } else {
                                                                                pal.transparent
                                                                            })
                                                                            .cursor_pointer()
                                                                            .hover(|s| {
                                                                                s.bg(pal.primary)
                                                                                    .text_color(pal.primary_fg)
                                                                            })
                                                                            .on_mouse_down(
                                                                                MouseButton::Left,
                                                                                cx.listener(
                                                                                    move |this, _, _window, cx| {
                                                                                        cx.stop_propagation();
                                                                                        this.ai_active_target = Some(
                                                                                            DefaultAiTarget::Api {
                                                                                                provider_id: pid.clone(),
                                                                                                model: mname.clone(),
                                                                                            },
                                                                                        );
                                                                                        this.ai_model_picker_open = false;
                                                                                        cx.notify();
                                                                                    },
                                                                                ),
                                                                            )
                                                                            .child(
                                                                                div()
                                                                                    .flex_1()
                                                                                    .min_w_0()
                                                                                    .truncate()
                                                                                    .font_family(mono.clone())
                                                                                    .text_size(tokens::FONT_COMPACT)
                                                                                    .font_weight(if is_sel {
                                                                                        FontWeight::SEMIBOLD
                                                                                    } else {
                                                                                        FontWeight::NORMAL
                                                                                    })
                                                                                    .child(SharedString::from(model.clone())),
                                                                            )
                                                                            .child(
                                                                                h_flex()
                                                                                    .flex_shrink_0()
                                                                                    .gap(tokens::SPACE_1)
                                                                                    .items_center()
                                                                                    .when(is_global_def, |e| {
                                                                                        e.child(pill_badge(
                                                                                            crate::i18n::tr("默认"),
                                                                                            pal.green,
                                                                                            pal.green_bg,
                                                                                            pal.green_bd,
                                                                                        ))
                                                                                    })
                                                                                    .when(is_sel, |e| {
                                                                                        e.child(wf_icon_colored(
                                                                                            IconName::Check,
                                                                                            tokens::ICON_XS,
                                                                                            pal.primary,
                                                                                        ))
                                                                                    }),
                                                                            ),
                                                                    );
                                                                }
                                                            }
                                                        }

                                                        if show_cli {
                                                            let enabled_clis: Vec<_> = self
                                                                .ai_settings
                                                                .cli_agents
                                                                .iter()
                                                                .filter(|a| a.enabled)
                                                                .cloned()
                                                                .collect();
                                                            if !enabled_clis.is_empty() {
                                                                picker_list = picker_list.child(
                                                                    h_flex()
                                                                        .px(tokens::MENU_ITEM_PX)
                                                                        .pt(tokens::SPACE_1_5)
                                                                        .pb(tokens::SPACE_0_5)
                                                                        .gap(tokens::SPACE_1)
                                                                        .items_center()
                                                                        .child(wf_icon_colored(
                                                                            IconName::Terminal,
                                                                            tokens::ICON_XS,
                                                                            pal.faint,
                                                                        ))
                                                                        .child(
                                                                            div()
                                                                                .text_size(tokens::FONT_MICRO)
                                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                                .text_color(pal.faint)
                                                                                .child(self.t("ai.picker.cli_group")),
                                                                        ),
                                                                );
                                                                for (ci, agent) in enabled_clis.into_iter().enumerate() {
                                                                    total_items += 1;
                                                                    let cid = agent.id.clone();
                                                                    let candidate = DefaultAiTarget::Cli {
                                                                        agent_id: cid.clone(),
                                                                    };
                                                                    let is_sel = cur_target.as_ref() == Some(&candidate);
                                                                    let is_global_def = self.ai_settings.is_default_cli(&cid);
                                                                    let name = agent.display_name.clone();
                                                                    let exe_label = std::path::Path::new(&agent.executable)
                                                                        .file_name()
                                                                        .and_then(|s| s.to_str())
                                                                        .unwrap_or(&agent.executable)
                                                                        .to_string();
                                                                    picker_list = picker_list.child(
                                                                        h_flex()
                                                                            .id(("ai-pick-cli", ci))
                                                                            .h(tokens::MENU_ITEM_H)
                                                                            .px(tokens::MENU_ITEM_PX)
                                                                            .gap(tokens::SPACE_1_5)
                                                                            .items_center()
                                                                            .justify_between()
                                                                            .rounded(tokens::RADIUS_MD)
                                                                            .bg(if is_sel {
                                                                                pal.surface_selected
                                                                            } else {
                                                                                pal.transparent
                                                                            })
                                                                            .cursor_pointer()
                                                                            .hover(|s| {
                                                                                s.bg(pal.primary)
                                                                                    .text_color(pal.primary_fg)
                                                                            })
                                                                            .on_mouse_down(
                                                                                MouseButton::Left,
                                                                                cx.listener(
                                                                                    move |this, _, _window, cx| {
                                                                                        cx.stop_propagation();
                                                                                        this.ai_active_target = Some(
                                                                                            DefaultAiTarget::Cli {
                                                                                                agent_id: cid.clone(),
                                                                                            },
                                                                                        );
                                                                                        this.ai_model_picker_open = false;
                                                                                        cx.notify();
                                                                                    },
                                                                                ),
                                                                            )
                                                                            .child(
                                                                                h_flex()
                                                                                    .flex_1()
                                                                                    .min_w_0()
                                                                                    .gap(tokens::SPACE_1_5)
                                                                                    .items_center()
                                                                                    .child(wf_icon(
                                                                                        IconName::Terminal,
                                                                                        tokens::ICON_XS,
                                                                                    ))
                                                                                    .child(
                                                                                        div()
                                                                                            .truncate()
                                                                                            .text_size(tokens::FONT_COMPACT)
                                                                                            .font_weight(if is_sel {
                                                                                                FontWeight::SEMIBOLD
                                                                                            } else {
                                                                                                FontWeight::NORMAL
                                                                                            })
                                                                                            .child(SharedString::from(name)),
                                                                                    ),
                                                                            )
                                                                            .child(
                                                                                h_flex()
                                                                                    .flex_shrink_0()
                                                                                    .gap(tokens::SPACE_1)
                                                                                    .items_center()
                                                                                    .when(is_global_def, |e| {
                                                                                        e.child(pill_badge(
                                                                                            crate::i18n::tr("默认"),
                                                                                            pal.green,
                                                                                            pal.green_bg,
                                                                                            pal.green_bd,
                                                                                        ))
                                                                                    })
                                                                                    .child(
                                                                                        div()
                                                                                            .font_family(mono.clone())
                                                                                            .text_size(tokens::FONT_MICRO)
                                                                                            .text_color(pal.muted)
                                                                                            .child(SharedString::from(exe_label)),
                                                                                    )
                                                                                    .when(is_sel, |e| {
                                                                                        e.child(wf_icon_colored(
                                                                                            IconName::Check,
                                                                                            tokens::ICON_XS,
                                                                                            pal.primary,
                                                                                        ))
                                                                                    }),
                                                                            ),
                                                                    );
                                                                }
                                                            }
                                                        }

                                                        if total_items == 0 {
                                                            picker_list = picker_list.child(
                                                                div()
                                                                    .px(tokens::SPACE_2)
                                                                    .py(tokens::SPACE_3)
                                                                    .text_center()
                                                                    .text_size(tokens::FONT_CAPTION)
                                                                    .text_color(pal.muted)
                                                                    .child(self.t("ai.picker.no_targets")),
                                                            );
                                                        }

                                                        el.child(
                                                            deferred(
                                                                v_flex()
                                                                    .id("ai-model-picker-popover")
                                                                    .occlude()
                                                                    .on_mouse_down(
                                                                        MouseButton::Left,
                                                                        |_, _, cx| {
                                                                            cx.stop_propagation();
                                                                        },
                                                                    )
                                                                    .absolute()
                                                                    .bottom_full()
                                                                    .left_0()
                                                                    .mb(tokens::MENU_OFFSET)
                                                                    .w(px(292.))
                                                                    .p(tokens::MENU_PADDING)
                                                                    .gap(tokens::SPACE_1)
                                                                    .rounded(tokens::RADIUS_POPOVER)
                                                                    .border_1()
                                                                    .border_color(pal.border_strong)
                                                                    .bg(pal.surface)
                                                                    .shadow_md()
                                                                    .child(filter_bar)
                                                                    .child(picker_list)
                                                                    .child(
                                                                        h_flex()
                                                                            .id("ai-picker-open-cfg")
                                                                            .h(tokens::MENU_ITEM_H)
                                                                            .px(tokens::MENU_ITEM_PX)
                                                                            .gap(tokens::SPACE_1_5)
                                                                            .items_center()
                                                                            .border_t_1()
                                                                            .border_color(pal.border)
                                                                            .rounded(tokens::RADIUS_MD)
                                                                            .cursor_pointer()
                                                                            .text_size(tokens::FONT_CAPTION)
                                                                            .text_color(pal.muted)
                                                                            .hover(|s| {
                                                                                s.bg(pal.surface_hover)
                                                                                    .text_color(pal.fg)
                                                                            })
                                                                            .on_mouse_down(
                                                                                MouseButton::Left,
                                                                                cx.listener(|this, _, window, cx| {
                                                                                    cx.stop_propagation();
                                                                                    this.ai_model_picker_open = false;
                                                                                    this.settings_tab = "ai";
                                                                                    this.ai_settings_subtab = if matches!(
                                                                                        this.effective_ai_target(),
                                                                                        Some(DefaultAiTarget::Cli { .. })
                                                                                    ) {
                                                                                        "cli"
                                                                                    } else {
                                                                                        "providers"
                                                                                    };
                                                                                    this.open_settings(window, cx);
                                                                                }),
                                                                            )
                                                                            .child(wf_icon(IconName::Settings, tokens::ICON_XS))
                                                                            .child(self.t("ai.picker.manage_all")),
                                                                    ),
                                                            )
                                                            .with_priority(25),
                                                        )
                                                    }),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .gap(tokens::SPACE_1)
                                            .items_center()
                                            .child({
                                                let tip = if redact_active {
                                                    self.t("ai.tip.redact_on")
                                                } else {
                                                    self.t("ai.tip.redact_off")
                                                };
                                                div()
                                                    .id("ai-toggle-redact")
                                                    .w(tokens::ICON_BTN_XS)
                                                    .h(tokens::ICON_BTN_XS)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .rounded(tokens::RADIUS_SM)
                                                    .cursor_pointer()
                                                    .text_color(if redact_active {
                                                        pal.green
                                                    } else {
                                                        pal.amber
                                                    })
                                                    .hover(|s| s.bg(pal.surface_hover))
                                                    .tooltip(move |window, cx| {
                                                        Tooltip::new(tip).build(window, cx)
                                                    })
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            this.ai_settings.redaction_enabled =
                                                                !this.ai_settings.redaction_enabled;
                                                            this.persist_ai_settings();
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(wf_icon(
                                                        if redact_active {
                                                            IconName::ShieldCheck
                                                        } else {
                                                            IconName::Shield
                                                        },
                                                        tokens::ICON_SM,
                                                    ))
                                            })
                                            .child({
                                                let tip = self.t("ai.tip.context_preview");
                                                div()
                                                    .id("ai-context-toggle")
                                                    .w(tokens::ICON_BTN_XS)
                                                    .h(tokens::ICON_BTN_XS)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .rounded(tokens::RADIUS_SM)
                                                    .cursor_pointer()
                                                    .bg(if self.ai_digest_expanded {
                                                        pal.surface_selected
                                                    } else {
                                                        pal.transparent
                                                    })
                                                    .text_color(if self.ai_digest_expanded {
                                                        pal.primary
                                                    } else {
                                                        pal.muted
                                                    })
                                                    .hover(|s| {
                                                        s.bg(pal.surface_hover).text_color(pal.fg)
                                                    })
                                                    .tooltip(move |window, cx| {
                                                        Tooltip::new(tip).build(window, cx)
                                                    })
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            this.ai_digest_expanded =
                                                                !this.ai_digest_expanded;
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(wf_icon(IconName::Eye, tokens::ICON_SM))
                                            })
                                            .child({
                                                let is_busy = self.ai_in_flight;
                                                let tip = if is_busy {
                                                    self.t("ai.stream.stop_tip")
                                                } else {
                                                    self.t("ai.tip.send")
                                                };
                                                div()
                                                    .id("ai-send")
                                                    .w(tokens::CLOSE_BTN_SIZE)
                                                    .h(tokens::CLOSE_BTN_SIZE)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .rounded_full()
                                                    .bg(if is_busy {
                                                        pal.red
                                                    } else {
                                                        pal.primary
                                                    })
                                                    .cursor_pointer()
                                                    .text_color(pal.primary_fg)
                                                    .tooltip(move |window, cx| {
                                                        Tooltip::new(tip).build(window, cx)
                                                    })
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            if this.ai_in_flight {
                                                                this.stop_ai_stream(cx);
                                                            } else {
                                                                this.submit_ai_prompt(
                                                                    window, cx, true,
                                                                );
                                                            }
                                                        },
                                                    ))
                                                    .child(wf_icon(
                                                        if is_busy {
                                                            IconName::Square
                                                        } else {
                                                            IconName::ArrowUp
                                                        },
                                                        if is_busy {
                                                            tokens::ICON_XS
                                                        } else {
                                                            tokens::ICON_SM
                                                        },
                                                    ))
                                            }),
                                    ),
                            ),
                    ),
            )
    }

    fn render_pane_content(&self, pane: PaneKind, cx: &mut Context<Self>) -> AnyElement {
        match pane {
            PaneKind::Flows => self.render_flows(cx).into_any_element(),
            PaneKind::Timeflow => self.render_timeflow(cx).into_any_element(),
            PaneKind::Packet => self.render_packet(cx).into_any_element(),
            PaneKind::Ai => self.render_ai(false, cx).into_any_element(),
        }
    }

    fn wrap_dockable_pane(
        &self,
        kind: PaneKind,
        content: AnyElement,
        active_drag: Option<PaneKind>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let is_valid_target = active_drag.is_some_and(|src| src != kind);
        let active_zone = if is_valid_target {
            self.pane_drop_target
                .and_then(|(target_kind, zone)| (target_kind == kind).then_some(zone))
        } else {
            None
        };

        div()
            .id(("dock-pane-wrap", kind as usize))
            .relative()
            .size_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .on_drag_move(cx.listener(
                move |this, ev: &DragMoveEvent<PaneDragPayload>, _window, cx| {
                    let src = ev.drag(cx).0;
                    if src == kind {
                        return;
                    }
                    if ev.bounds.contains(&ev.event.position) {
                        let w = f32::from(ev.bounds.size.width).max(1.0);
                        let h = f32::from(ev.bounds.size.height).max(1.0);
                        let rx = f32::from(ev.event.position.x - ev.bounds.origin.x) / w;
                        let ry = f32::from(ev.event.position.y - ev.bounds.origin.y) / h;
                        let next = Some((kind, compute_drop_zone(rx, ry)));
                        if this.pane_drop_target != next {
                            this.pane_drop_target = next;
                            cx.notify();
                        }
                    } else if this
                        .pane_drop_target
                        .is_some_and(|(target_kind, _)| target_kind == kind)
                    {
                        this.pane_drop_target = None;
                        cx.notify();
                    }
                },
            ))
            .on_drop(
                cx.listener(move |this, payload: &PaneDragPayload, _window, cx| {
                    let zone = this
                        .pane_drop_target
                        .and_then(|(target_kind, z)| (target_kind == kind).then_some(z))
                        .unwrap_or(DropZone::Swap);
                    this.apply_pane_drop(payload.0, kind, zone, cx);
                }),
            )
            .child(content)
            // VS Code / Zed-style single frosted 50% split preview (shown ONLY on the hovered pane)
            .when_some(active_zone, |el, zone| {
                let (zone_icon, zone_label) = match zone {
                    DropZone::Left => (IconName::MoveLeft, self.t("layout.drop.left")),
                    DropZone::Right => (IconName::MoveRight, self.t("layout.drop.right")),
                    DropZone::Top => (IconName::MoveUp, self.t("layout.drop.top")),
                    DropZone::Bottom => (IconName::MoveDown, self.t("layout.drop.bottom")),
                    DropZone::Swap => (IconName::LayoutDashboard, self.t("layout.drop.swap")),
                };
                let badge = h_flex()
                    .px(tokens::SPACE_3)
                    .py(tokens::SPACE_1_5)
                    .gap(tokens::SPACE_1_5)
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .bg(pal.primary)
                    .text_color(pal.primary_fg)
                    .shadow_md()
                    .child(wf_icon_colored(zone_icon, tokens::ICON_SM, pal.primary_fg))
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(zone_label),
                    );
                let base_region = div()
                    .absolute()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(tokens::RADIUS_LG)
                    .border_2()
                    .border_color(pal.primary)
                    .bg(pal.primary_bg)
                    .child(badge);
                let region = match zone {
                    DropZone::Left => base_region
                        .top(tokens::SPACE_1_5)
                        .bottom(tokens::SPACE_1_5)
                        .left(tokens::SPACE_1_5)
                        .w(relative(0.49)),
                    DropZone::Right => base_region
                        .top(tokens::SPACE_1_5)
                        .bottom(tokens::SPACE_1_5)
                        .right(tokens::SPACE_1_5)
                        .w(relative(0.49)),
                    DropZone::Top => base_region
                        .top(tokens::SPACE_1_5)
                        .left(tokens::SPACE_1_5)
                        .right(tokens::SPACE_1_5)
                        .h(relative(0.49)),
                    DropZone::Bottom => base_region
                        .bottom(tokens::SPACE_1_5)
                        .left(tokens::SPACE_1_5)
                        .right(tokens::SPACE_1_5)
                        .h(relative(0.49)),
                    DropZone::Swap => base_region.inset(tokens::SPACE_1_5),
                };
                el.child(div().absolute().inset_0().bg(pal.drag_scrim).child(region))
            })
            .into_any_element()
    }

    fn render_layout_node(
        &self,
        node: &LayoutNode,
        path_id: u64,
        active_drag: Option<PaneKind>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            LayoutNode::Leaf { pane } => {
                let body = self.render_pane_content(*pane, cx);
                self.wrap_dockable_pane(*pane, body, active_drag, cx)
            }
            LayoutNode::Split { axis, children } => {
                // Include a deterministic child-composition signature in the resizable group key
                // so toggling the Packet or AI pane never reuses stale N-1 panel widths and causes
                // a 1-frame jump on the next hover/repaint.
                let mut child_sig = 0u64;
                for ch in children {
                    let code = match ch {
                        LayoutNode::Leaf { pane } => (*pane as u64) + 1,
                        LayoutNode::Split { axis, .. } => match axis {
                            SplitAxis::Horizontal => 9,
                            SplitAxis::Vertical => 10,
                        },
                    };
                    child_sig = child_sig.wrapping_mul(17).wrapping_add(code);
                }
                let group_key = (self.layout_version << 32) ^ (child_sig << 16) ^ path_id;
                let mut group = match axis {
                    SplitAxis::Horizontal => h_resizable(("wf-split-h", group_key)),
                    SplitAxis::Vertical => v_resizable(("wf-split-v", group_key)),
                };
                for (idx, child) in children.iter().enumerate() {
                    let child_id = path_id.wrapping_mul(31).wrapping_add(idx as u64 + 1);
                    let child_el = self.render_layout_node(child, child_id, active_drag, cx);
                    let panel = match (*axis, child) {
                        (
                            SplitAxis::Horizontal,
                            LayoutNode::Leaf {
                                pane: PaneKind::Flows,
                            },
                        ) => resizable_panel()
                            .size(tokens::FLOWS_DEFAULT_W)
                            .size_range(tokens::FLOWS_MIN_W..tokens::FLOWS_MAX_W)
                            .child(child_el),
                        (
                            SplitAxis::Horizontal,
                            LayoutNode::Leaf {
                                pane: PaneKind::Packet,
                            },
                        ) => resizable_panel()
                            .size(tokens::PACKET_DEFAULT_W)
                            .size_range(tokens::PACKET_MIN_W..tokens::PACKET_MAX_W)
                            .child(child_el),
                        (SplitAxis::Horizontal, LayoutNode::Leaf { pane: PaneKind::Ai }) => {
                            resizable_panel()
                                .size(tokens::AI_DEFAULT_W)
                                .size_range(tokens::AI_MIN_W..tokens::AI_MAX_W)
                                .child(child_el)
                        }
                        (SplitAxis::Vertical, _) => resizable_panel()
                            .size_range(px(140.)..px(2400.))
                            .child(child_el),
                        _ => resizable_panel()
                            .size_range(px(220.)..px(3200.))
                            .child(child_el),
                    };
                    group = group.child(panel);
                }
                group.into_any_element()
            }
        }
    }

    fn begin_ai_float_drag(
        &mut self,
        mode: FloatDragMode,
        ev: &MouseDownEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        cx.stop_propagation();
        let vp = window.viewport_size();
        let cur = self
            .ai_float_rect
            .resolve_clamped(f32::from(vp.width), f32::from(vp.height));
        self.ai_float_rect = cur;
        self.ai_float_dragging = true;
        let title = SharedString::from(self.t("ai.panel.title"));
        let drag = FloatDragState {
            mode,
            start_mouse: ev.position,
            start_rect: cur,
        };
        self.float_overlay
            .update(cx, |ov, cx| ov.begin_drag(drag, title, cx));
        cx.notify();
    }

    fn finish_ai_float_drag(&mut self, final_rect: FloatingRect, cx: &mut Context<Self>) {
        self.ai_float_rect = final_rect;
        self.ai_float_dragging = false;
        self.persist_layout_settings();
        cx.notify();
    }

    fn render_floating_ai(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let vp = window.viewport_size();
        let rect = self
            .ai_float_rect
            .resolve_clamped(f32::from(vp.width), f32::from(vp.height));

        div()
            .id("ai-floating-window")
            .occlude()
            .absolute()
            .left(px(rect.x))
            .top(px(rect.y))
            .w(px(rect.width))
            .h(px(rect.height))
            .rounded(tokens::RADIUS_MODAL)
            .border_1()
            .border_color(pal.border_strong)
            .bg(pal.workspace)
            .shadow_lg()
            .overflow_hidden()
            .child(self.render_ai(true, cx))
            // Right edge resize handle
            .child(
                div()
                    .id("ai-float-resize-e")
                    .absolute()
                    .top(px(36.))
                    .bottom(px(14.))
                    .right_0()
                    .w(px(6.))
                    .cursor_ew_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_ai_float_drag(FloatDragMode::ResizeE, ev, window, cx);
                        }),
                    ),
            )
            // Left edge resize handle
            .child(
                div()
                    .id("ai-float-resize-w")
                    .absolute()
                    .top(px(36.))
                    .bottom(px(14.))
                    .left_0()
                    .w(px(6.))
                    .cursor_ew_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_ai_float_drag(FloatDragMode::ResizeW, ev, window, cx);
                        }),
                    ),
            )
            // Bottom edge resize handle
            .child(
                div()
                    .id("ai-float-resize-s")
                    .absolute()
                    .left(px(12.))
                    .right(px(14.))
                    .bottom_0()
                    .h(px(6.))
                    .cursor_ns_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_ai_float_drag(FloatDragMode::ResizeS, ev, window, cx);
                        }),
                    ),
            )
            // Bottom-right corner resize handle
            .child(
                div()
                    .id("ai-float-resize-se")
                    .absolute()
                    .right_0()
                    .bottom_0()
                    .w(px(16.))
                    .h(px(16.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_nwse_resize()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev, window, cx| {
                            this.begin_ai_float_drag(FloatDragMode::ResizeSe, ev, window, cx);
                        }),
                    )
                    .child(wf_icon_colored(
                        IconName::MoveDiagonal2,
                        tokens::ICON_XS,
                        pal.faint,
                    )),
            )
    }

    fn open_provider_editor(
        &mut self,
        prov: &ProviderConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ai_prov_modal_open = true;
        self.ai_prov_modal_is_new = false;
        self.ai_prov_modal_id = prov.id.clone();
        self.ai_prov_modal_preset = prov.preset;
        self.ai_prov_modal_protocol = prov.protocol;
        self.ai_prov_modal_verified = prov.verified;
        self.ai_prov_preset_menu_open = false;
        self.ai_prov_modal_status = None;
        self.ai_prov_modal_tested_models = None;

        let name = prov.display_name.clone();
        let base_url = prov.display_base_url();
        let models_url = prov.models_url.clone().unwrap_or_default();
        let proxy_url = prov.proxy_url.clone().unwrap_or_default();
        let api_key = prov.api_key.clone().unwrap_or_default();
        let api_key_env = prov.api_key_env.clone().unwrap_or_default();
        let timeout = prov.effective_timeout_secs().to_string();
        let headers = ProviderConfig::format_headers_input(&prov.extra_headers);

        self.ai_prov_name_input
            .update(cx, |inp, cx| inp.set_value(name, window, cx));
        self.ai_endpoint_input
            .update(cx, |inp, cx| inp.set_value(base_url, window, cx));
        self.ai_prov_models_url_input
            .update(cx, |inp, cx| inp.set_value(models_url, window, cx));
        self.ai_prov_proxy_input
            .update(cx, |inp, cx| inp.set_value(proxy_url, window, cx));
        self.ai_prov_api_key_input.update(cx, |inp, cx| {
            inp.set_masked(true, window, cx);
            inp.set_value(api_key, window, cx);
        });
        self.ai_env_input
            .update(cx, |inp, cx| inp.set_value(api_key_env, window, cx));
        self.ai_prov_timeout_input
            .update(cx, |inp, cx| inp.set_value(timeout, window, cx));
        self.ai_prov_headers_input
            .update(cx, |inp, cx| inp.set_value(headers, window, cx));
        cx.notify();
    }

    fn open_new_provider_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = self.ai_custom_counter;
        self.ai_prov_modal_open = true;
        self.ai_prov_modal_is_new = true;
        self.ai_prov_modal_id = format!("prov-{n}");
        self.ai_prov_modal_verified = false;
        self.ai_prov_preset_menu_open = false;
        self.ai_prov_modal_status = None;
        self.ai_prov_modal_tested_models = None;

        self.ai_prov_models_url_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        self.ai_prov_proxy_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        self.ai_prov_api_key_input.update(cx, |inp, cx| {
            inp.set_masked(true, window, cx);
            inp.set_value(String::new(), window, cx);
        });
        self.ai_prov_timeout_input
            .update(cx, |inp, cx| inp.set_value("60".to_string(), window, cx));
        self.ai_prov_headers_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        self.apply_provider_preset_to_modal(ProviderPreset::OpenAi, window, cx);
    }

    fn apply_provider_preset_to_modal(
        &mut self,
        preset: ProviderPreset,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let sample = ProviderConfig::from_preset("tmp", preset, Vec::new());
        self.ai_prov_modal_preset = preset;
        self.ai_prov_modal_protocol = sample.protocol;
        self.ai_prov_modal_verified = false;
        self.ai_prov_modal_tested_models = None;
        self.ai_prov_preset_menu_open = false;
        let name = if preset == ProviderPreset::Custom {
            String::new()
        } else {
            sample.display_name.clone()
        };
        let base_url = if preset == ProviderPreset::Custom {
            String::new()
        } else {
            sample.display_base_url()
        };
        let env_val = sample.api_key_env.clone().unwrap_or_default();
        self.ai_prov_name_input
            .update(cx, |inp, cx| inp.set_value(name, window, cx));
        self.ai_endpoint_input
            .update(cx, |inp, cx| inp.set_value(base_url, window, cx));
        self.ai_prov_models_url_input
            .update(cx, |inp, cx| inp.set_value(String::new(), window, cx));
        self.ai_env_input
            .update(cx, |inp, cx| inp.set_value(env_val, window, cx));
        self.ai_prov_modal_status = None;
        cx.notify();
    }

    fn set_modal_interface_family(
        &mut self,
        next_proto: ApiProtocol,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cur_url = self.ai_endpoint_input.read(cx).value().trim().to_string();
        let is_default_url = cur_url.is_empty()
            || matches!(
                cur_url.as_str(),
                "https://api.openai.com/v1"
                    | "https://api.anthropic.com"
                    | "https://api.anthropic.com/v1"
                    | "https://generativelanguage.googleapis.com/v1beta"
                    | "https://localhost/v1"
            );
        self.ai_prov_modal_protocol = next_proto;
        if is_default_url {
            let suggested = match next_proto {
                ApiProtocol::OpenAiChatCompletions | ApiProtocol::OpenAiResponses => {
                    "https://api.openai.com/v1"
                }
                ApiProtocol::AnthropicMessages => "https://api.anthropic.com",
                ApiProtocol::GeminiGenerateContent => {
                    "https://generativelanguage.googleapis.com/v1beta"
                }
            };
            self.ai_endpoint_input.update(cx, |inp, cx| {
                inp.set_value(suggested.to_string(), window, cx)
            });
        }
        cx.notify();
    }

    fn build_provider_from_modal(&self, cx: &App) -> Result<ProviderConfig, String> {
        let name = self.ai_prov_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            return Err(crate::i18n::tr("请填写服务商名称").to_string());
        }
        let raw_url = self.ai_endpoint_input.read(cx).value().trim().to_string();
        let Some(endpoint) = EndpointSpec::parse_endpoint(&raw_url) else {
            return Err(
                crate::i18n::tr("基础地址格式无效，请填写如 https://api.deepseek.com/v1")
                    .to_string(),
            );
        };
        let models_url = {
            let v = self
                .ai_prov_models_url_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            (!v.is_empty()).then_some(v)
        };
        let proxy_url = {
            let v = self.ai_prov_proxy_input.read(cx).value().trim().to_string();
            (!v.is_empty()).then_some(v)
        };
        let api_key = {
            let v = self
                .ai_prov_api_key_input
                .read(cx)
                .value()
                .trim()
                .to_string();
            (!v.is_empty()).then_some(v)
        };
        let api_key_env = {
            let v = self.ai_env_input.read(cx).value().trim().to_string();
            (!v.is_empty()).then_some(v)
        };
        let timeout_raw = self
            .ai_prov_timeout_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let timeout_secs = if timeout_raw.is_empty() {
            None
        } else {
            match timeout_raw.parse::<u32>() {
                Ok(n) if (5..=600).contains(&n) => Some(n),
                _ => {
                    return Err(crate::i18n::tr("超时时间请填写 5–600 之间的整数秒").to_string());
                }
            }
        };
        let headers_raw = self.ai_prov_headers_input.read(cx).value().to_string();
        let extra_headers = ProviderConfig::parse_headers_input(&headers_raw);

        let existing = self
            .ai_settings
            .providers
            .iter()
            .find(|p| !self.ai_prov_modal_is_new && p.id == self.ai_prov_modal_id);

        let models = if let Some(ref tested) = self.ai_prov_modal_tested_models {
            tested.clone()
        } else {
            existing.map(|p| p.models.clone()).unwrap_or_default()
        };
        let verified = self.ai_prov_modal_verified
            || existing.is_some_and(|p| p.verified && !models.is_empty());

        Ok(ProviderConfig {
            id: self.ai_prov_modal_id.clone(),
            display_name: name,
            preset: self.ai_prov_modal_preset,
            protocol: self.ai_prov_modal_protocol,
            endpoint,
            models_url,
            proxy_url,
            api_key,
            api_key_env,
            extra_headers,
            timeout_secs,
            models,
            verified,
            enabled: existing.map(|p| p.enabled).unwrap_or(true),
        })
    }

    fn save_provider_modal(&mut self, cx: &mut Context<Self>) {
        match self.build_provider_from_modal(cx) {
            Ok(mut updated) => {
                if self.ai_prov_modal_is_new {
                    let slug = match updated.preset {
                        ProviderPreset::OpenAi => "openai",
                        ProviderPreset::DeepSeek => "deepseek",
                        ProviderPreset::Anthropic => "anthropic",
                        ProviderPreset::GoogleGemini => "gemini",
                        ProviderPreset::OpenRouter => "openrouter",
                        ProviderPreset::SiliconFlow => "siliconflow",
                        ProviderPreset::QwenDashScope => "qwen",
                        ProviderPreset::ZhipuGlm => "zhipu",
                        ProviderPreset::Moonshot => "moonshot",
                        ProviderPreset::Ollama => "ollama",
                        ProviderPreset::Custom => "custom",
                    };
                    let mut seq = self.ai_custom_counter;
                    let mut candidate = format!("{slug}-{seq}");
                    while self.ai_settings.providers.iter().any(|p| p.id == candidate) {
                        seq += 1;
                        candidate = format!("{slug}-{seq}");
                    }
                    self.ai_custom_counter = seq + 1;
                    updated.id = candidate;
                }
                let target_id = updated.id.clone();
                let target_name = updated.display_name.clone();
                let first_verified_model = if updated.enabled && updated.verified {
                    updated.models.first().cloned()
                } else {
                    None
                };

                if self.ai_prov_modal_is_new {
                    self.ai_settings.providers.push(updated);
                } else if let Some(slot) = self
                    .ai_settings
                    .providers
                    .iter_mut()
                    .find(|p| p.id == target_id)
                {
                    *slot = updated;
                }
                self.ai_settings.inspect_provider(&target_id);
                if self.ai_settings.default_target.is_none()
                    && let Some(model) = first_verified_model
                {
                    self.ai_settings.set_default_api(&target_id, &model);
                    if self.ai_active_target.is_none() {
                        self.ai_active_target = self.ai_settings.default_target.clone();
                    }
                }
                self.persist_ai_settings();
                self.ai_prov_modal_open = false;
                self.ai_prov_preset_menu_open = false;
                self.ai_prov_modal_status = None;
                self.ai_prov_modal_tested_models = None;
                self.settings_status = Some(crate::tr_fmt!(
                    "已保存服务商「{target_name}」",
                    "Saved provider \"{target_name}\""
                ));
                cx.notify();
            }
            Err(err) => {
                self.ai_prov_modal_status = Some((false, err));
                cx.notify();
            }
        }
    }

    fn test_provider_modal(&mut self, cx: &mut Context<Self>) {
        let draft = match self.build_provider_from_modal(cx) {
            Ok(p) => p,
            Err(err) => {
                self.ai_prov_modal_status = Some((false, err));
                cx.notify();
                return;
            }
        };
        match fetch_provider_models_live(&draft) {
            Ok(models) => {
                let count = models.len();
                self.ai_prov_modal_verified = true;
                if !models.is_empty() {
                    self.ai_prov_modal_tested_models = Some(models);
                }
                let action_word = if self.ai_prov_modal_is_new {
                    self.t("ai.prov.btn.add")
                } else {
                    self.t("common.save")
                };
                self.ai_prov_modal_status = Some((
                    true,
                    crate::tr_fmt!(
                        "连接成功，获取到 {count} 个可用模型（点击「{action_word}」生效）",
                        "Connected: found {count} model(s) (click {action_word} to apply)"
                    ),
                ));
            }
            Err(err) => {
                self.ai_prov_modal_verified = false;
                self.ai_prov_modal_status = Some((
                    false,
                    crate::tr_fmt!("连接测试失败：{err}", "Connection test failed: {err}"),
                ));
            }
        }
        cx.notify();
    }

    fn render_provider_editor_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let is_openai_family = matches!(
            self.ai_prov_modal_protocol,
            ApiProtocol::OpenAiChatCompletions | ApiProtocol::OpenAiResponses
        );
        let is_anthropic = self.ai_prov_modal_protocol == ApiProtocol::AnthropicMessages;
        let is_gemini = self.ai_prov_modal_protocol == ApiProtocol::GeminiGenerateContent;

        let label_with_tip = |label: &'static str, tip: Option<&'static str>, id: &'static str| {
            h_flex()
                .items_center()
                .gap(tokens::SPACE_1)
                .child(
                    div()
                        .text_size(tokens::FONT_COMPACT)
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(pal.fg)
                        .child(label),
                )
                .when_some(tip, |el, tip_text| {
                    el.child(
                        div()
                            .id(id)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_color(pal.muted)
                            .hover(|s| s.text_color(pal.fg))
                            .tooltip(move |window, cx| Tooltip::new(tip_text).build(window, cx))
                            .child(wf_icon(IconName::Info, tokens::ICON_XS)),
                    )
                })
        };

        let mut body = v_flex()
            .id("ai-prov-modal-body")
            .w_full()
            .flex_shrink(1.0)
            .min_h_0()
            .overflow_y_scroll()
            .p(tokens::SPACE_4)
            .gap(tokens::SPACE_3);

        // Provider selector dropdown when creating a new provider (Motty-style)
        if self.ai_prov_modal_is_new {
            let preset_icon = |p: ProviderPreset| match p {
                ProviderPreset::OpenAi
                | ProviderPreset::DeepSeek
                | ProviderPreset::Anthropic
                | ProviderPreset::GoogleGemini => IconName::Sparkles,
                ProviderPreset::Ollama => IconName::Terminal,
                ProviderPreset::Custom => IconName::Settings,
                _ => IconName::Globe,
            };
            let cur_preset = self.ai_prov_modal_preset;
            let menu_open = self.ai_prov_preset_menu_open;

            let dropdown_trigger = div()
                .relative()
                .w_full()
                .child(
                    h_flex()
                        .id("prov-preset-dropdown-trigger")
                        .w_full()
                        .h(tokens::CONTROL_H_MD)
                        .px(tokens::SPACE_3)
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .justify_between()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(if menu_open {
                            pal.primary
                        } else {
                            pal.border_strong
                        })
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _window, cx| {
                                cx.stop_propagation();
                                this.ai_prov_preset_menu_open = !this.ai_prov_preset_menu_open;
                                cx.notify();
                            }),
                        )
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .child(wf_icon_colored(
                                    preset_icon(cur_preset),
                                    tokens::ICON_SM,
                                    pal.fg,
                                ))
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.fg)
                                        .child(cur_preset.label()),
                                ),
                        )
                        .child(wf_icon_colored(
                            IconName::ChevronDown,
                            tokens::ICON_XS,
                            pal.muted,
                        )),
                )
                .when(menu_open, |el| {
                    let mut list = v_flex()
                        .id("prov-preset-dropdown-scroll")
                        .w_full()
                        .max_h(px(276.))
                        .overflow_y_scroll()
                        .gap(px(2.));
                    for (idx, preset) in ProviderPreset::ALL.into_iter().enumerate() {
                        let is_sel = cur_preset == preset;
                        let host_hint = if preset == ProviderPreset::Custom {
                            String::new()
                        } else {
                            preset.default_endpoint().host
                        };
                        list = list.child(
                            h_flex()
                                .id(("prov-preset-opt", idx))
                                .h(tokens::MENU_ITEM_H)
                                .px(tokens::MENU_ITEM_PX)
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .justify_between()
                                .rounded(tokens::RADIUS_MD)
                                .bg(if is_sel {
                                    pal.surface_selected
                                } else {
                                    pal.transparent
                                })
                                .cursor_pointer()
                                .hover(|s| s.bg(pal.primary).text_color(pal.primary_fg))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.apply_provider_preset_to_modal(preset, window, cx);
                                    }),
                                )
                                .child(
                                    h_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(tokens::SPACE_1_5)
                                        .items_center()
                                        .child(wf_icon(preset_icon(preset), tokens::ICON_XS))
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(tokens::FONT_COMPACT)
                                                .font_weight(if is_sel {
                                                    FontWeight::SEMIBOLD
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .child(preset.label()),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .gap(tokens::SPACE_1_5)
                                        .items_center()
                                        .when(!host_hint.is_empty(), |e| {
                                            e.child(
                                                div()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_MICRO)
                                                    .text_color(pal.muted)
                                                    .child(SharedString::from(host_hint)),
                                            )
                                        })
                                        .when(is_sel, |e| {
                                            e.child(wf_icon_colored(
                                                IconName::Check,
                                                tokens::ICON_XS,
                                                pal.primary,
                                            ))
                                        }),
                                ),
                        );
                    }

                    el.child(
                        deferred(
                            v_flex()
                                .id("prov-preset-dropdown-menu")
                                .occlude()
                                .absolute()
                                .top_full()
                                .left_0()
                                .right_0()
                                .mt(tokens::MENU_OFFSET)
                                .p(tokens::MENU_PADDING)
                                .rounded(tokens::RADIUS_POPOVER)
                                .border_1()
                                .border_color(pal.border_strong)
                                .bg(pal.surface)
                                .shadow_lg()
                                .child(list),
                        )
                        .with_priority(60),
                    )
                });

            body = body.child(
                v_flex()
                    .w_full()
                    .gap(tokens::SPACE_1_5)
                    .child(label_with_tip(
                        self.t("ai.prov.field.provider"),
                        None,
                        "tip-prov-preset",
                    ))
                    .child(dropdown_trigger),
            );
        }

        // 1. Name
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.name"),
                    None,
                    "tip-prov-name",
                ))
                .child(wf_input(&self.ai_prov_name_input)),
        );

        // 2. Interface Type (OpenAI Compatible | Anthropic | Google Gemini)
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.interface"),
                    None,
                    "tip-prov-iface",
                ))
                .child(
                    segmented_track(pal)
                        .w_full()
                        .child(
                            segmented_item(
                                "prov-iface-openai",
                                self.t("ai.prov.iface.openai"),
                                is_openai_family,
                                pal,
                            )
                            .flex_1()
                            .justify_center()
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    let next = if matches!(
                                        this.ai_prov_modal_protocol,
                                        ApiProtocol::OpenAiResponses
                                    ) {
                                        ApiProtocol::OpenAiResponses
                                    } else {
                                        ApiProtocol::OpenAiChatCompletions
                                    };
                                    this.set_modal_interface_family(next, window, cx);
                                },
                            )),
                        )
                        .child(
                            segmented_item(
                                "prov-iface-anthropic",
                                self.t("ai.prov.iface.anthropic"),
                                is_anthropic,
                                pal,
                            )
                            .flex_1()
                            .justify_center()
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.set_modal_interface_family(
                                        ApiProtocol::AnthropicMessages,
                                        window,
                                        cx,
                                    );
                                },
                            )),
                        )
                        .child(
                            segmented_item(
                                "prov-iface-gemini",
                                self.t("ai.prov.iface.gemini"),
                                is_gemini,
                                pal,
                            )
                            .flex_1()
                            .justify_center()
                            .on_click(cx.listener(
                                |this, _, window, cx| {
                                    this.set_modal_interface_family(
                                        ApiProtocol::GeminiGenerateContent,
                                        window,
                                        cx,
                                    );
                                },
                            )),
                        ),
                ),
        );

        // 3. Request Format (Chat Completions | Responses) for OpenAI-compatible providers
        if is_openai_family {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap(tokens::SPACE_1_5)
                    .child(label_with_tip(
                        self.t("ai.prov.field.req_format"),
                        Some(self.t("ai.prov.field.req_format_tip")),
                        "tip-prov-format",
                    ))
                    .child(
                        segmented_track(pal)
                            .w_full()
                            .child(
                                segmented_item(
                                    "prov-fmt-chat",
                                    "Chat Completions",
                                    self.ai_prov_modal_protocol
                                        == ApiProtocol::OpenAiChatCompletions,
                                    pal,
                                )
                                .flex_1()
                                .justify_center()
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.ai_prov_modal_protocol =
                                            ApiProtocol::OpenAiChatCompletions;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                segmented_item(
                                    "prov-fmt-responses",
                                    "Responses",
                                    self.ai_prov_modal_protocol == ApiProtocol::OpenAiResponses,
                                    pal,
                                )
                                .flex_1()
                                .justify_center()
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.ai_prov_modal_protocol = ApiProtocol::OpenAiResponses;
                                        cx.notify();
                                    },
                                )),
                            ),
                    ),
            );
        }

        // 4. Base URL
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.base_url"),
                    None,
                    "tip-prov-base-url",
                ))
                .child(wf_input(&self.ai_endpoint_input).font_family(mono.clone())),
        );

        // 5. Models List URL override
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.models_url"),
                    Some(self.t("ai.prov.field.models_url_tip")),
                    "tip-prov-models-url",
                ))
                .child(wf_input(&self.ai_prov_models_url_input).font_family(mono.clone())),
        );

        // 6. Proxy
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.proxy"),
                    Some(self.t("ai.prov.field.proxy_tip")),
                    "tip-prov-proxy",
                ))
                .child(wf_input(&self.ai_prov_proxy_input).font_family(mono.clone())),
        );

        // 7. API Key (masked with built-in eye show/hide toggle)
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.api_key"),
                    None,
                    "tip-prov-api-key",
                ))
                .child(
                    wf_input(&self.ai_prov_api_key_input)
                        .mask_toggle()
                        .font_family(mono.clone()),
                ),
        );

        // 8. Env Var Fallback + Timeout (compact two-column row)
        body = body.child(
            h_flex()
                .w_full()
                .gap(tokens::SPACE_3)
                .items_end()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(tokens::SPACE_1_5)
                        .child(label_with_tip(
                            self.t("ai.prov.field.env_fallback"),
                            None,
                            "tip-prov-env",
                        ))
                        .child(wf_input(&self.ai_env_input).font_family(mono.clone())),
                )
                .child(
                    v_flex()
                        .w(px(110.))
                        .flex_shrink_0()
                        .gap(tokens::SPACE_1_5)
                        .child(label_with_tip(
                            self.t("ai.prov.field.timeout"),
                            None,
                            "tip-prov-timeout",
                        ))
                        .child(wf_input(&self.ai_prov_timeout_input).font_family(mono.clone())),
                ),
        );

        // 9. Custom Headers (optional)
        body = body.child(
            v_flex()
                .w_full()
                .gap(tokens::SPACE_1_5)
                .child(label_with_tip(
                    self.t("ai.prov.field.headers"),
                    Some(self.t("ai.prov.field.headers_tip")),
                    "tip-prov-headers",
                ))
                .child(wf_input(&self.ai_prov_headers_input).font_family(mono)),
        );

        // Optional inline status / test feedback banner
        if let Some((ok, ref msg)) = self.ai_prov_modal_status {
            body = body.child(
                h_flex()
                    .w_full()
                    .px(tokens::SPACE_3)
                    .py(tokens::SPACE_2)
                    .gap(tokens::SPACE_1_5)
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(if ok { pal.green_bd } else { pal.red_bd })
                    .bg(if ok { pal.green_bg } else { pal.red_bg })
                    .child(status_dot(if ok { pal.green } else { pal.red }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(if ok { pal.green } else { pal.red })
                            .child(SharedString::from(msg.clone())),
                    ),
            );
        }

        let title = if self.ai_prov_modal_is_new {
            self.t("ai.prov.modal.add_title")
        } else {
            self.t("ai.prov.modal.edit_title")
        };

        modal_overlay("ai-prov-modal-backdrop", dark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    cx.stop_propagation();
                    this.ai_prov_modal_open = false;
                    this.ai_prov_preset_menu_open = false;
                    this.ai_prov_modal_status = None;
                    cx.notify();
                }),
            )
            .child(
                modal_card_auto("ai-prov-modal-card", ModalTier::Compact, pal)
                    .max_h_full()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _window, cx| {
                            cx.stop_propagation();
                            if this.ai_prov_preset_menu_open {
                                this.ai_prov_preset_menu_open = false;
                                cx.notify();
                            }
                        }),
                    )
                    .child(
                        modal_header_bar(pal)
                            .h_auto()
                            .py(tokens::SPACE_3)
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(tokens::SPACE_0_5)
                                    .child(modal_title(title, pal))
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .child(self.t("ai.prov.modal.subtitle")),
                                    ),
                            )
                            .child(modal_close_btn("ai-prov-modal-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.ai_prov_modal_open = false;
                                    this.ai_prov_modal_status = None;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(body)
                    .child(
                        modal_footer_bar(pal)
                            .child(
                                Button::new("ai-prov-modal-test")
                                    .outline()
                                    .small()
                                    .icon(IconName::Plug)
                                    .label(self.t("ai.prov.btn.test"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.test_provider_modal(cx);
                                    })),
                            )
                            .child(
                                h_flex()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(
                                        Button::new("ai-prov-modal-cancel")
                                            .ghost()
                                            .small()
                                            .label(self.t("common.cancel"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.ai_prov_modal_open = false;
                                                this.ai_prov_preset_menu_open = false;
                                                this.ai_prov_modal_status = None;
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        Button::new("ai-prov-modal-save")
                                            .primary()
                                            .small()
                                            .label(if self.ai_prov_modal_is_new {
                                                self.t("ai.prov.btn.add")
                                            } else {
                                                self.t("common.save")
                                            })
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.save_provider_modal(cx);
                                            })),
                                    ),
                            ),
                    ),
            )
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let border = pal.border;
        let sidebar = pal.shell;
        let card_bg = pal.surface;
        let active_bg = pal.surface_selected;
        let muted = pal.muted;
        let mono = cx.theme().mono_font_family.clone();

        let nav_item = |id: &'static str,
                        icon: IconName,
                        label: &'static str,
                        active: bool,
                        cx: &mut Context<Self>| {
            h_flex()
                .id(SharedString::from(format!("settings-nav-{id}")))
                .w_full()
                .h(tokens::CONTROL_H_MD)
                .px(tokens::SPACE_2)
                .gap(tokens::SPACE_2)
                .items_center()
                .rounded(tokens::RADIUS_MD)
                .cursor_pointer()
                .text_size(tokens::FONT_BODY)
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if active { pal.fg } else { pal.muted })
                .bg(if active { active_bg } else { sidebar })
                .when(!active, |el| {
                    el.hover(move |s| s.bg(pal.surface_hover).text_color(pal.fg))
                })
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.settings_tab = id;
                    cx.notify();
                }))
                .child(
                    div()
                        .w(tokens::ICON_MD)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(if active { pal.primary } else { pal.muted })
                        .child(wf_icon(icon, tokens::ICON_MD)),
                )
                .child(label)
        };

        let mut content = v_flex()
            .id("settings-content-scroll")
            .flex_1()
            .h_full()
            .min_w_0()
            .min_h_0()
            .justify_start()
            .items_stretch()
            .overflow_y_scroll()
            .px_8()
            .py_6()
            .gap_5()
            .text_size(tokens::FONT_BODY);

        match self.settings_tab {
            "ai" => {
                let is_prov = self.ai_settings_subtab == "providers";
                let resolved_default = self.ai_settings.resolve_default_target();
                let (def_kind_tag, def_display_label) = match resolved_default {
                    Some(ref t) => self.describe_ai_target(t),
                    None => ("", self.t("ai.default.none").to_string()),
                };

                // Page header + single global default card (shared across API & CLI lines) + sub-tabs
                content = content
                    .child(
                        div()
                            .text_size(tokens::FONT_PAGE_TITLE)
                            .font_weight(FontWeight::BOLD)
                            .text_color(pal.fg)
                            .child(crate::i18n::tr("AI 模型配置")),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(tokens::FONT_CAPTION)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(muted)
                                    .child(self.t("ai.default.section")),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .px_4()
                                    .py(px(14.))
                                    .gap_4()
                                    .items_center()
                                    .justify_between()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_1()
                                    .border_color(border)
                                    .bg(card_bg)
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(px(3.))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(self.t("ai.default.title")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .text_color(muted)
                                                    .child(self.t("ai.default.desc")),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .max_w(px(280.))
                                            .px_3()
                                            .py(px(6.))
                                            .gap(tokens::SPACE_1_5)
                                            .items_center()
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(border)
                                            .bg(sidebar)
                                            .when(!def_kind_tag.is_empty(), |el| {
                                                el.child(pill_badge(
                                                    def_kind_tag,
                                                    if def_kind_tag == "CLI" {
                                                        pal.violet
                                                    } else {
                                                        pal.blue
                                                    },
                                                    if def_kind_tag == "CLI" {
                                                        pal.violet_bg
                                                    } else {
                                                        pal.blue_bg
                                                    },
                                                    if def_kind_tag == "CLI" {
                                                        pal.violet_bd
                                                    } else {
                                                        pal.blue_bd
                                                    },
                                                ))
                                            })
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .text_color(pal.fg)
                                                    .child(SharedString::from(def_display_label)),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_5()
                            .border_b_1()
                            .border_color(border)
                            .child(
                                div()
                                    .id("ai-subtab-providers")
                                    .pb(px(9.))
                                    .cursor_pointer()
                                    .text_size(tokens::FONT_BODY)
                                    .font_weight(if is_prov {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(if is_prov { pal.fg } else { muted })
                                    .border_b_2()
                                    .border_color(if is_prov { pal.fg } else { pal.transparent })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.ai_settings_subtab = "providers";
                                        cx.notify();
                                    }))
                                    .child(crate::i18n::tr("服务商与模型")),
                            )
                            .child(
                                div()
                                    .id("ai-subtab-cli")
                                    .pb(px(9.))
                                    .cursor_pointer()
                                    .text_size(tokens::FONT_BODY)
                                    .font_weight(if !is_prov {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(if !is_prov { pal.fg } else { muted })
                                    .border_b_2()
                                    .border_color(if !is_prov { pal.fg } else { pal.transparent })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.ai_settings_subtab = "cli";
                                        cx.notify();
                                    }))
                                    .child("Agent CLI"),
                            ),
                    );

                if is_prov {
                    let resolved_id = self
                        .ai_settings
                        .resolved_selected_provider_id()
                        .map(str::to_string);

                    // Section 1: 服务商 (user-added providers only; no pre-seeded built-ins)
                    let mut providers_card = v_flex()
                        .w_full()
                        .rounded(tokens::RADIUS_LG)
                        .border_1()
                        .border_color(border)
                        .bg(card_bg)
                        .overflow_hidden();

                    if self.ai_settings.providers.is_empty() {
                        providers_card = providers_card.child(
                            div()
                                .w_full()
                                .px_4()
                                .py_4()
                                .border_b_1()
                                .border_color(border)
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(self.t("ai.prov.empty")),
                        );
                    }

                    for (pi, prov) in self.ai_settings.providers.iter().enumerate() {
                        let pid = prov.id.clone();
                        let prov_for_edit = prov.clone();
                        let pid_toggle = prov.id.clone();
                        let pid_del = prov.id.clone();
                        let is_sel = resolved_id.as_deref() == Some(prov.id.as_str());
                        let prov_enabled = prov.enabled;
                        let ep_display = prov.display_base_url();
                        let has_direct_key = prov
                            .api_key
                            .as_deref()
                            .is_some_and(|k| !k.trim().is_empty());
                        let has_env_key = prov
                            .api_key_env
                            .as_deref()
                            .is_some_and(|k| !k.trim().is_empty());
                        let has_proxy = prov
                            .proxy_url
                            .as_deref()
                            .is_some_and(|p| !p.trim().is_empty());
                        let proto_short = match prov.protocol {
                            ApiProtocol::OpenAiChatCompletions => "OpenAI · Chat",
                            ApiProtocol::OpenAiResponses => "OpenAI · Responses",
                            ApiProtocol::AnthropicMessages => "Anthropic",
                            ApiProtocol::GeminiGenerateContent => "Gemini",
                        };
                        let meta_line = format!("{proto_short}  ·  {ep_display}");

                        providers_card = providers_card.child(
                            h_flex()
                                .id(SharedString::from(format!("prov-item-{}", prov.id)))
                                .w_full()
                                .px_4()
                                .py(px(12.))
                                .gap_3()
                                .items_center()
                                .justify_between()
                                .when(pi == 0, |el| el.rounded_t(tokens::RADIUS_MD))
                                .border_b_1()
                                .border_color(border)
                                .bg(if is_sel { active_bg } else { card_bg })
                                .cursor_pointer()
                                .when(!is_sel, |el| {
                                    el.hover(move |s| s.bg(pal.surface_hover))
                                })
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.ai_settings.inspect_provider(&pid);
                                    this.settings_status = None;
                                    cx.notify();
                                }))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(3.))
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap(tokens::SPACE_1_5)
                                                .flex_wrap()
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_BODY)
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(if prov_enabled {
                                                            pal.fg
                                                        } else {
                                                            muted
                                                        })
                                                        .child(SharedString::from(
                                                            prov.display_name.clone(),
                                                        )),
                                                )
                                                .when(is_sel, |el| {
                                                    el.child(pill_badge(
                                                        crate::i18n::tr("当前选中"),
                                                        pal.primary,
                                                        pal.primary_bg,
                                                        pal.primary_bd,
                                                    ))
                                                })
                                                .child(if prov.verified {
                                                    pill_badge(
                                                        self.t("ai.prov.badge.verified"),
                                                        pal.green,
                                                        pal.green_bg,
                                                        pal.green_bd,
                                                    )
                                                } else {
                                                    pill_badge(
                                                        self.t("ai.prov.badge.unverified"),
                                                        pal.amber,
                                                        pal.amber_bg,
                                                        pal.amber_bd,
                                                    )
                                                })
                                                .child(if has_direct_key {
                                                    pill_badge(
                                                        self.t("ai.prov.badge.key_set"),
                                                        pal.blue,
                                                        pal.blue_bg,
                                                        pal.blue_bd,
                                                    )
                                                } else if has_env_key {
                                                    pill_badge(
                                                        self.t("ai.prov.badge.env_key"),
                                                        pal.blue,
                                                        pal.blue_bg,
                                                        pal.blue_bd,
                                                    )
                                                } else {
                                                    pill_badge(
                                                        self.t("ai.prov.badge.no_key"),
                                                        pal.muted,
                                                        pal.shell,
                                                        pal.border,
                                                    )
                                                })
                                                .when(has_proxy, |el| {
                                                    el.child(pill_badge(
                                                        self.t("ai.prov.badge.proxy"),
                                                        pal.violet,
                                                        pal.violet_bg,
                                                        pal.violet_bd,
                                                    ))
                                                }),
                                        )
                                        .child(
                                            div()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(muted)
                                                .truncate()
                                                .child(SharedString::from(meta_line)),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            Button::new(("prov-edit", pi))
                                                .outline()
                                                .small()
                                                .label(crate::i18n::tr("配置"))
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        cx.stop_propagation();
                                                        this.ai_settings
                                                            .inspect_provider(&prov_for_edit.id);
                                                        this.open_provider_editor(
                                                            &prov_for_edit,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                )),
                                        )
                                        .child(
                                            Button::new(("prov-del", pi))
                                                .ghost()
                                                .small()
                                                .label(crate::i18n::tr("删除"))
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        this.ai_settings
                                                            .remove_provider(&pid_del);
                                                        if this
                                                            .ai_active_target
                                                            .as_ref()
                                                            .is_some_and(|t| {
                                                                !this.ai_settings.is_target_available(t)
                                                            })
                                                        {
                                                            this.ai_active_target =
                                                                this.ai_settings.resolve_default_target();
                                                        }
                                                        this.settings_status = Some(
                                                            crate::i18n::tr("已删除服务商（已保存）")
                                                                .to_string(),
                                                        );
                                                        this.persist_ai_settings();
                                                        cx.notify();
                                                    },
                                                )),
                                        )
                                        // Pill toggle switch
                                        .child(
                                            div()
                                                .id(("prov-switch", pi))
                                                .w(px(36.))
                                                .h(px(20.))
                                                .px(px(2.))
                                                .flex()
                                                .items_center()
                                                .justify_start()
                                                .when(prov_enabled, |el| el.justify_end())
                                                .rounded_full()
                                                .bg(if prov_enabled {
                                                    pal.green
                                                } else {
                                                    pal.border_strong
                                                })
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        let mut now_enabled = false;
                                                        if let Some(p) = this
                                                            .ai_settings
                                                            .providers
                                                            .iter_mut()
                                                            .find(|x| x.id == pid_toggle)
                                                        {
                                                            p.enabled = !p.enabled;
                                                            now_enabled = p.enabled;
                                                            this.settings_status = Some(
                                                                if p.enabled {
                                                                    crate::i18n::tr(
                                                                        "已启用服务商（已保存）",
                                                                    )
                                                                } else {
                                                                    crate::i18n::tr(
                                                                        "已禁用服务商（已保存）",
                                                                    )
                                                                }
                                                                .to_string(),
                                                            );
                                                        }
                                                        if now_enabled {
                                                            this.ai_settings.inspect_provider(&pid_toggle);
                                                        } else {
                                                            if matches!(
                                                                &this.ai_settings.default_target,
                                                                Some(DefaultAiTarget::Api { provider_id, .. })
                                                                    if provider_id == &pid_toggle
                                                            ) {
                                                                this.ai_settings.default_target = None;
                                                            }
                                                            if let Some(next_id) = this
                                                                .ai_settings
                                                                .providers
                                                                .iter()
                                                                .find(|x| x.enabled)
                                                                .map(|x| x.id.clone())
                                                            {
                                                                this.ai_settings.inspect_provider(&next_id);
                                                            }
                                                        }
                                                        if this
                                                            .ai_active_target
                                                            .as_ref()
                                                            .is_some_and(|t| {
                                                                !this.ai_settings.is_target_available(t)
                                                            })
                                                        {
                                                            this.ai_active_target =
                                                                this.ai_settings.resolve_default_target();
                                                        }
                                                        this.persist_ai_settings();
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .w(px(16.))
                                                        .h(px(16.))
                                                        .rounded_full()
                                                        .bg(pal.primary_fg)
                                                        .shadow_xs(),
                                                ),
                                        ),
                                ),
                        );
                    }

                    // Providers card footer: right-aligned "+ 添加服务商"
                    providers_card = providers_card.child(
                        h_flex().w_full().px_4().py(px(10.)).justify_end().child(
                            Button::new("prov-add-custom")
                                .outline()
                                .small()
                                .label(crate::i18n::tr("+ 添加服务商"))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_new_provider_editor(window, cx);
                                })),
                        ),
                    );

                    content = content.child(
                        v_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(tokens::FONT_CAPTION)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(muted)
                                    .child(crate::i18n::tr("服务商")),
                            )
                            .child(providers_card),
                    );

                    // Section 3: 模型 (strictly driven by activated/enabled providers + live API refresh)
                    let enabled_providers: Vec<&ProviderConfig> = self
                        .ai_settings
                        .providers
                        .iter()
                        .filter(|p| p.enabled)
                        .collect();

                    let active_prov: Option<&ProviderConfig> = resolved_id
                        .as_deref()
                        .and_then(|id| enabled_providers.iter().copied().find(|p| p.id == id))
                        .or_else(|| enabled_providers.first().copied());

                    if let Some(prov) = active_prov {
                        let prov_id_add_model = prov.id.clone();
                        let prov_id_refresh = prov.id.clone();
                        let prov_name_refresh = prov.display_name.clone();
                        let model_count = prov.models.len();

                        // When 2+ providers are activated, show quick activated-provider switcher pills
                        let mut active_switcher = h_flex().flex_wrap().items_center().gap_1();
                        if enabled_providers.len() > 1 {
                            for (epi, ep) in enabled_providers.iter().enumerate() {
                                let ep_id = ep.id.clone();
                                let is_cur = ep.id == prov.id;
                                active_switcher = active_switcher.child(
                                    Button::new(("active-prov-pill", epi))
                                        .small()
                                        .when(is_cur, |b| b.outline())
                                        .when(!is_cur, |b| b.ghost())
                                        .label(SharedString::from(ep.display_name.clone()))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.ai_settings.inspect_provider(&ep_id);
                                            cx.notify();
                                        })),
                                );
                            }
                        }

                        let mut models_card = v_flex()
                            .w_full()
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(border)
                            .bg(card_bg)
                            .overflow_hidden()
                            .child(
                                h_flex()
                                    .w_full()
                                    .px_4()
                                    .py(px(12.))
                                    .gap_3()
                                    .items_center()
                                    .justify_between()
                                    .border_b_1()
                                    .border_color(border)
                                    .child(
                                        v_flex()
                                            .min_w_0()
                                            .gap(px(2.))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(SharedString::from(crate::tr_fmt!(
                                                        "{} 的模型",
                                                        "{} Models",
                                                        prov.display_name
                                                    ))),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .text_color(muted)
                                                    .child(SharedString::from(crate::tr_fmt!(
                                                        "共 {model_count} 个模型（仅展示已激活服务商）",
                                                        "{model_count} models (active provider)"
                                                    ))),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .items_center()
                                            .gap_2()
                                            .when(enabled_providers.len() > 1, |el| {
                                                el.child(active_switcher)
                                            })
                                            .child(
                                                Button::new("prov-refresh-models")
                                                    .outline()
                                                    .small()
                                                    .label(crate::i18n::tr("刷新模型"))
                                                    .on_click(cx.listener(
                                                        move |this, _, _window, cx| {
                                                            let Some(target) = this
                                                                .ai_settings
                                                                .providers
                                                                .iter()
                                                                .find(|x| x.id == prov_id_refresh)
                                                                .cloned()
                                                            else {
                                                                return;
                                                            };
                                                            match fetch_provider_models_live(&target) {
                                                                Ok(models) if !models.is_empty() => {
                                                                    let n = models.len();
                                                                    let first_m = models.first().cloned();
                                                                    if let Some(p) = this
                                                                        .ai_settings
                                                                        .providers
                                                                        .iter_mut()
                                                                        .find(|x| x.id == prov_id_refresh)
                                                                    {
                                                                        p.models = models;
                                                                        p.verified = true;
                                                                    }
                                                                    if this.ai_settings.default_target.is_none()
                                                                        && let Some(m) = first_m
                                                                    {
                                                                        this.ai_settings.set_default_api(&prov_id_refresh, m);
                                                                        if this.ai_active_target.is_none() {
                                                                            this.ai_active_target =
                                                                                this.ai_settings.default_target.clone();
                                                                        }
                                                                    }
                                                                    this.persist_ai_settings();
                                                                    this.settings_status = Some(
                                                                        crate::tr_fmt!(
                                                                            "已从 {prov_name_refresh} 实时拉取 {n} 个模型（已保存）",
                                                                            "Fetched {n} models from {prov_name_refresh} (saved)"
                                                                        ),
                                                                    );
                                                                }
                                                                Ok(_) => {
                                                                    this.settings_status = Some(
                                                                        crate::i18n::tr(
                                                                            "接口返回空模型列表，请检查 Endpoint 或手动添加",
                                                                        )
                                                                        .to_string(),
                                                                    );
                                                                }
                                                                Err(err) => {
                                                                    this.settings_status = Some(
                                                                        crate::tr_fmt!(
                                                                            "拉取模型失败：{err}",
                                                                            "Failed to fetch models: {err}"
                                                                        ),
                                                                    );
                                                                }
                                                            }
                                                            cx.notify();
                                                        },
                                                    )),
                                            ),
                                    ),
                            );

                        if prov.models.is_empty() {
                            models_card = models_card.child(
                                div()
                                    .px_4()
                                    .py_4()
                                    .border_b_1()
                                    .border_color(border)
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(muted)
                                    .child(crate::i18n::tr(
                                        "暂无模型，点击右上角「刷新模型」从服务商接口动态拉取，或在下方手动添加。",
                                    )),
                            );
                        } else {
                            for (mi, model) in prov.models.iter().enumerate() {
                                let is_default = self.ai_settings.is_default_api(&prov.id, model);
                                let pid_def = prov.id.clone();
                                let m_def = model.clone();
                                let pid_rm = prov.id.clone();
                                let m_rm = model.clone();

                                models_card = models_card.child(
                                    h_flex()
                                        .w_full()
                                        .px_4()
                                        .py(px(10.))
                                        .gap_3()
                                        .items_center()
                                        .justify_between()
                                        .border_b_1()
                                        .border_color(border)
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .font_family(mono.clone())
                                                        .text_size(tokens::FONT_BODY)
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(pal.fg)
                                                        .truncate()
                                                        .child(SharedString::from(model.clone())),
                                                )
                                                .when(is_default, |el| {
                                                    el.child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .px(px(6.))
                                                            .py(px(1.))
                                                            .rounded(tokens::RADIUS_SM)
                                                            .bg(pal.green_bg)
                                                            .text_size(tokens::FONT_CAPTION)
                                                            .text_color(pal.green)
                                                            .child(crate::i18n::tr("默认")),
                                                    )
                                                }),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    Button::new(("model-def", mi))
                                                        .small()
                                                        .when(is_default, |b| b.outline())
                                                        .when(!is_default, |b| b.ghost())
                                                        .label(if is_default {
                                                            crate::i18n::tr("✓ 已默认")
                                                        } else {
                                                            crate::i18n::tr("设为默认")
                                                        })
                                                        .on_click(cx.listener(
                                                            move |this, _, _window, cx| {
                                                                this.ai_settings.set_default_api(
                                                                    pid_def.clone(),
                                                                    m_def.clone(),
                                                                );
                                                                this.ai_active_target =
                                                                    this.ai_settings.default_target.clone();
                                                                this.settings_status = Some(
                                                                    crate::tr_fmt!(
                                                                        "全局默认已设为 API · {m_def}（已保存）",
                                                                        "Global default set to API · {m_def} (saved)"
                                                                    ),
                                                                );
                                                                this.persist_ai_settings();
                                                                cx.notify();
                                                            },
                                                        )),
                                                )
                                                .child(
                                                    Button::new(("model-rm", mi))
                                                        .ghost()
                                                        .small()
                                                        .label(crate::i18n::tr("移除"))
                                                        .on_click(cx.listener(
                                                            move |this, _, _window, cx| {
                                                                if let Some(p) = this
                                                                    .ai_settings
                                                                    .providers
                                                                    .iter_mut()
                                                                    .find(|x| x.id == pid_rm)
                                                                {
                                                                    p.models
                                                                        .retain(|m| m != &m_rm);
                                                                }
                                                                if this
                                                                    .ai_settings
                                                                    .is_default_api(&pid_rm, &m_rm)
                                                                {
                                                                    this.ai_settings
                                                                        .default_target = None;
                                                                }
                                                                if this
                                                                    .ai_active_target
                                                                    .as_ref()
                                                                    .is_some_and(|t| {
                                                                        !this.ai_settings.is_target_available(t)
                                                                    })
                                                                {
                                                                    this.ai_active_target =
                                                                        this.ai_settings.resolve_default_target();
                                                                }
                                                                this.settings_status = Some(
                                                                    format!(
                                                                        "已移除模型 {m_rm}（已保存）"
                                                                    ),
                                                                );
                                                                this.persist_ai_settings();
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                        ),
                                );
                            }
                        }

                        // Bottom Add-Model row (Motty style)
                        models_card = models_card.child(
                            h_flex()
                                .w_full()
                                .px_4()
                                .py(px(10.))
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .child(wf_input(&self.ai_model_input)),
                                )
                                .child(
                                    Button::new("prov-add-model")
                                        .outline()
                                        .small()
                                        .label(crate::i18n::tr("添加模型"))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            let model_val = this
                                                .ai_model_input
                                                .read(cx)
                                                .value()
                                                .trim()
                                                .to_string();
                                            if model_val.is_empty() {
                                                return;
                                            }
                                            if let Some(p) = this
                                                .ai_settings
                                                .providers
                                                .iter_mut()
                                                .find(|x| x.id == prov_id_add_model)
                                            {
                                                if !p.models.contains(&model_val) {
                                                    p.models.push(model_val.clone());
                                                }
                                                this.settings_status = Some(format!(
                                                    "已添加模型 {model_val}（已保存）"
                                                ));
                                            }
                                            this.ai_model_input.update(cx, |inp, cx| {
                                                inp.set_value("", window, cx);
                                            });
                                            this.persist_ai_settings();
                                            cx.notify();
                                        })),
                                ),
                        );

                        content = content.child(
                            v_flex()
                                .w_full()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_CAPTION)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(muted)
                                        .child(crate::i18n::tr("模型")),
                                )
                                .child(models_card),
                        );
                    } else {
                        content = content.child(
                            v_flex()
                                .w_full()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_CAPTION)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(muted)
                                        .child(crate::i18n::tr("模型")),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .px_4()
                                        .py_4()
                                        .rounded(tokens::RADIUS_LG)
                                        .border_1()
                                        .border_color(border)
                                        .bg(card_bg)
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(muted)
                                        .child(crate::i18n::tr(
                                            "请先在上方开启至少一个服务商，下方模型列表将根据已激活的服务商动态显示。",
                                        )),
                                ),
                        );
                    }

                    if let Some(ref msg) = self.settings_status {
                        content = content.child(
                            div()
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.green)
                                .child(SharedString::from(msg.clone())),
                        );
                    }
                } else {
                    content = content.child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .gap(tokens::SPACE_2)
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(SharedString::from(crate::tr_fmt!(
                                        "自动识别本机已安装的 AI CLI（共检测到 {} 个）",
                                        "Auto-detected installed local AI CLIs ({} found)",
                                        self.ai_settings.cli_agents.len()
                                    ))),
                            )
                            .child(
                                Button::new("cli-rescan-btn")
                                    .outline()
                                    .small()
                                    .icon(IconName::RefreshCw)
                                    .label(self.t("ai.cli.rescan"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.rescan_local_cli_agents(cx);
                                    })),
                            ),
                    );
                    if self.ai_settings.cli_agents.is_empty() {
                        content = content.child(
                            div()
                                .p(tokens::SPACE_4)
                                .rounded(tokens::RADIUS_LG)
                                .border_1()
                                .border_color(border)
                                .bg(card_bg)
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(muted)
                                .child(self.t("ai.cli.empty")),
                        );
                    }
                    for (ai, agent) in self.ai_settings.cli_agents.iter().enumerate() {
                        let aid_def = agent.id.clone();
                        let aname_def = agent.display_name.clone();
                        let aid_toggle = agent.id.clone();
                        let aid_reset = agent.id.clone();
                        let enabled = agent.enabled;
                        let is_global_def = self.ai_settings.is_default_cli(&agent.id);
                        let is_default_model =
                            agent.effective_model_label() == wirefin_ai::CLI_DEFAULT_MODEL_LABEL;
                        content = content.child(
                            h_flex()
                                .p_3()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .rounded(tokens::RADIUS_MD)
                                .border_1()
                                .border_color(if is_global_def { pal.primary_bd } else { border })
                                .bg(card_bg)
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(2.))
                                        .child(
                                            h_flex()
                                                .gap(tokens::SPACE_1_5)
                                                .items_center()
                                                .child(status_dot(if enabled {
                                                    pal.green
                                                } else {
                                                    pal.muted
                                                }))
                                                .child(
                                                    div()
                                                        .text_size(tokens::FONT_BODY)
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(if enabled {
                                                            cx.theme().foreground
                                                        } else {
                                                            muted
                                                        })
                                                        .child(SharedString::from(format!(
                                                            "{}{}",
                                                            agent.display_name,
                                                            if enabled {
                                                                ""
                                                            } else {
                                                                crate::i18n::tr("（禁用）")
                                                            }
                                                        ))),
                                                )
                                                .when(is_global_def, |el| {
                                                    el.child(pill_badge(
                                                        crate::i18n::tr("默认"),
                                                        pal.green,
                                                        pal.green_bg,
                                                        pal.green_bd,
                                                    ))
                                                }),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .font_family(mono.clone())
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(muted)
                                                .child(SharedString::from(
                                                    agent.executable.clone(),
                                                )),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .gap_1()
                                        .items_center()
                                        .when(enabled, |el| {
                                            el.child(
                                                Button::new(("cli-set-def", ai))
                                                    .small()
                                                    .when(is_global_def, |b| b.outline())
                                                    .when(!is_global_def, |b| b.ghost())
                                                    .label(if is_global_def {
                                                        crate::i18n::tr("✓ 已默认")
                                                    } else {
                                                        crate::i18n::tr("设为默认")
                                                    })
                                                    .on_click(cx.listener(
                                                        move |this, _, _window, cx| {
                                                            this.ai_settings
                                                                .set_default_cli(aid_def.clone());
                                                            this.ai_active_target =
                                                                this.ai_settings.default_target.clone();
                                                            this.settings_status = Some(
                                                                crate::tr_fmt!(
                                                                    "全局默认已设为 CLI · {aname_def}（已保存）",
                                                                    "Global default set to CLI · {aname_def} (saved)"
                                                                ),
                                                            );
                                                            this.persist_ai_settings();
                                                            cx.notify();
                                                        },
                                                    )),
                                            )
                                        })
                                        .child(
                                            div()
                                                .px(px(6.))
                                                .py(px(2.))
                                                .rounded(tokens::RADIUS_SM)
                                                .border_1()
                                                .border_color(border)
                                                .text_size(tokens::FONT_CAPTION)
                                                .text_color(muted)
                                                .child(SharedString::from(
                                                    agent.effective_model_label().to_string(),
                                                )),
                                        )
                                        .when(!is_default_model, |el| {
                                            el.child(
                                                Button::new(("cli-reset-model", ai))
                                                    .ghost()
                                                    .small()
                                                    .label(crate::i18n::tr("重置默认"))
                                                    .on_click(cx.listener(
                                                        move |this, _, _window, cx| {
                                                            if let Some(a) = this
                                                                .ai_settings
                                                                .cli_agents
                                                                .iter_mut()
                                                                .find(|x| x.id == aid_reset)
                                                            {
                                                                a.selected_model = None;
                                                            }
                                                            this.persist_ai_settings();
                                                            cx.notify();
                                                        },
                                                    )),
                                            )
                                        })
                                        .child(
                                            Button::new(("cli-toggle", ai))
                                                .outline()
                                                .small()
                                                .label(if enabled {
                                                    crate::i18n::tr("禁用")
                                                } else {
                                                    crate::i18n::tr("启用")
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        let mut now_enabled = false;
                                                        if let Some(a) = this
                                                            .ai_settings
                                                            .cli_agents
                                                            .iter_mut()
                                                            .find(|x| x.id == aid_toggle)
                                                        {
                                                            a.enabled = !a.enabled;
                                                            now_enabled = a.enabled;
                                                        }
                                                        if !now_enabled
                                                            && this
                                                                .ai_settings
                                                                .is_default_cli(&aid_toggle)
                                                        {
                                                            this.ai_settings.default_target = None;
                                                        }
                                                        if this
                                                            .ai_active_target
                                                            .as_ref()
                                                            .is_some_and(|t| {
                                                                !this.ai_settings.is_target_available(t)
                                                            })
                                                        {
                                                            this.ai_active_target =
                                                                this.ai_settings.resolve_default_target();
                                                        }
                                                        this.persist_ai_settings();
                                                        cx.notify();
                                                    },
                                                )),
                                        ),
                                ),
                        );
                    }
                    content = content.child(
                        h_flex()
                            .w_full()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(wf_input(&self.ai_custom_cli_input)),
                            )
                            .child(
                                Button::new("cli-add-custom-btn")
                                    .outline()
                                    .small()
                                    .label(self.t("ai.cli.add_btn"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let raw = this
                                            .ai_custom_cli_input
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if raw.is_empty() {
                                            return;
                                        }
                                        if !is_cli_installed(&raw) {
                                            this.settings_status = Some(crate::tr_fmt!(
                                                "未在本机找到可执行文件：{raw}",
                                                "Executable not found on this machine: {raw}"
                                            ));
                                            cx.notify();
                                            return;
                                        }
                                        let base = std::path::Path::new(&raw)
                                            .file_name()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or(&raw)
                                            .to_string();
                                        let id =
                                            format!("custom-cli-{}", base.to_ascii_lowercase());
                                        if !this
                                            .ai_settings
                                            .cli_agents
                                            .iter()
                                            .any(|a| a.id == id || a.executable == raw)
                                        {
                                            this.ai_settings.cli_agents.push(CliAgentConfig {
                                                id: id.clone(),
                                                kind: CliAgentKind::Custom,
                                                display_name: base,
                                                executable: raw.clone(),
                                                extra_args: Vec::new(),
                                                selected_model: None,
                                                enabled: true,
                                            });
                                            if this.ai_active_target.is_none() {
                                                this.ai_active_target =
                                                    Some(DefaultAiTarget::Cli { agent_id: id });
                                            }
                                            this.persist_ai_settings();
                                        }
                                        this.ai_custom_cli_input.update(cx, |inp, cx| {
                                            inp.set_value("", window, cx);
                                        });
                                        this.settings_status = Some(crate::tr_fmt!(
                                            "已添加自定义 CLI：{raw}",
                                            "Added custom CLI: {raw}"
                                        ));
                                        cx.notify();
                                    })),
                            ),
                    );
                    if let Some(ref msg) = self.settings_status {
                        content = content.child(
                            div()
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.green)
                                .child(SharedString::from(msg.clone())),
                        );
                    }
                }
            }
            "view" => {
                content = content.child(self.render_view_page(cx));
            }
            "mcp" => {
                content = content.child(self.render_mcp_page(cx));
            }
            "shortcuts" => {
                content = content.child(self.render_shortcuts_page(cx));
            }
            "language" => {
                let pref = self.app_settings.language;
                let is_auto = pref == LanguagePreference::Auto;
                let is_zh = pref == LanguagePreference::ZhCn;
                let is_en = pref == LanguagePreference::EnUs;
                let detected = i18n::detect_os_lang().code();
                content = content
                    .child(
                        div()
                            .text_size(tokens::FONT_SUBHEAD)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(self.t("lang.title")),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .child(
                                v_flex()
                                    .id("lang-auto")
                                    .p_4()
                                    .gap_1()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_2()
                                    .border_color(if is_auto { pal.brand } else { border })
                                    .bg(card_bg)
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.set_language_preference(
                                            LanguagePreference::Auto,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_SUBHEAD)
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(pal.fg)
                                                    .child(self.t("lang.auto.title")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .text_color(if is_auto {
                                                        pal.brand
                                                    } else {
                                                        muted
                                                    })
                                                    .child(if is_auto {
                                                        self.t("common.active")
                                                    } else {
                                                        self.t("common.select")
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div().text_size(tokens::FONT_BODY).text_color(muted).child(
                                            SharedString::from(format!(
                                                "{}{}",
                                                self.t("lang.auto.desc_prefix"),
                                                detected
                                            )),
                                        ),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .gap_3()
                                    .child(
                                        v_flex()
                                            .id("lang-zh-cn")
                                            .flex_1()
                                            .p_4()
                                            .gap_1()
                                            .rounded(tokens::RADIUS_LG)
                                            .border_2()
                                            .border_color(if is_zh { pal.brand } else { border })
                                            .bg(card_bg)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.set_language_preference(
                                                    LanguagePreference::ZhCn,
                                                    window,
                                                    cx,
                                                );
                                            }))
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_SUBHEAD)
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.fg)
                                                            .child(self.t("lang.zh_cn.title")),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_BODY)
                                                            .text_color(if is_zh {
                                                                pal.brand
                                                            } else {
                                                                muted
                                                            })
                                                            .child(if is_zh {
                                                                self.t("common.active")
                                                            } else {
                                                                self.t("common.select")
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .text_color(muted)
                                                    .child(self.t("lang.zh_cn.desc")),
                                            ),
                                    )
                                    .child(
                                        v_flex()
                                            .id("lang-en-us")
                                            .flex_1()
                                            .p_4()
                                            .gap_1()
                                            .rounded(tokens::RADIUS_LG)
                                            .border_2()
                                            .border_color(if is_en { pal.brand } else { border })
                                            .bg(card_bg)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.set_language_preference(
                                                    LanguagePreference::EnUs,
                                                    window,
                                                    cx,
                                                );
                                            }))
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_SUBHEAD)
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(pal.fg)
                                                            .child(self.t("lang.en_us.title")),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(tokens::FONT_BODY)
                                                            .text_color(if is_en {
                                                                pal.brand
                                                            } else {
                                                                muted
                                                            })
                                                            .child(if is_en {
                                                                self.t("common.active")
                                                            } else {
                                                                self.t("common.select")
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .text_color(muted)
                                                    .child(self.t("lang.en_us.desc")),
                                            ),
                                    ),
                            ),
                    );
                if let Some(ref status) = self.settings_status {
                    content = content.child(
                        div()
                            .text_size(tokens::FONT_BODY)
                            .text_color(pal.brand)
                            .child(SharedString::from(status.clone())),
                    );
                }
            }
            "update" => {
                let phase_summary = match &self.update_phase {
                    UpdatePhase::Idle => crate::tr_fmt!(
                        "当前版本 v{APP_VERSION} · 尚未检查更新",
                        "Current version v{APP_VERSION} · Not checked yet"
                    ),
                    UpdatePhase::Checking => {
                        crate::tr_fmt!("正在检查更新…", "Checking for updates…")
                    }
                    UpdatePhase::UpToDate { checked_version } => crate::tr_fmt!(
                        "已是最新版本 v{checked_version}",
                        "Up to date (v{checked_version})"
                    ),
                    UpdatePhase::Available(rel) => crate::tr_fmt!(
                        "发现新版本 v{}，可点击标题栏「更新」或打开弹窗下载",
                        "Update v{} available — click Update in the toolbar or open dialog",
                        rel.version
                    ),
                    UpdatePhase::Downloading {
                        release,
                        downloaded_bytes,
                        total_bytes,
                    } => {
                        let size_text = match total_bytes {
                            Some(total) => format!(
                                "{} / {}",
                                format_bytes(*downloaded_bytes),
                                format_bytes(*total)
                            ),
                            None => format_bytes(*downloaded_bytes),
                        };
                        crate::tr_fmt!(
                            "正在下载 v{} · {size_text}",
                            "Downloading v{} · {size_text}",
                            release.version
                        )
                    }
                    UpdatePhase::Downloaded { release, .. } => crate::tr_fmt!(
                        "v{} 已下载完成，重启即可安装",
                        "v{} downloaded — restart to install",
                        release.version
                    ),
                    UpdatePhase::Error { message, .. } => {
                        crate::tr_fmt!("更新失败：{message}", "Update error: {message}")
                    }
                };
                let phase_color = match &self.update_phase {
                    UpdatePhase::Available(_) | UpdatePhase::Downloading { .. } => pal.primary,
                    UpdatePhase::Downloaded { .. } | UpdatePhase::UpToDate { .. } => pal.green,
                    UpdatePhase::Error { .. } => pal.red,
                    UpdatePhase::Idle | UpdatePhase::Checking => muted,
                };
                let has_actionable = self.update_phase.has_actionable_update();
                let is_downloaded = matches!(self.update_phase, UpdatePhase::Downloaded { .. });
                let is_busy = self.update_phase.is_busy();

                content = content
                    .child(
                        div()
                            .text_size(tokens::FONT_SUBHEAD)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(crate::i18n::tr("更新")),
                    )
                    .child(
                        v_flex()
                            .p(tokens::SPACE_4)
                            .gap(tokens::SPACE_3)
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(border)
                            .bg(card_bg)
                            .child(
                                h_flex()
                                    .gap(tokens::SPACE_3)
                                    .items_center()
                                    .child(brand_icon(px(44.)))
                                    .child(
                                        v_flex()
                                            .gap(tokens::SPACE_1)
                                            .child(
                                                h_flex()
                                                    .gap(tokens::SPACE_2)
                                                    .items_center()
                                                    .child(brand_wordmark(
                                                        px(20.),
                                                        cx.theme().mode.is_dark(),
                                                    ))
                                                    .child(pill_badge(
                                                        format!("v{APP_VERSION}"),
                                                        pal.primary,
                                                        pal.primary_bg,
                                                        pal.primary_bd,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(muted)
                                                    .child(crate::i18n::tr(
                                                        "会话链优先的网络抓包与排障工具（Apache-2.0）",
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(muted)
                                    .child(crate::i18n::tr(
                                        "引擎：9 大 L7 协议 · TLS/TLCP 解密 · 双模式 MCP (16 工具)",
                                    )),
                            ),
                    )
                    .child(
                        v_flex()
                            .p(tokens::SPACE_3)
                            .gap(tokens::SPACE_3)
                            .rounded(tokens::RADIUS_LG)
                            .border_1()
                            .border_color(border)
                            .bg(card_bg)
                            .child(
                                v_flex()
                                    .gap(tokens::SPACE_1)
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .child(self.t("update.settings.feed_label")),
                                    )
                                    .child(
                                        h_flex()
                                            .gap(tokens::SPACE_2)
                                            .items_center()
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .child(wf_input(&self.update_feed_input)),
                                            )
                                            .child(
                                                Button::new("update-feed-save-btn")
                                                    .outline()
                                                    .small()
                                                    .label(self.t("common.save"))
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            this.save_update_feed_url(cx);
                                                        },
                                                    )),
                                            ),
                                    ),
                            )
                            .child(div().h(px(1.)).w_full().bg(pal.border))
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .gap(tokens::SPACE_3)
                                    .child(
                                        v_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .gap(tokens::SPACE_0_5)
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_BODY)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.fg)
                                                    .child(self.t("update.modal.title")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .text_color(phase_color)
                                                    .truncate()
                                                    .child(SharedString::from(phase_summary)),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .gap(tokens::SPACE_1_5)
                                            .items_center()
                                            .child(
                                                Button::new("update-check-btn")
                                                    .outline()
                                                    .small()
                                                    .disabled(is_busy)
                                                    .label(self.t("update.settings.check_now"))
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            this.trigger_update_check(cx);
                                                        },
                                                    )),
                                            )
                                            .when(has_actionable && !is_downloaded, |el| {
                                                el.child(
                                                    Button::new("update-open-dialog-btn")
                                                        .primary()
                                                        .small()
                                                        .label(
                                                            self.t("update.settings.open_dialog"),
                                                        )
                                                        .on_click(cx.listener(
                                                            |this, _, _window, cx| {
                                                                this.settings_open = false;
                                                                this.update_modal_open = true;
                                                                cx.notify();
                                                            },
                                                        )),
                                                )
                                            })
                                            .when(is_downloaded, |el| {
                                                el.child(
                                                    Button::new("update-restart-btn")
                                                        .primary()
                                                        .small()
                                                        .label(
                                                            self.t("update.modal.restart_install"),
                                                        )
                                                        .on_click(cx.listener(
                                                            |this, _, _window, cx| {
                                                                this.trigger_restart_and_install(
                                                                    cx,
                                                                );
                                                            },
                                                        )),
                                                )
                                            }),
                                    ),
                            ),
                    );
            }
            _ => {}
        }

        modal_overlay("settings-overlay", dark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.settings_open = false;
                    this.mcp_client_dropdown_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("settings-card", ModalTier::Settings, pal)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _window, cx| {
                            cx.stop_propagation();
                            if this.mcp_client_dropdown_open {
                                this.mcp_client_dropdown_open = false;
                                cx.notify();
                            }
                        }),
                    )
                    .child(
                        modal_header_bar(pal)
                            .child(modal_title(self.t("settings.title"), pal))
                            .child(modal_close_btn("settings-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.settings_open = false;
                                    this.mcp_client_dropdown_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_h_0()
                            .items_start()
                            .child(
                                v_flex()
                                    .w(tokens::SETTINGS_SIDEBAR_W)
                                    .h_full()
                                    .p(tokens::SPACE_3)
                                    .gap(tokens::SPACE_1)
                                    .rounded_bl(tokens::RADIUS_MODAL_INNER)
                                    .border_r_1()
                                    .border_color(pal.border)
                                    .bg(pal.shell)
                                    .child(nav_item(
                                        "view",
                                        IconName::Palette,
                                        self.t("settings.tab.view"),
                                        self.settings_tab == "view",
                                        cx,
                                    ))
                                    .child(nav_item(
                                        "language",
                                        IconName::Globe,
                                        self.t("settings.tab.language"),
                                        self.settings_tab == "language",
                                        cx,
                                    ))
                                    .child(nav_item(
                                        "shortcuts",
                                        IconName::Keyboard,
                                        self.t("settings.tab.shortcuts"),
                                        self.settings_tab == "shortcuts",
                                        cx,
                                    ))
                                    .child(
                                        div().h(px(1.)).w_full().my(tokens::SPACE_2).bg(pal.border),
                                    )
                                    .child(nav_item(
                                        "ai",
                                        IconName::Sparkles,
                                        self.t("settings.tab.ai"),
                                        self.settings_tab == "ai",
                                        cx,
                                    ))
                                    .child(nav_item(
                                        "mcp",
                                        IconName::Plug,
                                        self.t("settings.tab.mcp"),
                                        self.settings_tab == "mcp",
                                        cx,
                                    ))
                                    .child(
                                        div().h(px(1.)).w_full().my(tokens::SPACE_2).bg(pal.border),
                                    )
                                    .child(nav_item(
                                        "update",
                                        IconName::RefreshCw,
                                        self.t("settings.tab.update"),
                                        self.settings_tab == "update",
                                        cx,
                                    ))
                                    .child(div().flex_1())
                                    .child(
                                        h_flex()
                                            .px(tokens::SPACE_2)
                                            .pt(tokens::SPACE_2)
                                            .border_t_1()
                                            .border_color(pal.border)
                                            .gap(tokens::SPACE_1_5)
                                            .items_center()
                                            .child(brand_icon(px(16.)))
                                            .child(
                                                div()
                                                    .text_size(tokens::FONT_CAPTION)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.muted)
                                                    .child("Wirefin"),
                                            )
                                            .child(
                                                div()
                                                    .font_family(mono)
                                                    .text_size(tokens::FONT_MICRO)
                                                    .text_color(pal.faint)
                                                    .child(SharedString::from(format!(
                                                        "v{APP_VERSION}"
                                                    ))),
                                            ),
                                    ),
                            )
                            .child(content),
                    ),
            )
    }

    fn render_iface_picker(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let border = pal.border;
        let card_bg = pal.surface;
        let active_bg = pal.surface_selected;
        let muted = pal.muted;
        let mono = cx.theme().mono_font_family.clone();
        let ok = pal.green;
        let up_count = self
            .capture_ifaces
            .iter()
            .filter(|i| i.is_up && i.is_running)
            .count();
        let down_count = self.capture_ifaces.len().saturating_sub(up_count);

        let mut list = v_flex()
            .id("iface-picker-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_3()
            .gap_1();

        for (idx, iface) in self.capture_ifaces.iter().enumerate() {
            let name = iface.name.clone();
            let label = iface.label.clone();
            let primary_ip = iface.primary_address().map(str::to_string);
            let is_up = iface.is_up && iface.is_running;
            let is_sel = self.selected_iface == iface.name;
            let (status_text, badge_fg, badge_bg, badge_bd) = if is_up {
                ("UP", pal.green, pal.green_bg, pal.green_bd)
            } else {
                ("DOWN", pal.muted, pal.shell, pal.border)
            };

            list = list.child(
                h_flex()
                    .id(("iface-row", idx))
                    .px_3()
                    .py_2()
                    .gap(tokens::SPACE_2)
                    .justify_between()
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(if is_sel { pal.primary } else { border })
                    .bg(if is_sel { active_bg } else { card_bg })
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.selected_iface = name.clone();
                        this.iface_picker_open = false;
                        this.start_live_capture(cx);
                    }))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .child(status_dot(if is_up { ok } else { muted }))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(SharedString::from(label)),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .when_some(primary_ip, |el, ip| {
                                el.child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(muted)
                                        .child(SharedString::from(ip)),
                                )
                            })
                            .child(
                                pill_badge(status_text, badge_fg, badge_bg, badge_bd)
                                    .w(px(44.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .font_family(mono.clone()),
                            ),
                    ),
            );
        }

        let summary_text = if down_count > 0 {
            format!("{up_count} UP · {down_count} DOWN")
        } else {
            format!("{up_count} UP")
        };

        modal_overlay("iface-picker-overlay", cx.theme().mode.is_dark())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.iface_picker_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("iface-picker-card", ModalTier::Compact, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                h_flex()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(modal_title(crate::i18n::tr("网卡与抓包权限"), pal))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .child(SharedString::from(summary_text)),
                                    ),
                            )
                            .child(modal_close_btn("iface-picker-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.iface_picker_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .px_4()
                            .py_2()
                            .gap(tokens::SPACE_3)
                            .justify_between()
                            .items_center()
                            .border_b_1()
                            .border_color(border)
                            .bg(card_bg)
                            .child(
                                h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_2()
                                    .items_start()
                                    .child(
                                        div()
                                            .mt(px(5.))
                                            .flex_shrink_0()
                                            .child(status_dot(if self.capture_perm.is_ready() {
                                                ok
                                            } else {
                                                pal.amber
                                            })),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(muted)
                                            .child(if self.capture_perm.is_ready() {
                                                crate::i18n::tr(
                                                    "抓包权限已就绪，点击下方网卡立即开始抓包",
                                                )
                                                .to_string()
                                            } else if self.update_status.contains("ChmodBPF")
                                                || self
                                                    .update_status
                                                    .contains(crate::i18n::tr("授权"))
                                                || self.update_status.contains("BPF")
                                            {
                                                self.update_status.clone()
                                            } else {
                                                self.capture_perm
                                                    .hint()
                                                    .unwrap_or(crate::i18n::tr(
                                                        "未检测到 BPF 抓包权限，请先授权后再抓包",
                                                    ))
                                                    .to_string()
                                            }),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .gap_1()
                                    .items_center()
                                    .when(cfg!(target_os = "macos") && !self.capture_perm.is_ready(), |this| {
                                        this.child(
                                            Button::new("iface-grant-bpf")
                                                .primary()
                                                .small()
                                                .label(crate::i18n::tr("授权 BPF"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    #[cfg(target_os = "macos")]
                                                    {
                                                        match wirefin_capture::request_bpf_permission_persistent() {
                                                            Ok(()) => {
                                                                this.capture_perm = check_capture_permission();
                                                                this.update_status = if this.capture_perm.is_ready() {
                                                                    crate::i18n::tr("BPF 抓包权限已就绪").to_string()
                                                                } else {
                                                                    crate::i18n::tr("已安装 ChmodBPF；请重启应用/终端（或注销重登）使 access_bpf 组生效").to_string()
                                                                };
                                                            }
                                                            Err(err) => {
                                                                this.update_status = err;
                                                            }
                                                        }
                                                    }
                                                    cx.notify();
                                                })),
                                        )
                                    })
                                    .when(cfg!(target_os = "windows") && !self.capture_perm.is_ready(), |this| {
                                        this.child(
                                            Button::new("iface-download-npcap")
                                                .primary()
                                                .small()
                                                .label(crate::i18n::tr("下载 Npcap"))
                                                .on_click(cx.listener(|_this, _, _window, cx| {
                                                    cx.open_url("https://npcap.com/#download");
                                                })),
                                        )
                                    })
                                    .child(
                                        Button::new("iface-refresh-btn")
                                            .ghost()
                                            .small()
                                            .label(crate::i18n::tr("刷新"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.capture_perm = check_capture_permission();
                                                this.capture_ifaces = load_capture_interfaces();
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        v_flex()
                            .px_4()
                            .py_2()
                            .gap_1()
                            .border_b_1()
                            .border_color(border)
                            .bg(pal.surface)
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_CAPTION)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(muted)
                                            .child(crate::i18n::tr("BPF 捕获过滤器（libpcap 语法，开始抓包时生效）")),
                                    ),
                            )
                            .child(wf_input(&self.bpf_filter_input))
                            .child(
                                h_flex()
                                    .gap_1()
                                    .flex_wrap()
                                    .children(
                                        [
                                            (crate::i18n::tr("默认"), "not port 5353"),
                                            ("HTTP/S", "tcp port 80 or tcp port 443"),
                                            (crate::i18n::tr("仅 TCP"), "tcp"),
                                            (crate::i18n::tr("仅 DNS"), "port 53"),
                                            (crate::i18n::tr("清空"), ""),
                                        ]
                                        .into_iter()
                                        .map(|(lbl, expr)| {
                                            div()
                                                .id(SharedString::from(format!("bpf-preset-{lbl}")))
                                                .px(px(6.))
                                                .py(px(2.))
                                                .rounded(tokens::RADIUS_SM)
                                                .border_1()
                                                .border_color(border)
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(muted)
                                                .cursor_pointer()
                                                .hover(|s| s.bg(pal.surface_hover).text_color(pal.fg))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, window, cx| {
                                                        cx.stop_propagation();
                                                        this.bpf_filter = expr.to_string();
                                                        this.bpf_filter_input.update(cx, |inp, cx| {
                                                            inp.set_value(expr, window, cx);
                                                        });
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(lbl)
                                        }),
                                    ),
                            ),
                    )
                    .child(list),
            )
    }

    fn render_expert_info_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let active_scope = self.expert_info_scope;
        let scoped = self.scoped_flows(active_scope);
        let summary = collect_expert_info(&scoped);
        let active_filter = self.expert_info_filter;

        let filtered: Vec<_> = summary
            .items
            .iter()
            .filter(|it| active_filter.map(|f| it.severity == f).unwrap_or(true))
            .collect();

        let make_tab = |id: &'static str,
                        label: String,
                        target: Option<ExpertSeverity>,
                        color: Hsla,
                        cx: &mut Context<Self>| {
            let selected = active_filter == target;
            div()
                .id(id)
                .h(px(24.))
                .px(px(10.))
                .flex()
                .items_center()
                .rounded(tokens::RADIUS_MD)
                .border_1()
                .border_color(if selected { color } else { pal.border })
                .bg(if selected {
                    pal.surface_selected
                } else {
                    pal.surface
                })
                .text_size(tokens::FONT_COMPACT)
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if selected { pal.fg } else { pal.muted })
                .cursor_pointer()
                .hover(|s| s.bg(pal.surface_hover))
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.expert_info_filter = target;
                    cx.notify();
                }))
                .child(SharedString::from(label))
        };

        let mut list = v_flex()
            .id("expert-info-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_3()
            .gap_1();

        if filtered.is_empty() {
            list = list.child(
                v_flex()
                    .py_8()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.fg)
                            .child(crate::i18n::tr("未检测到异常项")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr(
                                "当前筛选条件下没有 RST、断口、重传、高延迟或 TLS/DNS/HTTP 错误。",
                            )),
                    ),
            );
        } else {
            for (idx, item) in filtered.into_iter().enumerate() {
                let (sev_fg, sev_bg, sev_bd) = match item.severity {
                    ExpertSeverity::Error => (pal.red, pal.red_bg, pal.red_bd),
                    ExpertSeverity::Warning => (pal.amber, pal.amber_bg, pal.border_strong),
                    ExpertSeverity::Note => (pal.blue, pal.surface_hover, pal.border),
                };
                let fid = item.flow_id;
                let pid = item.packet_id;
                let frame_label = item
                    .frame_no
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| "—".to_string());
                let rel_label = format!("+{}", format_duration_ns(item.rel_ns));
                list = list.child(
                    h_flex()
                        .id(("expert-row", idx))
                        .px_3()
                        .py_2()
                        .gap_2()
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _window, cx| {
                                cx.stop_propagation();
                                // Clear flow filter if the target flow would otherwise be hidden
                                let target_visible =
                                    this.compute_visible_flows().0.iter().any(|f| f.id == fid);
                                if !target_visible {
                                    this.filter.clear_all();
                                    this.search_input.update(cx, |input, cx| {
                                        input.set_value("", _window, cx);
                                    });
                                }
                                this.select_flow(fid, cx);
                                if let Some(packet_id) = pid {
                                    this.select_packet(packet_id, cx);
                                    // Ensure stage packet limit covers the jumped packet
                                    if let Some(flow) = this.current_flow() {
                                        for st in &flow.stages {
                                            if let Some(pos) =
                                                st.packets.iter().position(|p| p.id == packet_id)
                                            {
                                                if pos >= this.timeflow_pkt_limit {
                                                    this.timeflow_pkt_limit = pos + 50;
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                                this.expert_info_open = false;
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(tokens::RADIUS_SM)
                                .border_1()
                                .border_color(sev_bd)
                                .bg(sev_bg)
                                .text_size(tokens::FONT_MICRO)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(sev_fg)
                                .child(item.category.label()),
                        )
                        .child(
                            div()
                                .w(px(52.))
                                .flex_shrink_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(pal.muted)
                                .child(SharedString::from(frame_label)),
                        )
                        .child(
                            div()
                                .w(px(66.))
                                .flex_shrink_0()
                                .truncate()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(pal.muted)
                                .child(SharedString::from(rel_label)),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(pal.fg)
                                        .truncate()
                                        .child(SharedString::from(item.flow_title.clone())),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .truncate()
                                        .child(SharedString::from(item.detail.clone())),
                                ),
                        ),
                );
            }
            if summary.truncated {
                list = list.child(
                    div()
                        .pt_2()
                        .text_center()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.muted)
                        .child(crate::i18n::tr(
                            "仅展示前 200 条异常项；总数已在上方面板汇总",
                        )),
                );
            }
        }

        modal_overlay("expert-info-backdrop", cx.theme().mode.is_dark())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.expert_info_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("expert-info-card", ModalTier::Standard, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_0_5)
                                    .child(modal_title(
                                        crate::i18n::tr("Expert Information · 专家信息汇总"),
                                        pal,
                                    ))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .truncate()
                                            .child(SharedString::from(format!(
                                                "{} 错误 · {} 警告 · {} 提示（点击任意行直达故障包）",
                                                summary.error_count,
                                                summary.warn_count,
                                                summary.note_count
                                            ))),
                                    ),
                            )
                            .child(modal_close_btn("expert-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.expert_info_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        h_flex()
                            .px_4()
                            .py_2()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(pal.border)
                            .bg(pal.workspace)
                            .child(make_tab(
                                "exp-tab-all",
                                crate::tr_fmt!("全部 ({})", "All ({})", summary.total_count()),
                                None,
                                pal.primary,
                                cx,
                            ))
                            .child(make_tab(
                                "exp-tab-err",
                                crate::tr_fmt!("错误 ({})", "Errors ({})", summary.error_count),
                                Some(ExpertSeverity::Error),
                                pal.red,
                                cx,
                            ))
                            .child(make_tab(
                                "exp-tab-warn",
                                crate::tr_fmt!("警告 ({})", "Warnings ({})", summary.warn_count),
                                Some(ExpertSeverity::Warning),
                                pal.amber,
                                cx,
                            ))
                            .child(make_tab(
                                "exp-tab-note",
                                crate::tr_fmt!("提示 ({})", "Notes ({})", summary.note_count),
                                Some(ExpertSeverity::Note),
                                pal.blue,
                                cx,
                            ))
                            .child(div().flex_1())
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .children(
                                        [
                                            AnalysisScope::All,
                                            AnalysisScope::Filtered,
                                            AnalysisScope::CurrentFlow,
                                        ]
                                        .into_iter()
                                        .map(|sc| {
                                            let sel = active_scope == sc;
                                            div()
                                                .id(SharedString::from(format!(
                                                    "exp-scope-{}",
                                                    sc.label()
                                                )))
                                                .h(px(22.))
                                                .px(px(8.))
                                                .flex()
                                                .items_center()
                                                .rounded(tokens::RADIUS_SM)
                                                .border_1()
                                                .border_color(if sel {
                                                    pal.primary
                                                } else {
                                                    pal.border
                                                })
                                                .bg(if sel {
                                                    pal.surface_selected
                                                } else {
                                                    pal.surface
                                                })
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(if sel {
                                                    pal.fg
                                                } else {
                                                    pal.muted
                                                })
                                                .cursor_pointer()
                                                .hover(|s| s.bg(pal.surface_hover))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        this.expert_info_scope = sc;
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(sc.label())
                                        }),
                                    ),
                            ),
                    )
                    .child(list),
            )
    }

    fn render_stats_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let active_scope = self.stats_scope;
        let scoped = self.scoped_flows(active_scope);
        let stats = compute_capture_stats(&scoped);
        let show_ep = self.stats_show_endpoints;
        let err_pct = if stats.total_flows > 0 {
            (stats.error_flows as f32 / stats.total_flows as f32) * 100.0
        } else {
            0.0
        };

        let make_tab =
            |id: &'static str, label: &'static str, is_ep: bool, cx: &mut Context<Self>| {
                let selected = show_ep == is_ep;
                div()
                    .id(id)
                    .h(px(24.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(if selected { pal.primary } else { pal.border })
                    .bg(if selected {
                        pal.surface_selected
                    } else {
                        pal.surface
                    })
                    .text_size(tokens::FONT_COMPACT)
                    .font_weight(if selected {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if selected { pal.fg } else { pal.muted })
                    .cursor_pointer()
                    .hover(|s| s.bg(pal.surface_hover))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _window, cx| {
                            cx.stop_propagation();
                            this.stats_show_endpoints = is_ep;
                            cx.notify();
                        }),
                    )
                    .child(label)
            };

        let mut body = v_flex()
            .id("stats-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_3()
            .gap_1();

        if stats.total_flows == 0 {
            body = body.child(
                v_flex()
                    .py_8()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(pal.fg)
                            .child(crate::i18n::tr("暂无统计数据")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .text_color(pal.muted)
                            .child(crate::i18n::tr("请先打开 .pcapng 文件或开始实时抓包。")),
                    ),
            );
        } else if !show_ep {
            // Protocol Hierarchy tab
            body = body.child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .text_size(tokens::FONT_CAPTION)
                    .text_color(pal.muted)
                    .child(
                        div()
                            .w(px(90.))
                            .flex_shrink_0()
                            .child(crate::i18n::tr("协议")),
                    )
                    .child(div().flex_1().min_w_0().child(crate::i18n::tr("字节占比")))
                    .child(
                        div()
                            .w(px(64.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("会话")),
                    )
                    .child(
                        div()
                            .w(px(72.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("报文")),
                    )
                    .child(
                        div()
                            .w(px(86.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("字节")),
                    )
                    .child(
                        div()
                            .w(px(68.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("异常率")),
                    ),
            );
            for (idx, proto) in stats.protocols.iter().enumerate() {
                let p_err_pct = if proto.flow_count > 0 {
                    (proto.error_flow_count as f32 / proto.flow_count as f32) * 100.0
                } else {
                    0.0
                };
                let bar_w = (proto.byte_pct.clamp(1.0, 100.0) / 100.0) * 200.0;
                body = body.child(
                    h_flex()
                        .id(("stats-proto", idx))
                        .px_3()
                        .py_2()
                        .gap_2()
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.surface)
                        .child(
                            div()
                                .w(px(90.))
                                .flex_shrink_0()
                                .text_size(tokens::FONT_COMPACT)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .truncate()
                                .child(SharedString::from(proto.label.clone())),
                        )
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .w(px(200.))
                                        .h(px(6.))
                                        .flex_shrink_0()
                                        .rounded(tokens::RADIUS_XS)
                                        .bg(pal.bar_track)
                                        .child(
                                            div()
                                                .w(px(bar_w))
                                                .h(px(6.))
                                                .rounded(tokens::RADIUS_XS)
                                                .bg(pal.blue),
                                        ),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_COMPACT)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(format!(
                                            "{:.1}%",
                                            proto.byte_pct
                                        ))),
                                ),
                        )
                        .child(
                            div()
                                .w(px(64.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.fg)
                                .child(SharedString::from(format!("{}", proto.flow_count))),
                        )
                        .child(
                            div()
                                .w(px(72.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.muted)
                                .child(SharedString::from(format!("{}", proto.packet_count))),
                        )
                        .child(
                            div()
                                .w(px(86.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.fg)
                                .child(SharedString::from(format_bytes(proto.byte_count))),
                        )
                        .child(
                            div()
                                .w(px(68.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(if proto.error_flow_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(format!("{p_err_pct:.0}%"))),
                        ),
                );
            }
        } else {
            // Top Endpoints tab (click to apply `ip.addr == <ip>` filter)
            body = body.child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .text_size(tokens::FONT_CAPTION)
                    .text_color(pal.muted)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(crate::i18n::tr("服务端端点（点击按 IP 过滤）")),
                    )
                    .child(
                        div()
                            .w(px(64.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("会话")),
                    )
                    .child(
                        div()
                            .w(px(72.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("报文")),
                    )
                    .child(
                        div()
                            .w(px(90.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("字节")),
                    )
                    .child(
                        div()
                            .w(px(64.))
                            .flex_shrink_0()
                            .text_right()
                            .child(crate::i18n::tr("异常")),
                    ),
            );
            for (idx, ep) in stats.top_endpoints.iter().enumerate() {
                let ip_filter = format!("ip.addr == {}", ep.ip);
                body = body.child(
                    h_flex()
                        .id(("stats-ep", idx))
                        .px_3()
                        .py_2()
                        .gap_2()
                        .items_center()
                        .rounded(tokens::RADIUS_MD)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.surface)
                        .cursor_pointer()
                        .hover(|s| s.bg(pal.surface_hover).border_color(pal.primary))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.filter.search_text = ip_filter.clone();
                                this.search_input.update(cx, |input, cx| {
                                    input.set_value(ip_filter.clone(), window, cx);
                                });
                                this.stats_open = false;
                                this.reconcile_selection();
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_color(pal.fg)
                                .truncate()
                                .child(SharedString::from(ep.endpoint.clone())),
                        )
                        .child(
                            div()
                                .w(px(64.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.fg)
                                .child(SharedString::from(format!("{}", ep.flow_count))),
                        )
                        .child(
                            div()
                                .w(px(72.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.muted)
                                .child(SharedString::from(format!("{}", ep.packet_count))),
                        )
                        .child(
                            div()
                                .w(px(90.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(pal.fg)
                                .child(SharedString::from(format_bytes(ep.byte_count))),
                        )
                        .child(
                            div()
                                .w(px(64.))
                                .flex_shrink_0()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_COMPACT)
                                .text_right()
                                .text_color(if ep.error_flow_count > 0 {
                                    pal.red
                                } else {
                                    pal.muted
                                })
                                .child(SharedString::from(format!("{}", ep.error_flow_count))),
                        ),
                );
            }
        }

        modal_overlay("stats-backdrop", cx.theme().mode.is_dark())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.stats_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("stats-card", ModalTier::Standard, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_0_5)
                                    .child(modal_title(
                                        crate::i18n::tr("Endpoints / Protocol Hierarchy · 统计摘要"),
                                        pal,
                                    ))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .truncate()
                                            .child(SharedString::from(format!(
                                                "{} 会话 · {} 报文 · {} · 异常会话 {} ({err_pct:.1}%)",
                                                stats.total_flows,
                                                stats.total_packets,
                                                format_bytes(stats.total_bytes),
                                                stats.error_flows
                                            ))),
                                    ),
                            )
                            .child(modal_close_btn("stats-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.stats_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        h_flex()
                            .px_4()
                            .py_2()
                            .gap_2()
                            .items_center()
                            .border_b_1()
                            .border_color(pal.border)
                            .bg(pal.workspace)
                            .child(make_tab("stats-tab-proto", crate::i18n::tr("协议层级 (Protocol Hierarchy)"), false, cx))
                            .child(make_tab("stats-tab-ep", crate::i18n::tr("Top 通信端点 (Endpoints)"), true, cx))
                            .child(div().flex_1())
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .children(
                                        [
                                            AnalysisScope::All,
                                            AnalysisScope::Filtered,
                                            AnalysisScope::CurrentFlow,
                                        ]
                                        .into_iter()
                                        .map(|sc| {
                                            let sel = active_scope == sc;
                                            div()
                                                .id(SharedString::from(format!(
                                                    "stats-scope-{}",
                                                    sc.label()
                                                )))
                                                .h(px(22.))
                                                .px(px(8.))
                                                .flex()
                                                .items_center()
                                                .rounded(tokens::RADIUS_SM)
                                                .border_1()
                                                .border_color(if sel {
                                                    pal.primary
                                                } else {
                                                    pal.border
                                                })
                                                .bg(if sel {
                                                    pal.surface_selected
                                                } else {
                                                    pal.surface
                                                })
                                                .text_size(tokens::FONT_MICRO)
                                                .text_color(if sel {
                                                    pal.fg
                                                } else {
                                                    pal.muted
                                                })
                                                .cursor_pointer()
                                                .hover(|s| s.bg(pal.surface_hover))
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        this.stats_scope = sc;
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(sc.label())
                                        }),
                                    ),
                            ),
                    )
                    .child(body),
            )
    }

    fn render_tcp_trend_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        let flow = self.current_flow();

        let body = if let Some(flow) = flow {
            let trend = compute_tcp_trend(flow);
            let max_delta = trend.max_delta_ms.max(1.0);
            let max_tp = trend.peak_bucket_bytes.max(1) as f64;
            let kpi = |label: &'static str, value: String, color: Hsla| {
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .px_3()
                    .py_2()
                    .gap(px(2.))
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.surface)
                    .child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(label),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_BODY)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(color)
                            .truncate()
                            .child(SharedString::from(value)),
                    )
            };

            let delta_chart_h = 110.0_f32;
            let tp_chart_h = 96.0_f32;

            v_flex()
                .id("tcp-trend-body")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_4()
                .gap_3()
                .child(
                    h_flex()
                        .gap_2()
                        .child(kpi(
                            crate::i18n::tr("总字节"),
                            format_bytes(trend.total_bytes),
                            pal.fg,
                        ))
                        .child(kpi("总报文", format!("{}", trend.total_packets), pal.fg))
                        .child(kpi(
                            crate::i18n::tr("最大间隔 Δt"),
                            format!("{:.1} ms", trend.max_delta_ms),
                            if trend.max_delta_ms >= 100.0 {
                                pal.red
                            } else {
                                pal.fg
                            },
                        ))
                        .child(kpi(
                            crate::i18n::tr("平均间隔"),
                            format!("{:.1} ms", trend.avg_delta_ms),
                            pal.muted,
                        ))
                        .child(kpi(
                            crate::i18n::tr("重传 / 异常"),
                            format!("{} / {}", trend.retrans_count, trend.error_count),
                            if trend.error_count > 0 {
                                pal.red
                            } else if trend.retrans_count > 0 {
                                pal.amber
                            } else {
                                pal.green
                            },
                        )),
                )
                .child(
                    v_flex()
                        .p_3()
                        .gap_2()
                        .rounded(tokens::RADIUS_LG)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.surface)
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(crate::i18n::tr("抖动 / 包间隔趋势 (Δt)")),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(format!(
                                            "峰值 {:.1} ms · {} 个采样段（红=错误 琥珀=重传）",
                                            trend.max_delta_ms,
                                            trend.delta_bars.len()
                                        ))),
                                ),
                        )
                        .child(
                            h_flex()
                                .h(px(delta_chart_h + 8.))
                                .pt_1()
                                .px_1()
                                .gap(px(2.))
                                .items_end()
                                .rounded(tokens::RADIUS_SM)
                                .bg(pal.workspace)
                                .children(trend.delta_bars.into_iter().map(|bar| {
                                    let ratio =
                                        (bar.max_delta_ms / max_delta).clamp(0.03, 1.0) as f32;
                                    let h = (ratio * delta_chart_h).max(3.0);
                                    let col = if bar.has_error {
                                        pal.red
                                    } else if bar.has_retrans {
                                        pal.amber
                                    } else if bar.max_delta_ms >= 100.0 {
                                        pal.amber
                                    } else {
                                        pal.blue
                                    };
                                    div()
                                        .flex_1()
                                        .min_w(px(2.))
                                        .h(px(h))
                                        .rounded(tokens::RADIUS_XS)
                                        .bg(col)
                                })),
                        ),
                )
                .child(
                    v_flex()
                        .p_3()
                        .gap_2()
                        .rounded(tokens::RADIUS_LG)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.surface)
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .child(
                                    div()
                                        .text_size(tokens::FONT_COMPACT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(pal.fg)
                                        .child(crate::i18n::tr("吞吐分布趋势 (Bytes / 时间桶)")),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(format!(
                                            "单桶峰值 {} · 总时长 {:.1} ms",
                                            format_bytes(trend.peak_bucket_bytes),
                                            trend.duration_ms
                                        ))),
                                ),
                        )
                        .child(
                            h_flex()
                                .h(px(tp_chart_h + 8.))
                                .pt_1()
                                .px_1()
                                .gap(px(3.))
                                .items_end()
                                .rounded(tokens::RADIUS_SM)
                                .bg(pal.workspace)
                                .children(trend.throughput_buckets.into_iter().map(|b| {
                                    let h = if b.bytes == 0 {
                                        2.0
                                    } else {
                                        ((b.bytes as f64 / max_tp).clamp(0.05, 1.0) as f32
                                            * tp_chart_h)
                                            .max(4.0)
                                    };
                                    let col = if b.bytes == 0 { pal.border } else { pal.green };
                                    div()
                                        .flex_1()
                                        .min_w(px(3.))
                                        .h(px(h))
                                        .rounded(tokens::RADIUS_XS)
                                        .bg(col)
                                })),
                        ),
                )
                .into_any_element()
        } else {
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_2()
                .child(
                    div()
                        .text_size(tokens::FONT_BODY)
                        .text_color(pal.fg)
                        .child(crate::i18n::tr("请先选择一条会话")),
                )
                .child(
                    div()
                        .text_size(tokens::FONT_COMPACT)
                        .text_color(pal.muted)
                        .child(crate::i18n::tr(
                            "在左侧 FLOWS 列表点击任意会话后即可查看其延迟与吞吐趋势图。",
                        )),
                )
                .into_any_element()
        };

        let subtitle = flow
            .map(|f| {
                format!(
                    "{} · {} ↔ {}",
                    f.app_proto.label(),
                    f.key.client,
                    f.key.server
                )
            })
            .unwrap_or_else(|| crate::i18n::tr("未选中会话").to_string());

        modal_overlay("tcp-trend-backdrop", cx.theme().mode.is_dark())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.tcp_trend_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card("tcp-trend-card", ModalTier::Standard, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_0_5)
                                    .child(modal_title(
                                        crate::i18n::tr("单流 TCP 趋势图 · 延迟抖动与吞吐"),
                                        pal,
                                    ))
                                    .child(
                                        div()
                                            .font_family(mono.clone())
                                            .text_size(tokens::FONT_CAPTION)
                                            .text_color(pal.muted)
                                            .truncate()
                                            .child(SharedString::from(subtitle)),
                                    ),
                            )
                            .child(modal_close_btn("tcp-trend-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.tcp_trend_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(body),
            )
    }

    fn render_sslkeylog_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let target_flow = self.sslkeylog_target_flow;
        let is_tlcp_flow = target_flow.is_some_and(|fid| {
            self.flows
                .iter()
                .find(|f| f.id == fid)
                .is_some_and(Self::flow_is_tlcp)
        });
        let title_str = match (target_flow, is_tlcp_flow) {
            (Some(fid), true) => crate::tr_fmt!(
                "流 #{} 解密密钥覆盖 (TLCP)",
                "Flow #{} Decryption Override (TLCP)",
                fid.0
            ),
            (Some(fid), false) => crate::tr_fmt!(
                "流 #{} 解密密钥覆盖 (TLS)",
                "Flow #{} Decryption Override (TLS)",
                fid.0
            ),
            (None, _) => self.t("decrypt.modal.title").to_string(),
        };

        let status_is_err = self.sslkeylog_status.contains("失败")
            || self.sslkeylog_status.contains("不存在")
            || self.sslkeylog_status.contains("未")
            || self.sslkeylog_status.contains("Failed")
            || self.sslkeylog_status.contains("Invalid")
            || self.sslkeylog_status.contains("mismatch")
            || self.sslkeylog_status.contains("not found");

        let tls_loaded_count = self
            .sslkeylog
            .as_ref()
            .map(|l| l.unique_sessions())
            .unwrap_or(0);
        let tlcp_log_count = self
            .tlcp_keylog
            .as_ref()
            .map(|l| l.unique_sessions())
            .unwrap_or(0);
        let active_sm2_count = self.active_sm2_key_pairs().len();
        let dsb_sessions = self
            .embedded_keylog
            .as_ref()
            .map(|l| l.unique_sessions())
            .unwrap_or(0);

        let mut summary_parts = Vec::new();
        if tls_loaded_count > 0 {
            summary_parts.push(crate::tr_fmt!(
                "TLS {tls_loaded_count} 会话",
                "TLS {tls_loaded_count} sess"
            ));
        }
        if dsb_sessions > 0 {
            summary_parts.push(crate::tr_fmt!(
                "DSB {dsb_sessions} 会话",
                "DSB {dsb_sessions} sess"
            ));
        }
        if tlcp_log_count > 0 {
            summary_parts.push(crate::tr_fmt!(
                "TLCP 日志 {tlcp_log_count} 会话",
                "TLCP log {tlcp_log_count} sess"
            ));
        }
        if active_sm2_count > 0 {
            summary_parts.push(crate::tr_fmt!(
                "SM2 私钥 {active_sm2_count} 把",
                "{active_sm2_count} SM2 key(s)"
            ));
        }
        let footer_summary = if !self.sslkeylog_status.is_empty() {
            self.sslkeylog_status.clone()
        } else if summary_parts.is_empty() {
            crate::i18n::tr("尚未加载解密密钥").to_string()
        } else {
            summary_parts.join(" · ")
        };
        let footer_summary_color = if !self.sslkeylog_status.is_empty() {
            if status_is_err { pal.red } else { pal.green }
        } else if summary_parts.is_empty() {
            pal.muted
        } else {
            pal.fg
        };

        let mut body = v_flex().p(tokens::SPACE_4).gap(tokens::SPACE_3).min_h_0();

        if let Some(fid) = target_flow {
            let active_log = self.flow_sslkeylogs.get(&fid);
            let status_line = if let Some(log) = active_log {
                crate::tr_fmt!(
                    "已加载 {} 条密钥（{} 会话：TLS1.2 {} / TLS1.3 {}）· {}",
                    "Loaded {} entries ({} sessions: TLS1.2 {} / TLS1.3 {}) · {}",
                    log.entry_count,
                    log.unique_sessions(),
                    log.tls12_count,
                    log.tls13_count,
                    log.path
                )
            } else if let Some((eff_log, src)) = self.effective_sslkeylog(fid) {
                let src_label = match src {
                    "dsb" => crate::i18n::tr("PCAPNG 内嵌 DSB"),
                    "tlcp" => crate::i18n::tr("TLCP 全局 KeyLog"),
                    _ => crate::i18n::tr("TLS 全局 KeyLog"),
                };
                crate::tr_fmt!(
                    "当前流未单独覆盖，回退使用 {src_label}：{}",
                    "No per-flow override; falling back to {src_label}: {}",
                    eff_log.path
                )
            } else {
                crate::i18n::tr("未加载专属密钥；可为此流导入独立 SSLKEYLOGFILE 覆盖全局配置")
                    .to_string()
            };

            let match_hint = self.flows.iter().find(|f| f.id == fid).and_then(|flow| {
                let cr = find_flow_client_random(flow.stages.iter().flat_map(|s| s.packets.iter()));
                if let Some(dec) = self.decrypt_flow_effective(flow) {
                    if dec.decrypted_count > 0 {
                        return Some((
                            crate::tr_fmt!(
                                "已成功解密 {} 条记录 ({})",
                                "Decrypted {} record(s) ({})",
                                dec.decrypted_count,
                                dec.cipher_name
                            ),
                            pal.green,
                        ));
                    } else if dec.failed_count > 0 {
                        return Some((
                            crate::tr_fmt!(
                                "已匹配密钥但解密失败 {} 条 ({})",
                                "Matched key, {} record(s) failed ({})",
                                dec.failed_count,
                                dec.cipher_name
                            ),
                            pal.amber,
                        ));
                    }
                }
                cr.map(|cr_hex| {
                    (
                        crate::tr_fmt!(
                            "未匹配到 ClientHello ({}…) 对应密钥",
                            "No matching key for ClientHello ({}…)",
                            &cr_hex[..12.min(cr_hex.len())]
                        ),
                        pal.amber,
                    )
                })
            });

            body = body.child(
                v_flex()
                    .p(tokens::SPACE_3)
                    .gap(tokens::SPACE_2)
                    .rounded(tokens::RADIUS_LG)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.shell)
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(wf_input(&self.sslkeylog_input)),
                            )
                            .child(
                                Button::new("sslkeylog-browse")
                                    .outline()
                                    .small()
                                    .label(self.t("decrypt.btn.browse"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_key_file_dialog(
                                            crate::i18n::tr("选择密钥日志文件（SSLKEYLOGFILE）"),
                                            window,
                                            cx,
                                            |app, path, window, cx| {
                                                app.sslkeylog_input.update(cx, |inp, cx| {
                                                    inp.set_value(path.clone(), window, cx);
                                                });
                                                app.apply_sslkeylog_path(&path, cx);
                                            },
                                        );
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(if active_log.is_some() {
                                pal.green
                            } else {
                                pal.muted
                            })
                            .truncate()
                            .child(SharedString::from(status_line)),
                    )
                    .when_some(match_hint, |el, (text, color)| {
                        el.child(
                            div()
                                .font_family(mono.clone())
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(color)
                                .truncate()
                                .child(SharedString::from(text)),
                        )
                    })
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .justify_end()
                            .child(
                                Button::new("sslkeylog-clear")
                                    .ghost()
                                    .small()
                                    .label(self.t("decrypt.btn.clear"))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.flow_sslkeylogs.remove(&fid);
                                        this.sslkeylog_status = crate::tr_fmt!(
                                            "已清除流 #{} 的专属密钥（回退至全局配置）",
                                            "Cleared Flow #{} override (using global keys)",
                                            fid.0
                                        );
                                        this.sslkeylog_input.update(cx, |inp, cx| {
                                            inp.set_value("", window, cx);
                                        });
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("sslkeylog-load")
                                    .primary()
                                    .small()
                                    .label(self.t("decrypt.btn.load_save"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        let path =
                                            this.sslkeylog_input.read(cx).value().to_string();
                                        this.apply_sslkeylog_path(&path, cx);
                                    })),
                            ),
                    ),
            );
        } else {
            // Global mode: Protocol Segmented Switcher (TLS 1.2/1.3 | 国密 TLCP)
            let is_tls_tab = self.decrypt_tab != "tlcp";
            body = body.child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .gap(tokens::SPACE_2)
                    .child(
                        segmented_track(pal)
                            .child(
                                segmented_item(
                                    "decrypt-tab-tls",
                                    self.t("decrypt.tab.tls"),
                                    is_tls_tab,
                                    pal,
                                )
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.decrypt_tab = "tls";
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                segmented_item(
                                    "decrypt-tab-tlcp",
                                    self.t("decrypt.tab.tlcp"),
                                    !is_tls_tab,
                                    pal,
                                )
                                .on_click(cx.listener(
                                    |this, _, _window, cx| {
                                        this.decrypt_tab = "tlcp";
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .when(dsb_sessions > 0, |el| {
                        el.child(pill_badge(
                            crate::tr_fmt!("DSB {dsb_sessions} 会话", "DSB {dsb_sessions} sess"),
                            pal.green,
                            pal.green_bg,
                            pal.green_bd,
                        ))
                    }),
            );

            if is_tls_tab {
                if let Some(ref dsb) = self.embedded_keylog {
                    body = body.child(
                        h_flex()
                            .h(tokens::CONTROL_H_MD)
                            .px(tokens::SPACE_3)
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .rounded(tokens::RADIUS_MD)
                            .border_1()
                            .border_color(pal.green_bd)
                            .bg(pal.green_bg)
                            .child(wf_icon_colored(IconName::Check, tokens::ICON_XS, pal.green))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(pal.green)
                                    .child(SharedString::from(format!(
                                        "{}{} / {}",
                                        self.t("decrypt.dsb.loaded_prefix"),
                                        crate::tr_fmt!("{} 条记录", "{} entries", dsb.entry_count),
                                        crate::tr_fmt!(
                                            "{} 个会话",
                                            "{} sessions",
                                            dsb.unique_sessions()
                                        )
                                    ))),
                            ),
                    );
                }

                let tls_info = if let Some(ref log) = self.sslkeylog {
                    crate::tr_fmt!(
                        "已加载 {} 条密钥（{} 会话：TLS1.2 {} / TLS1.3 {}）",
                        "Loaded {} entries ({} sessions: TLS1.2 {} / TLS1.3 {})",
                        log.entry_count,
                        log.unique_sessions(),
                        log.tls12_count,
                        log.tls13_count
                    )
                } else {
                    crate::i18n::tr("未加载全局 TLS 密钥文件").to_string()
                };

                body = body.child(
                    v_flex()
                        .p(tokens::SPACE_3)
                        .gap(tokens::SPACE_2)
                        .rounded(tokens::RADIUS_LG)
                        .border_1()
                        .border_color(pal.border)
                        .bg(pal.shell)
                        .child(
                            div()
                                .text_size(tokens::FONT_COMPACT)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(pal.fg)
                                .child(self.t("decrypt.tls.section_keylog")),
                        )
                        .child(
                            div()
                                .text_size(tokens::FONT_CAPTION)
                                .text_color(pal.muted)
                                .child(self.t("decrypt.tls.hint")),
                        )
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .child(wf_input(&self.sslkeylog_input)),
                                )
                                .child(
                                    Button::new("sslkeylog-browse")
                                        .outline()
                                        .small()
                                        .label(self.t("decrypt.btn.browse"))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_key_file_dialog(
                                                crate::i18n::tr(
                                                    "选择密钥日志文件（SSLKEYLOGFILE）",
                                                ),
                                                window,
                                                cx,
                                                |app, path, window, cx| {
                                                    app.sslkeylog_input.update(cx, |inp, cx| {
                                                        inp.set_value(path.clone(), window, cx);
                                                    });
                                                    app.apply_sslkeylog_path(&path, cx);
                                                },
                                            );
                                        })),
                                ),
                        )
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .gap(tokens::SPACE_2)
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(if self.sslkeylog.is_some() {
                                            pal.green
                                        } else {
                                            pal.muted
                                        })
                                        .truncate()
                                        .child(SharedString::from(tls_info)),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .gap(tokens::SPACE_1_5)
                                        .items_center()
                                        .child(
                                            Button::new("sslkeylog-clear")
                                                .ghost()
                                                .small()
                                                .label(self.t("decrypt.btn.clear"))
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.sslkeylog = None;
                                                    this.invalidate_deep_flow_cache();
                                                    this.app_settings
                                                        .decryption
                                                        .tls_keylog_path
                                                        .clear();
                                                    let _ = this.app_settings.save();
                                                    this.sslkeylog_status =
                                                        crate::i18n::tr("已清空 TLS 密钥配置")
                                                            .to_string();
                                                    this.sslkeylog_input.update(cx, |inp, cx| {
                                                        inp.set_value("", window, cx);
                                                    });
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new("sslkeylog-load")
                                                .primary()
                                                .small()
                                                .label(self.t("decrypt.btn.load_save"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    let path = this
                                                        .sslkeylog_input
                                                        .read(cx)
                                                        .value()
                                                        .to_string();
                                                    this.apply_sslkeylog_path(&path, cx);
                                                })),
                                        ),
                                ),
                        ),
                );
            } else {
                // TLCP (GM/T 0024) Tab: Section A (Session KeyLog) + Section B (SM2 Private Keys)
                let share_tls = self.app_settings.decryption.tlcp_share_tls_keylog;
                let tlcp_log_info = if let Some(ref log) = self.tlcp_keylog {
                    crate::tr_fmt!(
                        "已加载 {} 条密钥（{} 会话）",
                        "Loaded {} entries ({} sessions)",
                        log.entry_count,
                        log.unique_sessions()
                    )
                } else {
                    crate::i18n::tr("未加载独立 TLCP 密钥日志").to_string()
                };

                let mut tlcp_keylog_card = v_flex()
                    .p(tokens::SPACE_3)
                    .gap(tokens::SPACE_2)
                    .rounded(tokens::RADIUS_LG)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.shell)
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .gap(tokens::SPACE_2)
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(self.t("decrypt.tlcp.section_keylog")),
                            )
                            .child(
                                h_flex()
                                    .id("tlcp-share-tls-toggle")
                                    .px(tokens::SPACE_2)
                                    .h(tokens::CONTROL_H_XS)
                                    .gap(tokens::SPACE_1)
                                    .items_center()
                                    .rounded(tokens::RADIUS_SM)
                                    .border_1()
                                    .border_color(if share_tls {
                                        pal.primary_bd
                                    } else {
                                        pal.border
                                    })
                                    .bg(if share_tls {
                                        pal.primary_bg
                                    } else {
                                        pal.surface
                                    })
                                    .cursor_pointer()
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(if share_tls { pal.primary } else { pal.muted })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.app_settings.decryption.tlcp_share_tls_keylog =
                                            !this.app_settings.decryption.tlcp_share_tls_keylog;
                                        let _ = this.app_settings.save();
                                        this.invalidate_deep_flow_cache();
                                        cx.notify();
                                    }))
                                    .when(share_tls, |el| {
                                        el.child(wf_icon_colored(
                                            IconName::Check,
                                            tokens::ICON_XS,
                                            pal.primary,
                                        ))
                                    })
                                    .child(self.t("decrypt.tlcp.share_tls")),
                            ),
                    );

                if share_tls {
                    let shared_hint = if let Some(ref log) = self.sslkeylog {
                        crate::tr_fmt!(
                            "当前复用 TLS 全局 KeyLog（{} 条记录）· {}",
                            "Sharing global TLS KeyLog ({} entries) · {}",
                            log.entry_count,
                            log.path
                        )
                    } else {
                        crate::i18n::tr("已启用复用；在 TLS 分栏加载 KeyLog 后将自动用于 TLCP 会话")
                            .to_string()
                    };
                    tlcp_keylog_card = tlcp_keylog_card.child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(if self.sslkeylog.is_some() {
                                pal.green
                            } else {
                                pal.muted
                            })
                            .truncate()
                            .child(SharedString::from(shared_hint)),
                    );
                } else {
                    tlcp_keylog_card = tlcp_keylog_card
                        .child(
                            h_flex()
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .child(wf_input(&self.tlcp_keylog_input)),
                                )
                                .child(
                                    Button::new("tlcp-keylog-browse")
                                        .outline()
                                        .small()
                                        .label(self.t("decrypt.btn.browse"))
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_key_file_dialog(
                                                crate::i18n::tr(
                                                    "选择密钥日志文件（SSLKEYLOGFILE）",
                                                ),
                                                window,
                                                cx,
                                                |app, path, window, cx| {
                                                    app.tlcp_keylog_input.update(cx, |inp, cx| {
                                                        inp.set_value(path.clone(), window, cx);
                                                    });
                                                    app.apply_tlcp_keylog_path(&path, cx);
                                                },
                                            );
                                        })),
                                ),
                        )
                        .child(
                            h_flex()
                                .justify_between()
                                .items_center()
                                .gap(tokens::SPACE_2)
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(if self.tlcp_keylog.is_some() {
                                            pal.green
                                        } else {
                                            pal.muted
                                        })
                                        .truncate()
                                        .child(SharedString::from(tlcp_log_info)),
                                )
                                .child(
                                    h_flex()
                                        .flex_shrink_0()
                                        .gap(tokens::SPACE_1_5)
                                        .child(
                                            Button::new("tlcp-keylog-clear")
                                                .ghost()
                                                .small()
                                                .label(self.t("decrypt.btn.clear"))
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.tlcp_keylog = None;
                                                    this.invalidate_deep_flow_cache();
                                                    this.app_settings
                                                        .decryption
                                                        .tlcp_keylog_path
                                                        .clear();
                                                    let _ = this.app_settings.save();
                                                    this.tlcp_keylog_input.update(cx, |inp, cx| {
                                                        inp.set_value("", window, cx);
                                                    });
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new("tlcp-keylog-load")
                                                .primary()
                                                .small()
                                                .label(self.t("decrypt.btn.load_save"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    let path = this
                                                        .tlcp_keylog_input
                                                        .read(cx)
                                                        .value()
                                                        .to_string();
                                                    this.apply_tlcp_keylog_path(&path, cx);
                                                })),
                                        ),
                                ),
                        );
                }

                // Section B: Server SM2 Encryption Private Keys
                let mut sm2_list = v_flex()
                    .id("tlcp-sm2-key-list")
                    .max_h(px(120.))
                    .overflow_y_scroll()
                    .gap(tokens::SPACE_1_5);

                if self.app_settings.decryption.tlcp_sm2_keys.is_empty() {
                    sm2_list = sm2_list.child(
                        div()
                            .py(tokens::SPACE_1_5)
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(self.t("decrypt.tlcp.sm2_empty")),
                    );
                } else {
                    for (idx, binding) in self
                        .app_settings
                        .decryption
                        .tlcp_sm2_keys
                        .iter()
                        .enumerate()
                    {
                        let loaded_fp = self
                            .sm2_keys
                            .get(&binding.key_path)
                            .map(|k| k.fingerprint_short());
                        let file_name = std::path::Path::new(&binding.key_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&binding.key_path)
                            .to_string();
                        let key_meta = match loaded_fp {
                            Some(fp) => format!("{file_name} · fp:{fp}"),
                            None => {
                                crate::tr_fmt!("{file_name} (未加载)", "{file_name} (unloaded)")
                            }
                        };
                        let enabled = binding.enabled;
                        sm2_list = sm2_list.child(
                            h_flex()
                                .px(tokens::SPACE_2)
                                .py(tokens::SPACE_1_5)
                                .gap(tokens::SPACE_2)
                                .items_center()
                                .rounded(tokens::RADIUS_MD)
                                .border_1()
                                .border_color(if enabled {
                                    pal.border_strong
                                } else {
                                    pal.border
                                })
                                .bg(pal.surface)
                                .child(
                                    div()
                                        .id(("sm2-toggle", idx))
                                        .w(px(18.))
                                        .h(px(18.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .rounded(tokens::RADIUS_SM)
                                        .border_1()
                                        .border_color(if enabled {
                                            pal.green_bd
                                        } else {
                                            pal.border
                                        })
                                        .bg(if enabled { pal.green_bg } else { pal.shell })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.toggle_sm2_key_binding(idx, cx);
                                        }))
                                        .when(enabled, |el| {
                                            el.child(wf_icon_colored(
                                                IconName::Check,
                                                tokens::ICON_XS,
                                                pal.green,
                                            ))
                                        }),
                                )
                                .child(
                                    pill_badge(
                                        binding.endpoint.clone(),
                                        pal.primary,
                                        pal.primary_bg,
                                        pal.primary_bd,
                                    )
                                    .font_family(mono.clone()),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(if enabled { pal.fg } else { pal.muted })
                                        .child(SharedString::from(key_meta)),
                                )
                                .child(
                                    Button::new(("sm2-remove", idx))
                                        .ghost()
                                        .small()
                                        .label(self.t("decrypt.btn.remove"))
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.remove_sm2_key_binding(idx, cx);
                                        })),
                                ),
                        );
                    }
                }

                let sm2_card = v_flex()
                    .p(tokens::SPACE_3)
                    .gap(tokens::SPACE_2)
                    .rounded(tokens::RADIUS_LG)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.shell)
                    .child(
                        div()
                            .text_size(tokens::FONT_COMPACT)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(pal.fg)
                            .child(self.t("decrypt.tlcp.section_sm2")),
                    )
                    .child(
                        div()
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(pal.muted)
                            .child(self.t("decrypt.tlcp.sm2_hint")),
                    )
                    .child(sm2_list)
                    .child(div().h(px(1.)).w_full().bg(pal.border))
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .items_center()
                            .child(
                                div()
                                    .w(px(138.))
                                    .flex_shrink_0()
                                    .child(wf_input(&self.sm2_endpoint_input)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(wf_input(&self.sm2_keypath_input)),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_2)
                            .justify_end()
                            .items_center()
                            .child(
                                Button::new("sm2-browse-btn")
                                    .outline()
                                    .small()
                                    .label(self.t("decrypt.btn.browse"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_key_file_dialog(
                                            crate::i18n::tr(
                                                "选择国密 SM2 加密私钥文件（.pem / .key / .der）",
                                            ),
                                            window,
                                            cx,
                                            |app, path, window, cx| {
                                                app.sm2_keypath_input.update(cx, |inp, cx| {
                                                    inp.set_value(path, window, cx);
                                                });
                                                cx.notify();
                                            },
                                        );
                                    })),
                            )
                            .child(
                                Button::new("sm2-add-btn")
                                    .primary()
                                    .small()
                                    .label(self.t("decrypt.btn.add_key"))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let ep =
                                            this.sm2_endpoint_input.read(cx).value().to_string();
                                        let path =
                                            this.sm2_keypath_input.read(cx).value().to_string();
                                        this.add_sm2_key_binding(&ep, &path, cx);
                                        if !this.sslkeylog_status.contains("失败")
                                            && !this.sslkeylog_status.contains("不存在")
                                            && !this.sslkeylog_status.contains("Invalid")
                                            && !this.sslkeylog_status.contains("Failed")
                                        {
                                            this.sm2_keypath_input.update(cx, |inp, cx| {
                                                inp.set_value("", window, cx);
                                            });
                                        }
                                    })),
                            ),
                    );

                body = body.child(tlcp_keylog_card).child(sm2_card);
            }
        }

        modal_overlay("sslkeylog-backdrop", dark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.sslkeylog_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card_auto("sslkeylog-card", ModalTier::Compact, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(wf_icon_colored(
                                        IconName::KeyRound,
                                        tokens::ICON_SM,
                                        pal.primary,
                                    ))
                                    .child(crate::ui_kit::modal::modal_title(title_str, pal)),
                            )
                            .child(modal_close_btn("sslkeylog-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.sslkeylog_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(body)
                    .child(
                        modal_footer_bar(pal)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(mono)
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(footer_summary_color)
                                    .truncate()
                                    .child(SharedString::from(footer_summary)),
                            )
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .when(target_flow.is_none(), |el| {
                                        el.child(
                                            Button::new("decrypt-reload-all-btn")
                                                .ghost()
                                                .small()
                                                .label(self.t("decrypt.btn.reload_all"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.reload_all_decryption_keys(cx);
                                                })),
                                        )
                                    })
                                    .child(
                                        Button::new("decrypt-close-btn")
                                            .outline()
                                            .small()
                                            .label(self.t("common.close"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.sslkeylog_open = false;
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    ),
            )
    }

    fn render_update_modal(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = cx.theme().mode.is_dark();
        let pal = ui_palette(dark);
        let mono = cx.theme().mono_font_family.clone();
        let phase = self.update_phase.clone();
        let Some(release) = phase.release().cloned() else {
            return modal_overlay("update-modal-backdrop", dark)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _window, cx| {
                        this.update_modal_open = false;
                        cx.stop_propagation();
                        cx.notify();
                    }),
                )
                .into_any_element();
        };

        let is_downloaded = matches!(phase, UpdatePhase::Downloaded { .. });
        let is_downloading = matches!(phase, UpdatePhase::Downloading { .. });
        let is_error = matches!(phase, UpdatePhase::Error { .. });
        let verified_sha256 = matches!(
            phase,
            UpdatePhase::Downloaded {
                verified_sha256: true,
                ..
            }
        );

        let badge_text = format!("v{APP_VERSION} → v{}", release.version);
        let (badge_fg, badge_bg, badge_bd) = if is_downloaded {
            (pal.green, pal.green_bg, pal.green_bd)
        } else {
            (pal.primary, pal.primary_bg, pal.primary_bd)
        };

        let mut meta_parts = Vec::new();
        if let Some(published) = release.published_at.as_deref()
            && !published.trim().is_empty()
        {
            meta_parts.push(published.trim().to_string());
        }
        if let Some(asset) = release.asset_name.as_deref()
            && !asset.trim().is_empty()
        {
            meta_parts.push(asset.trim().to_string());
        }
        if let Some(size) = release.size_bytes {
            meta_parts.push(format_bytes(size));
        }
        let meta_line = meta_parts.join(" · ");

        let note_lines: Vec<String> = release
            .release_notes
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();

        let (status_icon, status_color, status_text, pct_text, bar_ratio, bar_color) = match &phase
        {
            UpdatePhase::Downloading {
                downloaded_bytes,
                total_bytes,
                ..
            } => {
                let ratio = phase.progress_ratio().unwrap_or(0.0);
                let size_text = match total_bytes {
                    Some(total) if *total > 0 => {
                        format!(
                            "{} / {}",
                            format_bytes(*downloaded_bytes),
                            format_bytes(*total)
                        )
                    }
                    _ => format_bytes(*downloaded_bytes),
                };
                let pct = phase
                    .progress_ratio()
                    .map(|r| format!("{}%", (r * 100.0).round() as u32))
                    .unwrap_or_else(|| "—".to_string());
                (
                    wf_icon_colored(IconName::Download, tokens::ICON_XS, pal.primary),
                    pal.fg,
                    format!("{} · {size_text}", self.t("update.modal.downloading")),
                    pct,
                    ratio,
                    pal.primary,
                )
            }
            UpdatePhase::Downloaded { .. } => (
                wf_icon_colored(IconName::Check, tokens::ICON_XS, pal.green),
                pal.green,
                self.t("update.modal.downloaded").to_string(),
                "100%".to_string(),
                1.0,
                pal.green,
            ),
            UpdatePhase::Error { message, .. } => (
                wf_icon_colored(IconName::CircleAlert, tokens::ICON_XS, pal.red),
                pal.red,
                message.clone(),
                "—".to_string(),
                0.0,
                pal.red,
            ),
            _ => (
                wf_icon_colored(IconName::Download, tokens::ICON_XS, pal.muted),
                pal.muted,
                self.t("update.modal.ready_to_download").to_string(),
                "—".to_string(),
                0.0,
                pal.primary,
            ),
        };

        let download_cta_label = if is_error {
            self.t("update.modal.retry_download")
        } else {
            self.t("update.modal.download_now")
        };
        let release_for_btn = release.clone();

        modal_overlay("update-modal-backdrop", dark)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.update_modal_open = false;
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                modal_card_auto("update-modal-card", ModalTier::Compact, pal)
                    .child(
                        modal_header_bar(pal)
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(brand_icon(px(24.)))
                                    .child(modal_title(self.t("update.modal.title"), pal))
                                    .child(div().font_family(mono.clone()).child(pill_badge(
                                        badge_text, badge_fg, badge_bg, badge_bd,
                                    ))),
                            )
                            .child(modal_close_btn("update-modal-close", pal).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.update_modal_open = false;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        v_flex()
                            .p(tokens::SPACE_4)
                            .gap(tokens::SPACE_3)
                            .min_h_0()
                            .when(!meta_line.is_empty(), |el| {
                                el.child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .truncate()
                                        .child(SharedString::from(meta_line)),
                                )
                            })
                            .child(
                                v_flex()
                                    .rounded(tokens::RADIUS_LG)
                                    .border_1()
                                    .border_color(pal.border)
                                    .bg(pal.shell)
                                    .child(
                                        div()
                                            .px(tokens::SPACE_3)
                                            .pt(tokens::SPACE_2)
                                            .pb(tokens::SPACE_1_5)
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(pal.fg)
                                            .child(self.t("update.modal.whats_new")),
                                    )
                                    .child(
                                        div()
                                            .id("update-notes-scroll")
                                            .max_h(px(176.))
                                            .overflow_y_scroll()
                                            .px(tokens::SPACE_3)
                                            .pb(tokens::SPACE_3)
                                            .child(v_flex().gap(tokens::SPACE_1).children(
                                                note_lines.into_iter().map(|line| {
                                                    div()
                                                        .text_size(tokens::FONT_COMPACT)
                                                        .text_color(pal.fg)
                                                        .child(SharedString::from(line))
                                                }),
                                            )),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .gap(tokens::SPACE_1_5)
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .gap(tokens::SPACE_2)
                                            .child(
                                                h_flex()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .gap(tokens::SPACE_1_5)
                                                    .items_center()
                                                    .child(status_icon)
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .text_size(tokens::FONT_COMPACT)
                                                            .text_color(status_color)
                                                            .truncate()
                                                            .child(SharedString::from(status_text)),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .font_family(mono.clone())
                                                    .text_size(tokens::FONT_COMPACT)
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(pal.muted)
                                                    .child(SharedString::from(pct_text)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .h(px(6.))
                                            .rounded(tokens::RADIUS_XS)
                                            .bg(pal.bar_track)
                                            .overflow_hidden()
                                            .when(bar_ratio > 0.0, |track| {
                                                track.child(
                                                    div()
                                                        .w(gpui_kit::relative(bar_ratio))
                                                        .h_full()
                                                        .rounded(tokens::RADIUS_XS)
                                                        .bg(bar_color),
                                                )
                                            }),
                                    ),
                            ),
                    )
                    .child(
                        modal_footer_bar(pal)
                            .child(h_flex().min_w_0().items_center().child(if is_downloading {
                                Button::new("update-modal-cancel-btn")
                                    .ghost()
                                    .small()
                                    .label(self.t("update.modal.cancel_download"))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.cancel_update_download(cx);
                                    }))
                                    .into_any_element()
                            } else if is_downloaded && verified_sha256 {
                                pill_badge(
                                    self.t("update.modal.sha_verified"),
                                    pal.green,
                                    pal.green_bg,
                                    pal.green_bd,
                                )
                                .into_any_element()
                            } else {
                                div()
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(pal.muted)
                                    .truncate()
                                    .child(self.t("update.modal.bg_hint"))
                                    .into_any_element()
                            }))
                            .child(
                                h_flex()
                                    .flex_shrink_0()
                                    .gap(tokens::SPACE_2)
                                    .items_center()
                                    .child(
                                        Button::new("update-modal-close-btn")
                                            .outline()
                                            .small()
                                            .label(self.t("common.close"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.update_modal_open = false;
                                                cx.notify();
                                            })),
                                    )
                                    .when(is_downloaded, |el| {
                                        el.child(
                                            Button::new("update-modal-restart-btn")
                                                .primary()
                                                .small()
                                                .label(self.t("update.modal.restart_install"))
                                                .on_click(cx.listener(|this, _, _window, cx| {
                                                    this.trigger_restart_and_install(cx);
                                                })),
                                        )
                                    })
                                    .when(!is_downloaded && !is_downloading, |el| {
                                        el.child(
                                            Button::new("update-modal-download-btn")
                                                .primary()
                                                .small()
                                                .label(download_cta_label)
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        this.start_update_download(
                                                            release_for_btn.clone(),
                                                            cx,
                                                        );
                                                    },
                                                )),
                                        )
                                    }),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_status_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let border = pal.border;
        let bg = pal.shell;
        let muted = pal.muted;
        let mono = cx.theme().mono_font_family.clone();
        let ok = pal.green;
        let flow_count = self.flows.len();
        let pkt_count: usize = self.flows.iter().map(|f| f.packet_count()).sum();

        h_flex()
            .h(tokens::STATUS_BAR_H)
            .px(tokens::SPACE_3)
            .justify_between()
            .items_center()
            .gap(tokens::SPACE_3)
            .border_t_1()
            .border_color(border)
            .bg(bg)
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap(tokens::SPACE_3)
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .child(status_dot(ok))
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(muted)
                                    .child(self.t("status.mcp_ready")),
                            ),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(border))
                    .child(
                        h_flex()
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .child(status_dot(if self.capture_running {
                                pal.red
                            } else if self.capture_perm.is_ready() {
                                ok
                            } else {
                                pal.amber
                            }))
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(if self.capture_running { pal.red } else { muted })
                                    .child(SharedString::from(self.capture_status_text())),
                            ),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(border))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(muted)
                            .child(SharedString::from(
                                if self.source_label == crate::i18n::tr("就绪") {
                                    self.t("status.ready").to_string()
                                } else {
                                    self.source_label.clone()
                                },
                            )),
                    ),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap(tokens::SPACE_3)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(muted)
                            .child(SharedString::from(format!(
                                "{flow_count} flows · {pkt_count} pkts"
                            ))),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(border))
                    .child({
                        let (err_count, warn_count, total_count) = self.cached_expert_counts;
                        let dot_col = if err_count > 0 {
                            pal.red
                        } else if warn_count > 0 {
                            pal.amber
                        } else {
                            pal.green
                        };
                        let label = if total_count > 0 {
                            format!("{}{}", self.t("status.expert_prefix"), total_count)
                        } else {
                            format!("{}0", self.t("status.expert_prefix"))
                        };
                        h_flex()
                            .id("status-expert-info")
                            .h(px(18.))
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .px(tokens::SPACE_1_5)
                            .rounded(tokens::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.surface_hover))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.expert_info_open = true;
                                cx.notify();
                            }))
                            .child(status_dot(dot_col))
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(if err_count > 0 { pal.red } else { muted })
                                    .child(SharedString::from(label)),
                            )
                    })
                    .child(div().w(px(1.)).h(px(12.)).bg(border))
                    .child(
                        h_flex()
                            .id("status-stats-btn")
                            .h(px(18.))
                            .gap(tokens::SPACE_1)
                            .items_center()
                            .px(tokens::SPACE_1_5)
                            .rounded(tokens::RADIUS_SM)
                            .cursor_pointer()
                            .hover(|s| s.bg(pal.surface_hover))
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.stats_open = true;
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_CAPTION)
                                    .text_color(muted)
                                    .child(self.t("status.stats")),
                            ),
                    )
                    .child(div().w(px(1.)).h(px(12.)).bg(border))
                    .child(
                        div()
                            .font_family(mono)
                            .text_size(tokens::FONT_CAPTION)
                            .text_color(muted)
                            .child(SharedString::from(self.update_status.clone())),
                    ),
            )
    }

    fn panel_header(title: &'static str, meta: &'static str, cx: &App) -> Div {
        Self::panel_header_dyn(title, meta.to_string(), cx)
    }

    fn panel_header_dyn(title: &'static str, meta: String, cx: &App) -> Div {
        let pal = ui_palette(cx.theme().mode.is_dark());
        pane_header(title, meta, pal)
    }

    fn keycap(key: &'static str, cx: &App) -> Div {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();
        kbd_cap(platform_shortcut(key), mono, pal)
    }

    fn shortcut_row(key: &'static str, label: &'static str, cx: &App) -> Div {
        h_flex()
            .justify_between()
            .items_center()
            .py(tokens::SPACE_0_5)
            .child(div().text_size(tokens::FONT_BODY).child(label))
            .child(Self::keycap(key, cx))
    }

    fn render_empty_workspace(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let pal = ui_palette(cx.theme().mode.is_dark());
        let mono = cx.theme().mono_font_family.clone();

        let mut quick_ifaces: Vec<&InterfaceInfo> = self
            .capture_ifaces
            .iter()
            .filter(|i| i.is_active())
            .take(4)
            .collect();
        if quick_ifaces.is_empty() {
            quick_ifaces = self.capture_ifaces.iter().take(4).collect();
        }

        let mut iface_list = v_flex().gap_1();
        for (idx, iface) in quick_ifaces.iter().enumerate() {
            let name = iface.name.clone();
            let label = iface.label.clone();
            let primary_ip = iface.primary_address().map(str::to_string);
            let is_up = iface.is_up && iface.is_running;
            iface_list = iface_list.child(
                h_flex()
                    .id(("welcome-iface", idx))
                    .px_3()
                    .py_2()
                    .gap(tokens::SPACE_2)
                    .justify_between()
                    .items_center()
                    .rounded(tokens::RADIUS_MD)
                    .border_1()
                    .border_color(pal.border)
                    .bg(pal.surface)
                    .cursor_pointer()
                    .hover(|s| s.bg(pal.surface_hover).border_color(pal.border_strong))
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.selected_iface = name.clone();
                        this.capture_perm = check_capture_permission();
                        if !this.capture_perm.is_ready() {
                            this.iface_picker_open = true;
                            cx.notify();
                        } else {
                            this.start_live_capture(cx);
                        }
                    }))
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .child(status_dot(if is_up { pal.green } else { pal.muted }))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(mono.clone())
                                    .text_size(tokens::FONT_COMPACT)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(pal.fg)
                                    .child(SharedString::from(label)),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap(tokens::SPACE_3)
                            .items_center()
                            .when_some(primary_ip, |el, ip| {
                                el.child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::FONT_CAPTION)
                                        .text_color(pal.muted)
                                        .child(SharedString::from(ip)),
                                )
                            })
                            .child(
                                pill_badge(
                                    if is_up { "UP" } else { "DOWN" },
                                    if is_up { pal.green } else { pal.muted },
                                    if is_up { pal.green_bg } else { pal.shell },
                                    if is_up { pal.green_bd } else { pal.border },
                                )
                                .w(px(44.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family(mono.clone()),
                            )
                            .child(
                                h_flex()
                                    .w(px(76.))
                                    .justify_end()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(if is_up { pal.green } else { pal.muted })
                                    .child(if is_up {
                                        self.t("welcome.click_capture")
                                    } else {
                                        self.t("welcome.select_iface")
                                    }),
                            ),
                    ),
            );
        }

        v_flex()
            .id("empty-workspace")
            .flex_1()
            .min_w_0()
            .h_full()
            .items_center()
            .justify_center()
            .p_6()
            .bg(pal.workspace)
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                if let Some(first) = paths.paths().first() {
                    let path_str = first.to_string_lossy().to_string();
                    this.load_capture_path(&path_str, cx);
                }
            }))
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(520.))
                    .gap_5()
                    .child(
                        v_flex()
                            .id("empty-dropzone")
                            .w_full()
                            .p_8()
                            .gap_3()
                            .items_center()
                            .rounded(tokens::RADIUS_MODAL)
                            .border_1()
                            .border_color(pal.border)
                            .bg(pal.surface)
                            .shadow_sm()
                            .child(div().mb(tokens::SPACE_1).child(brand_lockup(
                                px(48.),
                                px(32.),
                                tokens::SPACE_3,
                                cx.theme().mode.is_dark(),
                            )))
                            .child(
                                div()
                                    .text_size(tokens::FONT_SUBHEAD)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(pal.fg)
                                    .child(self.t("welcome.title")),
                            )
                            .child(
                                div()
                                    .text_size(tokens::FONT_COMPACT)
                                    .text_color(pal.muted)
                                    .child(self.t("welcome.subtitle")),
                            )
                            .child(
                                h_flex()
                                    .mt_2()
                                    .gap(tokens::SPACE_3)
                                    .items_center()
                                    .child(
                                        h_flex()
                                            .id("empty-start-capture")
                                            .h(tokens::CONTROL_H_MD)
                                            .px(tokens::SPACE_3)
                                            .items_center()
                                            .gap(tokens::SPACE_1_5)
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(pal.green_bd)
                                            .bg(pal.green_bg)
                                            .cursor_pointer()
                                            .text_size(tokens::FONT_BODY)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(pal.green)
                                            .hover(|s| s.border_color(pal.green))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.trigger_live_capture_button(cx);
                                            }))
                                            .child(wf_icon(IconName::Play, tokens::ICON_SM))
                                            .child(SharedString::from(format!(
                                                "{}{})",
                                                self.t("welcome.start_capture_prefix"),
                                                self.selected_iface_display()
                                            ))),
                                    )
                                    .child(
                                        h_flex()
                                            .id("empty-open-file")
                                            .h(tokens::CONTROL_H_MD)
                                            .px(tokens::SPACE_3)
                                            .items_center()
                                            .gap(tokens::SPACE_1_5)
                                            .rounded(tokens::RADIUS_MD)
                                            .border_1()
                                            .border_color(pal.border)
                                            .bg(pal.surface)
                                            .cursor_pointer()
                                            .text_size(tokens::FONT_BODY)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.fg)
                                            .hover(|s| {
                                                s.bg(pal.surface_hover)
                                                    .border_color(pal.border_strong)
                                            })
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.open_capture_file_dialog(cx);
                                            }))
                                            .child(wf_icon(IconName::FolderOpen, tokens::ICON_SM))
                                            .child(self.t("welcome.open_file")),
                                    ),
                            ),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .text_size(tokens::FONT_COMPACT)
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(pal.muted)
                                            .child(self.t("welcome.quick_ifaces")),
                                    )
                                    .child(
                                        div()
                                            .id("empty-all-ifaces")
                                            .text_size(tokens::FONT_COMPACT)
                                            .text_color(pal.brand)
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.capture_perm = check_capture_permission();
                                                this.capture_ifaces = load_capture_interfaces();
                                                this.iface_picker_open = true;
                                                cx.notify();
                                            }))
                                            .child(self.t("welcome.all_ifaces")),
                                    ),
                            )
                            .child(iface_list),
                    ),
            )
    }
}

impl Focusable for WirefinApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WirefinApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_search_text(cx);
        self.poll_ai_pending();
        self.poll_update_state();
        if self.ai_in_flight || self.update_phase.is_busy() {
            window.request_animation_frame();
        }
        self.reconcile_selection();
        self.ensure_current_flow_deep_cached();
        let menu_state = self.current_menu_state();
        self.sync_native_menus_if_needed(cx);

        let pal = ui_palette(cx.theme().mode.is_dark());
        let background = pal.workspace;
        let foreground = pal.fg;
        let packet_open = self.current_packet().is_some();
        let active_pane_drag = if cx.has_active_drag() {
            self.dragging_pane
        } else {
            self.pane_drop_target = None;
            None
        };

        let workspace_el = self
            .layout_tree
            .prune(|pane| match pane {
                PaneKind::Flows | PaneKind::Timeflow => true,
                PaneKind::Packet => packet_open,
                PaneKind::Ai => self.ai_open && !self.ai_floating,
            })
            .map(|tree| self.render_layout_node(&tree, 1, active_pane_drag, cx))
            .unwrap_or_else(|| div().size_full().into_any_element());

        let is_empty_start = self.flows.is_empty() && !self.capture_running;
        let search_focused = self
            .search_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window);

        v_flex()
            .id("wirefin-root")
            .key_context(ROOT_CONTEXT)
            .track_focus(&self.focus_handle)
            .relative()
            .size_full()
            .bg(background)
            .text_color(foreground)
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    let had_drag = this.dragging_pane.take().is_some()
                        || this.pane_drop_target.take().is_some();
                    if had_drag {
                        cx.notify();
                    }
                }),
            )
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                if let Some(first) = paths.paths().first() {
                    let path_str = first.to_string_lossy().to_string();
                    this.load_capture_path(&path_str, cx);
                }
            }))
            .child(self.render_title_bar(cx))
            .when(!is_empty_start, |this| {
                this.child(self.render_display_filter_bar(search_focused, cx))
            })
            .child(if is_empty_start {
                self.render_empty_workspace(cx).into_any_element()
            } else {
                div()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(workspace_el)
                    .into_any_element()
            })
            .child(self.render_status_bar(cx))
            .when(
                !is_empty_start && self.ai_open && self.ai_floating && !self.ai_float_dragging,
                |this| this.child(self.render_floating_ai(window, cx)),
            )
            .when(self.ai_model_picker_open || self.ai_history_open, |this| {
                this.child(
                    deferred(
                        div()
                            .id("ai-popover-dismiss-backdrop")
                            .absolute()
                            .inset_0()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.ai_model_picker_open = false;
                                    this.ai_history_open = false;
                                    cx.notify();
                                }),
                            )
                            .on_mouse_down(
                                MouseButton::Right,
                                cx.listener(|this, _, _window, cx| {
                                    cx.stop_propagation();
                                    this.ai_model_picker_open = false;
                                    this.ai_history_open = false;
                                    cx.notify();
                                }),
                            ),
                    )
                    .with_priority(20),
                )
            })
            .when_some(self.open_menu, |this, menu_id| {
                this.child(self.render_menu_overlay(menu_id, window, cx))
            })
            .when(self.iface_picker_open, |this| {
                this.child(self.render_iface_picker(cx))
            })
            .when(self.settings_open, |this| {
                this.child(self.render_settings(cx))
            })
            .when(self.ai_prov_modal_open, |this| {
                this.child(self.render_provider_editor_modal(cx))
            })
            .when(self.follow_stream_open, |this| {
                this.child(self.render_follow_stream_modal(cx))
            })
            .when(self.expert_info_open, |this| {
                this.child(self.render_expert_info_modal(cx))
            })
            .when(self.stats_open, |this| {
                this.child(self.render_stats_modal(cx))
            })
            .when(self.tcp_trend_open, |this| {
                this.child(self.render_tcp_trend_modal(cx))
            })
            .when(self.sslkeylog_open, |this| {
                this.child(self.render_sslkeylog_modal(cx))
            })
            .when(self.update_modal_open, |this| {
                this.child(self.render_update_modal(cx))
            })
            // Always-available application & navigation actions
            .on_action(cx.listener(Self::on_toggle_theme))
            .on_action(cx.listener(Self::on_open_settings))
            .on_action(cx.listener(Self::on_close_overlay))
            .on_action(cx.listener(Self::on_open_capture_file))
            .on_action(cx.listener(Self::on_toggle_live_capture))
            .on_action(cx.listener(Self::on_open_interface_picker))
            .on_action(cx.listener(Self::on_open_tls_keylog))
            .on_action(cx.listener(Self::on_open_mcp_settings))
            .on_action(cx.listener(Self::on_open_shortcuts))
            .on_action(cx.listener(Self::on_open_check_update))
            .on_action(cx.listener(Self::on_open_about))
            // Conditionally registered actions so macOS NSMenu validateMenuItem:
            // automatically grays out menu items that have no meaning in current state.
            .when(menu_state.workspace_active(), |el| {
                el.on_action(cx.listener(Self::on_toggle_ai))
                    .on_action(cx.listener(Self::on_toggle_ai_floating))
                    .on_action(cx.listener(Self::on_reset_layout))
                    .on_action(cx.listener(Self::on_focus_search))
                    .on_action(cx.listener(Self::on_close_capture))
            })
            .when(menu_state.has_selected_flow, |el| {
                el.on_action(cx.listener(Self::on_toggle_pin_selected))
                    .on_action(cx.listener(Self::on_export_current_flow))
                    .on_action(cx.listener(Self::on_toggle_all_stages))
                    .on_action(cx.listener(Self::on_open_follow_stream))
                    .on_action(cx.listener(Self::on_open_tcp_trend))
            })
            .when(menu_state.has_filtered_flows, |el| {
                el.on_action(cx.listener(Self::on_export_filtered_flows))
            })
            .when(menu_state.has_flows, |el| {
                el.on_action(cx.listener(Self::on_cycle_time_mode))
                    .on_action(cx.listener(Self::on_open_expert_info))
                    .on_action(cx.listener(Self::on_open_stats))
            })
    }
}

fn classify_field_anomaly(
    layer_title: &str,
    field_name: &str,
    field_value: &str,
    direction: Direction,
) -> Option<(bool, &'static str)> {
    let name_l = field_name.to_ascii_lowercase();
    let val_l = field_value.to_ascii_lowercase();
    let layer_l = layer_title.to_ascii_lowercase();

    if name_l.contains("flag") && val_l.contains("rst") {
        return Some((true, crate::i18n::tr("RST 断开")));
    }
    if name_l.contains("status") {
        let code = field_value.trim();
        if code.starts_with('5') {
            return Some((true, crate::i18n::tr("5xx 错误")));
        }
        if code.starts_with('4') {
            return Some((true, crate::i18n::tr("4xx 错误")));
        }
    }
    if name_l.contains("alert") || (layer_l.contains("tls") && val_l.contains("alert")) {
        return Some((true, crate::i18n::tr("TLS 告警")));
    }
    if (name_l.contains("rcode") || name_l.contains("response code"))
        && !val_l.contains("noerror")
        && val_l.trim() != "0"
    {
        return Some((true, crate::i18n::tr("DNS 错误")));
    }
    if name_l.contains("checksum")
        && (val_l.contains("bad") || val_l.contains("invalid") || val_l.contains("incorrect"))
    {
        return Some((true, crate::i18n::tr("校验错误")));
    }
    if name_l.contains("window") && val_l.trim() == "0" {
        return Some((false, crate::i18n::tr("零窗口")));
    }
    if val_l.contains("retrans") {
        return Some((false, crate::i18n::tr("重传")));
    }
    if val_l.contains("timeout") || val_l.contains("fatal") || val_l.contains("unreachable") {
        return Some((true, crate::i18n::tr("异常")));
    }
    if direction == Direction::Error && name_l.contains("flag") && val_l.contains("fin") {
        return Some((true, crate::i18n::tr("异常关闭")));
    }
    None
}

fn default_dialog_directory() -> std::path::PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

fn ensure_pcapng_extension(mut path: std::path::PathBuf) -> std::path::PathBuf {
    let has_cap_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pcapng") || ext.eq_ignore_ascii_case("pcap"));
    if !has_cap_ext {
        let mut os = path.into_os_string();
        os.push(".pcapng");
        path = std::path::PathBuf::from(os);
    }
    path
}

fn copy_text_to_clipboard(text: &str, cx: &App) {
    cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
}

fn pick_default_interface(ifaces: &[InterfaceInfo]) -> String {
    if let Some(en0) = ifaces.iter().find(|i| i.name == "en0") {
        return en0.name.clone();
    }
    if let Some(eth) = ifaces.iter().find(|i| {
        let lower_label = i.label.to_ascii_lowercase();
        !i.is_loopback
            && !i.name.starts_with("utun")
            && !i.name.starts_with("awdl")
            && !i.name.starts_with("llw")
            && !i.name.starts_with("bridge")
            && !i.name.starts_with("ap")
            && !i.name.starts_with("anpi")
            && !lower_label.contains("miniport")
            && !lower_label.contains("bluetooth")
    }) {
        return eth.name.clone();
    }
    ifaces
        .first()
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "en0".to_string())
}

fn load_capture_interfaces() -> Vec<InterfaceInfo> {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        if let Ok(ifaces) = wirefin_capture::list_live_interfaces()
            && !ifaces.is_empty()
        {
            return ifaces;
        }
    }
    default_interfaces()
}

fn load_initial_ai_settings() -> AiSettings {
    if let Some(path) = default_settings_path()
        && let Ok(mut settings) = load_settings(&path)
    {
        let pruned = settings.prune_legacy_seed_providers();
        sync_installed_cli_agents(&mut settings.cli_agents);
        if pruned {
            let _ = save_settings(&path, &settings);
        }
        return settings;
    }
    default_ai_settings()
}

fn fetch_provider_models_live(prov: &ProviderConfig) -> Result<Vec<String>, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let (api_key, missing_env) = prov.resolve_api_key();
    if let Some(env_name) = missing_env
        && prov.preset != ProviderPreset::Ollama
    {
        return Err(format!(
            "缺少 API 密钥（环境变量 {env_name} 未设置），请先填写 API 密钥"
        ));
    }

    let mut headers: Vec<(String, String)> =
        vec![("Accept".to_string(), "application/json".to_string())];
    let url = prov.resolved_models_url();

    match prov.protocol {
        ApiProtocol::AnthropicMessages => {
            if let Some(ref key) = api_key {
                headers.push(("x-api-key".to_string(), key.clone()));
            }
            headers.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
        }
        ApiProtocol::GeminiGenerateContent => {
            if let Some(ref key) = api_key {
                headers.push(("x-goog-api-key".to_string(), key.clone()));
            }
        }
        ApiProtocol::OpenAiChatCompletions | ApiProtocol::OpenAiResponses => {
            if let Some(ref key) = api_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
        }
    }
    for (k, v) in &prov.extra_headers {
        let key = k.trim();
        let val = v.trim();
        if !key.is_empty() && !val.is_empty() {
            headers.push((key.to_string(), val.to_string()));
        }
    }

    let quote_cfg = |s: &str| -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' | '\r' => out.push(' '),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    };

    let mut curl_cfg = String::new();
    for (k, v) in &headers {
        curl_cfg.push_str(&format!("header = {}\n", quote_cfg(&format!("{k}: {v}"))));
    }
    if let Some(ref proxy) = prov.proxy_url
        && !proxy.trim().is_empty()
    {
        curl_cfg.push_str(&format!("proxy = {}\n", quote_cfg(proxy.trim())));
    }
    let timeout = prov.effective_timeout_secs().min(30).to_string();

    let mut curl_cmd = Command::new("curl");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        curl_cmd.creation_flags(0x0800_0000);
    }
    let mut child = curl_cmd
        .args(["-sS", "--max-time", &timeout, "-K", "-", &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 curl 失败：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(curl_cfg.as_bytes())
            .map_err(|e| format!("写入请求配置失败：{e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "请求失败".to_string()
        } else {
            stderr
        });
    }

    let body: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("响应解析失败: {e}"))?;

    if let Some(err_msg) = body.get("error").and_then(|e| {
        e.get("message")
            .and_then(|m| m.as_str())
            .or_else(|| e.as_str())
    }) {
        return Err(err_msg.to_string());
    }

    let mut models: Vec<String> = Vec::new();
    if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                models.push(id.to_string());
            }
        }
    }
    if models.is_empty()
        && let Some(arr) = body.get("models").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                models.push(name.strip_prefix("models/").unwrap_or(name).to_string());
            }
        }
    }

    models.sort();
    models.dedup();
    Ok(models)
}

fn default_ai_settings() -> AiSettings {
    let cli_agents = discover_installed_cli_agents();
    AiSettings::new(Vec::new(), cli_agents)
}

fn extract_full_l7_text(pkt: &DecodedPacket, max_chars: usize) -> Option<String> {
    let l7 = pkt.layers.iter().find(|l| l.level == LayerLevel::L7)?;
    let start = l7.byte_range.start;
    let end = l7.byte_range.end.min(pkt.raw_bytes.len());
    if start >= end {
        return None;
    }
    let slice = &pkt.raw_bytes[start..end];
    let mut out = String::with_capacity(slice.len().min(max_chars + 16));
    let mut count = 0usize;
    let mut truncated = false;

    let is_clean_utf8 = std::str::from_utf8(slice).is_ok_and(|s| {
        let total = s.chars().count().max(1);
        let ctrl = s
            .chars()
            .filter(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
            .count();
        ctrl * 10 <= total
    });

    if is_clean_utf8 {
        if let Ok(s) = std::str::from_utf8(slice) {
            for ch in s.chars() {
                if count >= max_chars {
                    truncated = true;
                    break;
                }
                if ch == '\r' || ch == '\n' || ch == '\t' || !ch.is_control() {
                    out.push(ch);
                } else {
                    out.push('.');
                }
                count += 1;
            }
        }
    } else {
        for &b in slice {
            if count >= max_chars {
                truncated = true;
                break;
            }
            if matches!(b, b'\r' | b'\n' | b'\t' | 0x20..=0x7e) {
                out.push(b as char);
            } else {
                out.push('.');
            }
            count += 1;
        }
    }
    if out.trim().is_empty() {
        return None;
    }
    if truncated {
        out.push_str(&format!(
            "\n… (已截断显示前 {max_chars} 字符 / 共 {} B)",
            slice.len()
        ));
    }
    Some(out)
}

fn clip_string_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str("\n… (已截断显示)");
    out
}

fn ai_markdown_style(dark: bool) -> TextViewStyle {
    let mut table_style = StyleRefinement::default();
    table_style.overflow.x = Some(Overflow::Scroll);

    let mut code_block_style = StyleRefinement::default().p(tokens::SPACE_2);
    code_block_style.overflow.x = Some(Overflow::Scroll);

    let mut style = TextViewStyle::default()
        .paragraph_gap(rems(0.55))
        .heading_font_size(|level, _base| match level {
            1 => tokens::FONT_TITLE,
            2 => tokens::FONT_SUBHEAD,
            3 => tokens::FONT_BODY,
            _ => tokens::FONT_COMPACT,
        })
        .code_block(code_block_style)
        .table(table_style);
    style.highlight_theme = if dark {
        HighlightTheme::default_dark()
    } else {
        HighlightTheme::default_light()
    };
    style.is_dark = dark;
    style
}

fn ai_thinking_markdown_style(dark: bool) -> TextViewStyle {
    let mut style = ai_markdown_style(dark).paragraph_gap(rems(0.4));
    style.heading_font_size = Some(Arc::new(|_, _| tokens::FONT_COMPACT));
    style
}

/// Converts Markdown reply text into clean human-readable plain text for one-click copying
/// without raw `###`, `**`, `---`, or code-fence clutter while keeping structure & commands intact.
fn markdown_to_plain_text(md: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_code_block = false;
    let mut prev_blank = false;

    for raw_line in md.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code_block = !in_code_block;
            continue;
        }
        if in_code_block {
            out_lines.push(raw_line.to_string());
            prev_blank = false;
            continue;
        }
        // Skip pure horizontal rules (`---`, `***`, `___`)
        if trimmed.len() >= 3
            && (trimmed.chars().all(|c| c == '-' || c == ' ')
                || trimmed.chars().all(|c| c == '*' || c == ' ')
                || trimmed.chars().all(|c| c == '_' || c == ' '))
        {
            continue;
        }
        // Skip Markdown table separator rows (`| --- | :---: |`)
        if trimmed.starts_with('|')
            && trimmed
                .chars()
                .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
        {
            continue;
        }
        if trimmed.is_empty() {
            if !prev_blank && !out_lines.is_empty() {
                out_lines.push(String::new());
                prev_blank = true;
            }
            continue;
        }

        // Convert table rows `| A | B |` into clean `A | B`
        let line = if trimmed.starts_with('|') && trimmed.ends_with('|') {
            trimmed
                .trim_matches('|')
                .split('|')
                .map(|cell| strip_inline_markdown(cell.trim()))
                .collect::<Vec<_>>()
                .join("  |  ")
        } else {
            let without_quote = trimmed.strip_prefix("> ").unwrap_or(trimmed);
            // Strip ATX heading hashes (`### Title` -> `Title`)
            let without_heading = if without_quote.starts_with('#') {
                let hashes = without_quote.bytes().take_while(|&b| b == b'#').count();
                if hashes <= 6 && without_quote.as_bytes().get(hashes) == Some(&b' ') {
                    without_quote[hashes + 1..].trim_start()
                } else {
                    without_quote
                }
            } else {
                without_quote
            };
            // Preserve leading indentation for nested lists while normalizing `- ` / `* ` bullets
            let indent_len = raw_line.len() - raw_line.trim_start().len();
            let indent = &raw_line[..indent_len];
            let cleaned = strip_inline_markdown(without_heading);
            if indent_len > 0 && !trimmed.starts_with('#') && !trimmed.starts_with('>') {
                format!("{indent}{cleaned}")
            } else {
                cleaned
            }
        };

        out_lines.push(line);
        prev_blank = false;
    }

    while out_lines.last().is_some_and(|l| l.is_empty()) {
        out_lines.pop();
    }
    out_lines.join("\n")
}

fn strip_inline_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut i = 0;

    while i < n {
        // Inline link `[label](url)` or image `![alt](url)`
        if (chars[i] == '[' || (chars[i] == '!' && i + 1 < n && chars[i + 1] == '['))
            && let Some((label, url, next_i)) = parse_md_link(&chars, i)
        {
            out.push_str(&strip_inline_markdown(&label));
            if !url.is_empty() && url != label {
                out.push_str(" (");
                out.push_str(&url);
                out.push(')');
            }
            i = next_i;
            continue;
        }
        // Bold/strikethrough delimiters `**`, `__`, `~~`
        if i + 1 < n
            && ((chars[i] == '*' && chars[i + 1] == '*')
                || (chars[i] == '_' && chars[i + 1] == '_')
                || (chars[i] == '~' && chars[i + 1] == '~'))
        {
            i += 2;
            continue;
        }
        // Inline code backtick
        if chars[i] == '`' {
            i += 1;
            continue;
        }
        // Unescape `\*`, `\_`, `` \` ``
        if chars[i] == '\\'
            && i + 1 < n
            && matches!(chars[i + 1], '*' | '_' | '`' | '[' | ']' | '#' | '~')
        {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn parse_md_link(chars: &[char], start: usize) -> Option<(String, String, usize)> {
    let open_bracket = if chars[start] == '!' {
        start + 1
    } else {
        start
    };
    if chars.get(open_bracket) != Some(&'[') {
        return None;
    }
    let mut j = open_bracket + 1;
    while j < chars.len() && chars[j] != ']' {
        j += 1;
    }
    if j >= chars.len() || chars.get(j + 1) != Some(&'(') {
        return None;
    }
    let mut k = j + 2;
    while k < chars.len() && chars[k] != ')' {
        k += 1;
    }
    if k >= chars.len() {
        return None;
    }
    let label: String = chars[open_bracket + 1..j].iter().collect();
    let url: String = chars[j + 2..k].iter().collect();
    Some((label, url, k + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_unique_flow_id_mentions_from_ai_prompt() {
        assert_eq!(
            extract_mentioned_flow_ids("请对比 #12 和 #3 的延迟，#12 为何重传？忽略 #abc #0"),
            vec![FlowId(12), FlowId(3)]
        );
        assert!(extract_mentioned_flow_ids("普通提问没有流ID").is_empty());
    }

    #[test]
    fn markdown_to_plain_text_strips_markup_cleanly() {
        let md = "### 1. 根因分析\n\n连接在 **`120.226.165.140:443`** 收到 [TCP RST](https://rfc.org) 复位。\n---\n| 阶段 | 耗时 |\n| --- | --- |\n| DNS | `12ms` |\n```sh\ntcpdump -i en0 port 443\n```\n";
        let plain = markdown_to_plain_text(md);
        assert!(!plain.contains("###"));
        assert!(!plain.contains("**"));
        assert!(!plain.contains("```"));
        assert!(!plain.contains("---"));
        assert!(plain.contains("1. 根因分析"));
        assert!(plain.contains("120.226.165.140:443"));
        assert!(plain.contains("DNS  |  12ms"));
        assert!(plain.contains("tcpdump -i en0 port 443"));
    }
}
