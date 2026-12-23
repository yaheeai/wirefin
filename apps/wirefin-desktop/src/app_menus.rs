//! Cross-platform application menu architecture.
//!
//! - On **macOS**, installs the native Apple top menu bar via `cx.set_menus(...)`
//!   (`Wirefin / File / Capture / View / Tools / Help`), keeping the window
//!   TitleBar clean and native.
//! - On **Windows / Linux**, populates `gpui_kit::component::GlobalState` with the
//!   exact same menu model (`File / Capture / View / Tools / Help`) so the
//!   in-window `AppMenuBar` renders anchored, keyboard-navigable menus with zero
//!   hardcoded pixel offsets.

#[cfg(target_os = "macos")]
use gpui_kit::SystemMenuType;
use gpui_kit::component::GlobalState;
use gpui_kit::{App, KeyBinding, Menu, MenuItem, actions};

use crate::i18n::{self, UiLang};

actions!(
    wirefin,
    [
        QuitApp,
        OpenCaptureFile,
        CloseCapture,
        ExportCurrentFlow,
        ExportFilteredFlows,
        ToggleLiveCapture,
        OpenInterfacePicker,
        ToggleTheme,
        ToggleAi,
        ToggleAiFloating,
        ResetLayout,
        TogglePinSelected,
        ToggleAllStages,
        CycleTimeMode,
        OpenFollowStream,
        OpenExpertInfo,
        OpenStats,
        OpenTcpTrend,
        OpenTlsKeylog,
        OpenMcpSettings,
        OpenSettings,
        OpenShortcuts,
        OpenCheckUpdate,
        OpenAbout,
        CloseOverlay,
        FocusSearch
    ]
);

/// Root keyboard context for Wirefin window actions.
pub const ROOT_CONTEXT: &str = "Wirefin";
/// Single-key shortcuts are suppressed while any text `Input` has focus.
pub const SHORTCUT_CONTEXT: &str = "Wirefin && !Input";

/// Registers all global & menu key bindings. Must be called BEFORE `sync_app_menus`
/// so macOS native menu items display their exact right-aligned key equivalents.
///
/// Important: GPUI's macOS `create_menu_item` attaches the *earliest* matching
/// keybinding to `NSMenuItem.keyEquivalent`. Every action that appears in the
/// application menu bar MUST therefore have a `cmd-` / `ctrl-` modified binding
/// registered *before* any unmodified single-key accelerator (`t`, `a`, `/`),
/// otherwise AppKit would hijack bare letter typing inside text inputs.
pub fn bind_app_keys(cx: &mut App) {
    cx.bind_keys([
        // 1. Platform-standard command chords FIRST (displayed in macOS native menu bar)
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-q", QuitApp, None),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-q", QuitApp, None),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-,", OpenSettings, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-,", OpenSettings, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-o", OpenCaptureFile, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-o", OpenCaptureFile, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-e", ExportCurrentFlow, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-e", ExportCurrentFlow, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-alt-e", ExportFilteredFlows, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-alt-e", ExportFilteredFlows, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-w", CloseCapture, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-w", CloseCapture, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-r", ToggleLiveCapture, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-r", ToggleLiveCapture, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-i", OpenInterfacePicker, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-i", OpenInterfacePicker, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-a", ToggleAi, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-a", ToggleAi, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-alt-a", ToggleAiFloating, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-alt-a", ToggleAiFloating, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-0", ResetLayout, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-0", ResetLayout, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-t", ToggleTheme, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-t", ToggleTheme, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-s", ToggleAllStages, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-s", ToggleAllStages, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-d", CycleTimeMode, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-d", CycleTimeMode, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-f", FocusSearch, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-f", FocusSearch, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-f", OpenFollowStream, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-f", OpenFollowStream, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-x", OpenExpertInfo, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-x", OpenExpertInfo, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-g", OpenStats, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-g", OpenStats, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-l", OpenTcpTrend, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-l", OpenTcpTrend, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-k", OpenTlsKeylog, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-k", OpenTlsKeylog, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-shift-m", OpenMcpSettings, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-shift-m", OpenMcpSettings, Some(ROOT_CONTEXT)),
        #[cfg(target_os = "macos")]
        KeyBinding::new("cmd-/", OpenShortcuts, Some(ROOT_CONTEXT)),
        #[cfg(not(target_os = "macos"))]
        KeyBinding::new("ctrl-/", OpenShortcuts, Some(ROOT_CONTEXT)),
        // Escape closes open popovers/modals even while an input box has focus
        KeyBinding::new("escape", CloseOverlay, Some(ROOT_CONTEXT)),
        // 2. Single-key workspace accelerators AFTER menu chords (suppressed inside text inputs)
        KeyBinding::new("t", ToggleTheme, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("a", ToggleAi, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("p", TogglePinSelected, Some(SHORTCUT_CONTEXT)),
        KeyBinding::new("/", FocusSearch, Some(SHORTCUT_CONTEXT)),
    ]);
}

/// Snapshot of runtime flags that affect menu item labels, checkmarks, or enabled states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppMenuState {
    pub lang: UiLang,
    pub capture_running: bool,
    pub has_flows: bool,
    pub has_filtered_flows: bool,
    pub has_selected_flow: bool,
    pub has_sslkeylog: bool,
    pub ai_open: bool,
    pub ai_floating: bool,
}

impl AppMenuState {
    pub fn initial(lang: UiLang) -> Self {
        Self {
            lang,
            capture_running: false,
            has_flows: false,
            has_filtered_flows: false,
            has_selected_flow: false,
            has_sslkeylog: false,
            ai_open: false,
            ai_floating: false,
        }
    }

    pub fn workspace_active(self) -> bool {
        self.has_flows || self.capture_running
    }
}

fn build_shared_menus(state: AppMenuState, include_non_mac_app_items: bool) -> Vec<Menu> {
    let t = |key: &'static str| i18n::t(state.lang, key);

    let mut file_items = vec![
        MenuItem::action(t("menu.file.open_pcap"), OpenCaptureFile),
        MenuItem::separator(),
        MenuItem::action(t("menu.file.export_flow"), ExportCurrentFlow)
            .disabled(!state.has_selected_flow),
        MenuItem::action(t("menu.file.export_filtered"), ExportFilteredFlows)
            .disabled(!state.has_filtered_flows),
    ];

    if include_non_mac_app_items {
        file_items.push(MenuItem::separator());
        file_items.push(MenuItem::action(t("menu.app.settings"), OpenSettings));
        file_items.push(MenuItem::separator());
        file_items.push(MenuItem::action(t("menu.app.quit"), QuitApp));
    }

    let file_menu = Menu::new(t("menu.file")).items(file_items);

    let capture_menu = Menu::new(t("menu.capture")).items([
        MenuItem::action(
            if state.capture_running {
                t("menu.file.stop_capture")
            } else {
                t("menu.file.start_capture")
            },
            ToggleLiveCapture,
        ),
        MenuItem::action(t("menu.file.interfaces"), OpenInterfacePicker),
        MenuItem::separator(),
        MenuItem::action(t("menu.capture.clear"), CloseCapture).disabled(!state.workspace_active()),
    ]);

    let view_menu = Menu::new(t("menu.view")).items([
        MenuItem::action(t("menu.view.ai_sidebar"), ToggleAi)
            .checked(state.ai_open)
            .disabled(!state.workspace_active()),
        MenuItem::action(t("menu.view.ai_floating"), ToggleAiFloating)
            .checked(state.ai_floating)
            .disabled(!state.workspace_active()),
        MenuItem::action(t("menu.view.reset_layout"), ResetLayout)
            .disabled(!state.workspace_active()),
        MenuItem::separator(),
        MenuItem::action(t("menu.view.toggle_theme"), ToggleTheme),
        MenuItem::separator(),
        MenuItem::action(t("menu.view.toggle_stages"), ToggleAllStages)
            .disabled(!state.has_selected_flow),
        MenuItem::action(t("menu.view.cycle_time"), CycleTimeMode).disabled(!state.has_flows),
        MenuItem::action(t("menu.view.focus_filter"), FocusSearch)
            .disabled(!state.workspace_active()),
    ]);

    let tools_menu = Menu::new(t("menu.tools")).items([
        MenuItem::action(t("menu.tools.follow_stream"), OpenFollowStream)
            .disabled(!state.has_selected_flow),
        MenuItem::action(t("menu.tools.expert_info"), OpenExpertInfo).disabled(!state.has_flows),
        MenuItem::action(t("menu.tools.stats"), OpenStats).disabled(!state.has_flows),
        MenuItem::action(t("menu.tools.tcp_trend"), OpenTcpTrend)
            .disabled(!state.has_selected_flow),
        MenuItem::separator(),
        MenuItem::action(
            if state.has_sslkeylog {
                t("menu.tools.tls_key_loaded")
            } else {
                t("menu.tools.tls_key")
            },
            OpenTlsKeylog,
        )
        .checked(state.has_sslkeylog),
        MenuItem::action(t("menu.tools.mcp"), OpenMcpSettings),
    ]);

    let help_menu = Menu::new(t("menu.help")).items([
        MenuItem::action(t("menu.help.shortcuts"), OpenShortcuts),
        MenuItem::action(t("menu.help.check_update"), OpenCheckUpdate),
        MenuItem::separator(),
        MenuItem::action(t("menu.help.about"), OpenAbout),
    ]);

    vec![file_menu, capture_menu, view_menu, tools_menu, help_menu]
}

/// Installs or refreshes both the macOS native top menu bar and the cross-platform
/// `GlobalState` menu registry (used by `AppMenuBar` on Windows & Linux).
pub fn sync_app_menus(state: AppMenuState, cx: &mut App) {
    // 1. Cross-platform in-window menu bar model (File / Capture / View / Tools / Help)
    let window_menus = build_shared_menus(state, true);
    GlobalState::global_mut(cx).set_app_menus(window_menus.into_iter().map(Menu::owned).collect());

    // 2. macOS Apple native top menu bar (starts with the Wirefin Application Menu)
    #[cfg(target_os = "macos")]
    {
        let t = |key: &'static str| i18n::t(state.lang, key);
        let app_menu = Menu::new("Wirefin").items([
            MenuItem::action(t("menu.app.about"), OpenAbout),
            MenuItem::action(t("menu.help.check_update"), OpenCheckUpdate),
            MenuItem::separator(),
            MenuItem::action(t("menu.app.settings"), OpenSettings),
            MenuItem::separator(),
            MenuItem::os_submenu(t("menu.app.services"), SystemMenuType::Services),
            MenuItem::separator(),
            MenuItem::action(t("menu.app.quit"), QuitApp),
        ]);
        let mut native_menus = vec![app_menu];
        native_menus.extend(build_shared_menus(state, false));
        cx.set_menus(native_menus);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let native_menus = build_shared_menus(state, true);
        cx.set_menus(native_menus);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_menus_cover_five_top_level_groups() {
        let menus = build_shared_menus(AppMenuState::initial(UiLang::EnUs), true);
        let names: Vec<&str> = menus.iter().map(|m| m.name.as_ref()).collect();
        assert_eq!(names, vec!["File", "Capture", "View", "Tools", "Help"]);
    }

    #[test]
    fn shared_menus_localize_to_chinese() {
        let menus = build_shared_menus(AppMenuState::initial(UiLang::ZhCn), false);
        let names: Vec<&str> = menus.iter().map(|m| m.name.as_ref()).collect();
        assert_eq!(names, vec!["文件", "捕获", "视图", "工具", "帮助"]);
    }

    #[test]
    fn flow_dependent_menu_items_are_disabled_when_empty() {
        let menus = build_shared_menus(AppMenuState::initial(UiLang::EnUs), false);
        // File menu: Open is enabled; both export actions are disabled
        let file = &menus[0];
        let mut enabled_flags = Vec::new();
        for item in &file.items {
            if let MenuItem::Action { name, disabled, .. } = item {
                enabled_flags.push((name.as_ref(), *disabled));
            }
        }
        assert_eq!(
            enabled_flags,
            vec![
                ("Open…", false),
                ("Export Current Flow (.pcapng)…", true),
                ("Export Filtered Flows (.pcapng)…", true),
            ]
        );
    }
}
