#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod app;
mod app_menus;
mod brand;
mod display_filter;
mod expert_info;
mod flow_dissect;
mod i18n;
mod layout_tree;
mod settings;
mod sm2_decrypt;
mod sslkeylog;
mod stats;
mod tcp_trend;
mod tls_decrypt;
mod ui_kit;
mod ui_tokens;
mod updater;
mod view_model;

use app::WirefinShell;
use app_menus::{AppMenuState, QuitApp, bind_app_keys, sync_app_menus};
use gpui_kit::component::{Root, TitleBar};
use gpui_kit::prelude::*;
use gpui_kit::{App, Bounds, Focusable as _, WindowBounds, size};
use settings::AppSettings;
use ui_tokens::{apply_wirefin_theme, tokens};

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(|cx: &mut App| {
            gpui_kit::init(cx);
            let initial_settings = AppSettings::load();
            let initial_lang = initial_settings.language.resolve();
            i18n::set_current_lang(initial_lang);
            let initial_mode = initial_settings.theme.resolve(cx.window_appearance());
            apply_wirefin_theme(initial_mode, None, cx);

            bind_app_keys(cx);
            cx.on_action(|_: &QuitApp, cx| {
                cx.quit();
            });
            sync_app_menus(AppMenuState::initial(initial_lang), cx);

            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(tokens::WINDOW_DEFAULT_W, tokens::WINDOW_DEFAULT_H),
                cx,
            )));
            options.window_min_size = Some(size(tokens::WINDOW_MIN_W, tokens::WINDOW_MIN_H));
            if let Some(titlebar) = options.titlebar.as_mut() {
                titlebar.title = Some("Wirefin".into());
            }

            gpui_kit::open_window(options, cx, move |window, cx| {
                let view = cx.new(|cx| WirefinShell::new(initial_settings.clone(), window, cx));
                view.read(cx).focus_handle(cx).focus(window, cx);
                cx.new(|cx| Root::new(view, window, cx))
            })
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}
