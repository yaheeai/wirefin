mod app;
mod display_filter;
mod expert_info;
mod i18n;
mod settings;
mod sslkeylog;
mod stats;
mod tcp_trend;
mod tls_decrypt;
mod ui_tokens;
mod view_model;

use app::WirefinApp;
use gpui_kit::component::{Theme, TitleBar};
use gpui_kit::prelude::*;
use gpui_kit::{App, Bounds, Focusable as _, WindowBounds, px, size};
use settings::AppSettings;

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx: &mut App| {
            gpui_kit::init(cx);
            let initial_settings = AppSettings::load();
            i18n::set_current_lang(initial_settings.language.resolve());
            let initial_mode = initial_settings.theme.resolve(cx.window_appearance());
            Theme::change(initial_mode, None, cx);
            app::bind_keys(cx);

            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(1440.), px(900.)),
                cx,
            )));
            options.window_min_size = Some(size(px(1040.), px(640.)));
            if let Some(titlebar) = options.titlebar.as_mut() {
                titlebar.title = Some("Wirefin".into());
            }

            gpui_kit::open_window(options, cx, move |window, cx| {
                let view = cx.new(|cx| WirefinApp::new(initial_settings.clone(), window, cx));
                view.read(cx).focus_handle(cx).focus(window, cx);
                view
            })
            .detach_and_log_err(cx);

            cx.activate(true);
        });
}
