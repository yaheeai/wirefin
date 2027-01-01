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
mod history;
mod i18n;
mod layout_tree;
mod live;
use wirefin_capture::routes;
mod settings;
mod sm2_decrypt;
mod ssh_vault;
mod sslkeylog;
mod stats;
mod tcp_trend;
mod tls_decrypt;
mod topology_view;
mod ui_kit;
mod ui_tokens;
mod updater;
mod view_model;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

use app::WirefinShell;
use app_menus::{AppMenuState, QuitApp, bind_app_keys, sync_app_menus};
use gpui_kit::component::TitleBar;
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyWindowHandle, App, AsyncApp, Bounds, Focusable as _, WeakEntity, WindowBounds, size,
};
use settings::AppSettings;
use ui_tokens::{apply_wirefin_theme, tokens};

/// Shared main-thread queue bridging cold-launch CLI arguments (Windows / Linux "Open with"),
/// macOS `application:openURLs:` events (Finder "Open With" / double-click / Dock drop),
/// and the live desktop window.
#[derive(Default)]
struct PendingFileOpens {
    queued: VecDeque<PathBuf>,
    shell: Option<WeakEntity<WirefinShell>>,
    window: Option<AnyWindowHandle>,
    async_app: Option<AsyncApp>,
}

impl PendingFileOpens {
    fn from_cli_args(args: impl IntoIterator<Item = String>) -> Self {
        let queued = args
            .into_iter()
            .filter_map(|raw| parse_open_path_arg(&raw))
            .collect();
        Self {
            queued,
            shell: None,
            window: None,
            async_app: None,
        }
    }

    /// Drains the queue and returns the most recently requested capture file path.
    fn take_latest(&mut self) -> Option<PathBuf> {
        let mut latest = None;
        while let Some(path) = self.queued.pop_front() {
            latest = Some(path);
        }
        latest
    }
}

fn drain_pending_opens_async(pending: &Rc<RefCell<PendingFileOpens>>, cx: &mut AsyncApp) {
    let (next_path, shell, window) = {
        let mut state = pending.borrow_mut();
        if state.shell.is_none() {
            // Window has not finished initializing yet; keep paths queued so
            // `open_window` drains them once `WirefinShell` is mounted.
            return;
        }
        (state.take_latest(), state.shell.clone(), state.window)
    };
    if let (Some(path), Some(shell)) = (next_path, shell) {
        let path_str = path.to_string_lossy().into_owned();
        let _ = shell.update(cx, |shell, cx| {
            shell.open_capture_path(&path_str, cx);
        });
        if let Some(window) = window {
            let _ = window.update(cx, |_, window, cx| {
                window.activate_window();
                cx.activate(true);
            });
        }
    }
}

/// Decodes `%XX` UTF-8 percent-encoded sequences (e.g. macOS `file://` URLs containing
/// spaces or CJK directory names) into a regular string.
fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalizes a CLI file path argument or `file://` URL into a filesystem `PathBuf`.
/// Ignores OS launch flags (such as macOS `-psn_0_...`) and non-file URL schemes.
fn parse_open_path_arg(raw: &str) -> Option<PathBuf> {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed = trimmed[1..trimmed.len() - 1].trim();
    }
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }

    // Handle `file://` URLs (macOS `application:openURLs:`, Linux file managers, etc.).
    let lower_prefix: String = trimmed
        .chars()
        .take(7)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_prefix == "file://" {
        let rest = &trimmed[7..];
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let without_query = without_fragment
            .split('?')
            .next()
            .unwrap_or(without_fragment);

        let path_part = if let Some(after_localhost) = without_query
            .strip_prefix("localhost/")
            .or_else(|| without_query.strip_prefix("LOCALHOST/"))
        {
            format!("/{after_localhost}")
        } else if without_query.starts_with('/') {
            without_query.to_string()
        } else if !without_query.is_empty() {
            // UNC share form: file://server/share/file.pcap -> //server/share/file.pcap
            format!("//{without_query}")
        } else {
            return None;
        };

        let mut decoded = percent_decode_utf8(&path_part);
        // Strip leading slash before Windows drive letters: `/C:/path` -> `C:/path`.
        let b = decoded.as_bytes();
        if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            decoded.remove(0);
        }
        return (!decoded.is_empty()).then(|| PathBuf::from(decoded));
    }

    // Reject non-file URI schemes (`http://`, `https://`, etc.) while preserving
    // Windows drive paths (`C:\...`, `D:/...`).
    if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        if !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return None;
        }
    }

    Some(PathBuf::from(trimmed))
}

fn main() {
    let pending_opens = Rc::new(RefCell::new(PendingFileOpens::from_cli_args(
        std::env::args().skip(1),
    )));

    let app = gpui_kit::application().with_assets(gpui_kit::assets::AllAssets);
    let pending_for_urls = Rc::clone(&pending_opens);
    app.on_open_urls(move |urls| {
        let paths: Vec<PathBuf> = urls
            .iter()
            .filter_map(|raw| parse_open_path_arg(raw))
            .collect();
        if paths.is_empty() {
            return;
        }
        let dispatch = {
            let mut state = pending_for_urls.borrow_mut();
            state.queued.extend(paths);
            state.async_app.clone()
        };
        if let Some(async_app) = dispatch {
            let pending = Rc::clone(&pending_for_urls);
            async_app
                .spawn(async move |cx| {
                    drain_pending_opens_async(&pending, cx);
                })
                .detach();
        }
    });

    app.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        pending_opens.borrow_mut().async_app = Some(cx.to_async());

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

        let pending_for_window = Rc::clone(&pending_opens);
        gpui_kit::open_window(options, cx, move |window, cx| {
            let view = cx.new(|cx| WirefinShell::new(initial_settings.clone(), window, cx));
            view.read(cx).focus_handle(cx).focus(window, cx);

            let initial_path = {
                let mut state = pending_for_window.borrow_mut();
                state.shell = Some(view.downgrade());
                state.window = Some(window.window_handle());
                state.take_latest()
            };
            if let Some(path) = initial_path {
                let path_str = path.to_string_lossy().into_owned();
                view.update(cx, |shell, cx| {
                    shell.open_capture_path(&path_str, cx);
                });
            }

            // `gpui_kit::open_window` already wraps the returned view in `Root::new`.
            view
        })
        .detach_and_log_err(cx);

        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_open_path_handles_macos_file_urls_with_utf8_and_spaces() {
        let parsed = parse_open_path_arg(
            "file:///Users/xiaozhu/Documents/%E5%BC%80%E5%8F%91/my%20cap.pcapng",
        )
        .expect("should parse macOS file URL");
        assert_eq!(
            parsed,
            PathBuf::from("/Users/xiaozhu/Documents/开发/my cap.pcapng")
        );

        let localhost = parse_open_path_arg("file://localhost/tmp/test%201.pcap")
            .expect("should parse localhost file URL");
        assert_eq!(localhost, PathBuf::from("/tmp/test 1.pcap"));
    }

    #[test]
    fn parse_open_path_handles_windows_paths_quotes_and_drive_file_urls() {
        let win_url = parse_open_path_arg("file:///C:/Users/Alice/Desktop/trace%201.pcap")
            .expect("should parse Windows drive file URL");
        assert_eq!(
            win_url,
            PathBuf::from("C:/Users/Alice/Desktop/trace 1.pcap")
        );

        let raw_win = parse_open_path_arg(r#""C:\Users\Alice\Desktop\demo.pcapng""#)
            .expect("should strip quotes from Windows path");
        assert_eq!(
            raw_win,
            PathBuf::from(r"C:\Users\Alice\Desktop\demo.pcapng")
        );

        let unc = parse_open_path_arg("file://fileserver/captures/prod.pcap")
            .expect("should preserve UNC host");
        assert_eq!(unc, PathBuf::from("//fileserver/captures/prod.pcap"));
    }

    #[test]
    fn parse_open_path_ignores_launch_flags_and_web_urls() {
        assert_eq!(parse_open_path_arg(""), None);
        assert_eq!(parse_open_path_arg("   "), None);
        assert_eq!(parse_open_path_arg("-psn_0_123456"), None);
        assert_eq!(parse_open_path_arg("--help"), None);
        assert_eq!(
            parse_open_path_arg("https://github.com/yaheeai/wirefin"),
            None
        );
    }
}
