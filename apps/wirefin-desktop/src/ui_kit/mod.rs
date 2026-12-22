//! Wirefin standardized UI primitives built on `gpui-kit` and `ui_tokens`.
//!
//! All new desktop views, menus, modals, toolbars, and cards MUST compose from
//! these helpers rather than hardcoding raw pixel geometry or colors.

pub mod badge;
pub mod button;
pub mod icon;
pub mod input;
pub mod menu;
pub mod modal;
pub mod panel;

/// Formats a command-key shortcut in platform-native style.
///
/// Pass the canonical macOS form (e.g. `"⌘O"`, `"⇧⌘E"`, `"⌘,"`, `"/"`); on
/// non-macOS targets, Apple modifier glyphs are converted to standard Windows/Linux
/// chord strings (`Ctrl+O`, `Ctrl+Shift+E`, `Ctrl+,`).
#[allow(dead_code)]
pub fn platform_shortcut(mac_chord: &'static str) -> String {
    #[cfg(target_os = "macos")]
    {
        mac_chord.to_string()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut out = String::new();
        for ch in mac_chord.chars() {
            match ch {
                '⌃' => out.push_str("Ctrl+"),
                '⌥' => out.push_str("Alt+"),
                '⇧' => out.push_str("Shift+"),
                '⌘' => out.push_str("Ctrl+"),
                other => out.push(other),
            }
        }
        out
    }
}
