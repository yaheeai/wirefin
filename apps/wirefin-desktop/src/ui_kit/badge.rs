use gpui_kit::component::h_flex;
use gpui_kit::prelude::*;
use gpui_kit::{Div, FontWeight, Hsla, SharedString, div, px};

use crate::ui_tokens::{UiPalette, tokens};

/// Standard 6×6px circular status dot.
pub fn status_dot(color: Hsla) -> Div {
    div().size(px(6.)).flex_shrink_0().rounded_full().bg(color)
}

/// Compact semantic badge (`FONT_MICRO` 10px, `RADIUS_SM` 4px).
#[allow(dead_code)]
pub fn pill_badge(label: impl Into<SharedString>, fg: Hsla, bg: Hsla, border: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .px(tokens::SPACE_1_5)
        .py(tokens::SPACE_0_5)
        .rounded(tokens::RADIUS_SM)
        .border_1()
        .border_color(border)
        .bg(bg)
        .text_size(tokens::FONT_MICRO)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(fg)
        .child(label.into())
}

/// Keyboard shortcut cap (`FONT_MICRO` 10px Mono, `RADIUS_XS` 3px).
pub fn kbd_cap(key: impl Into<SharedString>, mono: SharedString, pal: UiPalette) -> Div {
    h_flex()
        .px(tokens::SPACE_1_5)
        .py(px(1.))
        .rounded(tokens::RADIUS_XS)
        .border_1()
        .border_color(pal.border)
        .bg(pal.workspace)
        .font_family(mono)
        .text_size(tokens::FONT_MICRO)
        .text_color(pal.muted)
        .child(key.into())
}
