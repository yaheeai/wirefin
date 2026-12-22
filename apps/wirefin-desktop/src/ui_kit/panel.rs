use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{Div, FontWeight, SharedString, div};

use crate::ui_tokens::{UiPalette, tokens};

/// Standardized `32px` pane header shared across FLOWS, TIMEFLOW, Packet, and AI panels.
pub fn pane_header(
    title: impl Into<SharedString>,
    meta: impl Into<SharedString>,
    pal: UiPalette,
) -> Div {
    h_flex()
        .h(tokens::PANE_HEADER_H)
        .px(tokens::SPACE_3)
        .justify_between()
        .items_center()
        .border_b_1()
        .border_color(pal.border)
        .child(
            div()
                .text_size(tokens::FONT_COMPACT)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pal.fg)
                .child(title.into()),
        )
        .child(
            div()
                .text_size(tokens::FONT_CAPTION)
                .text_color(pal.muted)
                .child(meta.into()),
        )
}

/// Standardized content card (`RADIUS_LG` 8px, `SPACE_3` 12px padding, `border_default`).
#[allow(dead_code)]
pub fn section_card(pal: UiPalette) -> Div {
    v_flex()
        .w_full()
        .p(tokens::SPACE_3)
        .gap(tokens::SPACE_2)
        .rounded(tokens::RADIUS_LG)
        .border_1()
        .border_color(pal.border)
        .bg(pal.surface)
}
