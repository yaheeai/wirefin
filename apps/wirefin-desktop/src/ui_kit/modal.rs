use gpui_kit::assets::IconName;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, FontWeight, MouseButton, Pixels, SharedString, Stateful, div};

use crate::ui_kit::icon::wf_icon;
use crate::ui_tokens::{UiPalette, modal_backdrop, tokens};

/// Standardized 4-tier modal sizing ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalTier {
    Compact,
    Standard,
    Settings,
    Wide,
}

impl ModalTier {
    pub fn dimensions(self) -> (Pixels, Pixels) {
        match self {
            Self::Compact => (tokens::MODAL_COMPACT_W, tokens::MODAL_COMPACT_H),
            Self::Standard => (tokens::MODAL_STANDARD_W, tokens::MODAL_STANDARD_H),
            Self::Settings => (tokens::MODAL_SETTINGS_W, tokens::MODAL_SETTINGS_H),
            Self::Wide => (tokens::MODAL_WIDE_W, tokens::MODAL_WIDE_H),
        }
    }
}

/// Full-window dimming modal overlay with mandatory `.occlude()` and safe `24px` outer padding.
pub fn modal_overlay(id: impl Into<ElementId>, dark: bool) -> Stateful<Div> {
    div()
        .id(id)
        .absolute()
        .inset_0()
        .occlude()
        .flex()
        .items_center()
        .justify_center()
        .p(tokens::SPACE_6)
        .bg(modal_backdrop(dark))
}

/// Standardized modal sheet card with `RADIUS_MODAL` (12px), `overflow_hidden()`,
/// responsive viewport clamping (`max_w_full` / `max_h_full`), `shadow_lg`, and click isolation.
pub fn modal_card(id: impl Into<ElementId>, tier: ModalTier, pal: UiPalette) -> Stateful<Div> {
    let (w, h) = tier.dimensions();
    v_flex()
        .id(id)
        .occlude()
        .w(w)
        .h(h)
        .max_w_full()
        .max_h_full()
        .rounded(tokens::RADIUS_MODAL)
        .border_1()
        .border_color(pal.border_strong)
        .bg(pal.workspace)
        .shadow_lg()
        .overflow_hidden()
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
}

/// Auto-height sheet card for compact forms (e.g. TLS keylog import) using `MODAL_COMPACT_W`.
pub fn modal_card_auto(id: impl Into<ElementId>, tier: ModalTier, pal: UiPalette) -> Stateful<Div> {
    let (w, h) = tier.dimensions();
    v_flex()
        .id(id)
        .occlude()
        .w(w)
        .max_w_full()
        .max_h(h)
        .rounded(tokens::RADIUS_MODAL)
        .border_1()
        .border_color(pal.border_strong)
        .bg(pal.workspace)
        .shadow_lg()
        .overflow_hidden()
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
}

/// Standardized `48px` modal header bar (`FONT_TITLE` 16px Semibold, `bg_shell`, bottom border).
///
/// GPUI's `overflow_hidden()` clips to a rectangular mask rather than the parent's
/// corner radii, so full-bleed tinted children must explicitly apply
/// `RADIUS_MODAL_INNER` (`RADIUS_MODAL - 1px` border) to keep outer corners smooth.
pub fn modal_header_bar(pal: UiPalette) -> Div {
    h_flex()
        .h(tokens::MODAL_HEADER_H)
        .px(tokens::SPACE_4)
        .flex_shrink_0()
        .justify_between()
        .items_center()
        .gap(tokens::SPACE_3)
        .rounded_t(tokens::RADIUS_MODAL_INNER)
        .border_b_1()
        .border_color(pal.border)
        .bg(pal.shell)
}

/// Standardized `16px Semibold` modal title text element.
pub fn modal_title(title: impl Into<SharedString>, pal: UiPalette) -> Div {
    div()
        .text_size(tokens::FONT_TITLE)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(pal.fg)
        .truncate()
        .child(title.into())
}

/// Standardized `28×28` modal close button with Lucide `IconName::Close` (`14px`).
pub fn modal_close_btn(id: impl Into<ElementId>, pal: UiPalette) -> Stateful<Div> {
    div()
        .id(id)
        .w(tokens::CLOSE_BTN_SIZE)
        .h(tokens::CLOSE_BTN_SIZE)
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded(tokens::RADIUS_MD)
        .cursor_pointer()
        .text_color(pal.muted)
        .hover(move |s| s.bg(pal.surface_hover).text_color(pal.fg))
        .child(wf_icon(IconName::Close, tokens::ICON_SM))
}

/// Standardized `52px` modal footer bar (macOS order: secondary/cancel left, primary CTA right).
#[allow(dead_code)]
pub fn modal_footer_bar(pal: UiPalette) -> Div {
    h_flex()
        .h(tokens::MODAL_FOOTER_H)
        .px(tokens::SPACE_4)
        .flex_shrink_0()
        .justify_between()
        .items_center()
        .gap(tokens::SPACE_2)
        .rounded_b(tokens::RADIUS_MODAL_INNER)
        .border_t_1()
        .border_color(pal.border)
        .bg(pal.shell)
}
