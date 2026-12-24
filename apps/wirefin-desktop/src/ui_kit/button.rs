use gpui_kit::assets::IconName;
use gpui_kit::component::h_flex;
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, FontWeight, Hsla, MouseButton, SharedString, Stateful, div};

use crate::ui_kit::icon::wf_icon;
use crate::ui_tokens::{UiPalette, tokens};

/// Standard square `26×26` toolbar icon button (`RADIUS_MD`, `ICON_SM` 14px).
/// Uses `.occlude()` + `prevent_default` on left mouse down so clicks inside `TitleBar`'s
/// `WindowControlArea::Drag` region are never swallowed as `HTCAPTION` on Windows.
pub fn toolbar_icon_btn(
    id: impl Into<ElementId>,
    icon: IconName,
    active: bool,
    pal: UiPalette,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(tokens::ICON_BTN_SM)
        .h(tokens::ICON_BTN_SM)
        .flex()
        .items_center()
        .justify_center()
        .rounded(tokens::RADIUS_MD)
        .cursor_pointer()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, window, cx| {
            window.prevent_default();
            cx.stop_propagation();
        })
        .text_color(if active { pal.fg } else { pal.muted })
        .when(active, |el| el.bg(pal.surface_hover))
        .hover(move |s| s.bg(pal.surface_hover).text_color(pal.fg))
        .child(wf_icon(icon, tokens::ICON_SM))
}

/// Standard `26px`-tall toolbar pill button with icon + label (`RADIUS_MD`, `FONT_COMPACT`).
/// Uses `.occlude()` + `prevent_default` on left mouse down so clicks inside `TitleBar`'s
/// `WindowControlArea::Drag` region are never swallowed as `HTCAPTION` on Windows.
pub fn toolbar_pill_btn(
    id: impl Into<ElementId>,
    icon: IconName,
    label: impl Into<SharedString>,
    active: bool,
    accent_fg: Hsla,
    accent_bg: Hsla,
    accent_bd: Hsla,
    pal: UiPalette,
) -> Stateful<Div> {
    h_flex()
        .id(id)
        .h(tokens::CONTROL_H_SM)
        .px(tokens::SPACE_2)
        .gap(tokens::SPACE_1)
        .items_center()
        .rounded(tokens::RADIUS_MD)
        .border_1()
        .border_color(if active { accent_bd } else { pal.border })
        .bg(if active { accent_bg } else { pal.surface })
        .cursor_pointer()
        .occlude()
        .on_mouse_down(MouseButton::Left, |_, window, cx| {
            window.prevent_default();
            cx.stop_propagation();
        })
        .text_size(tokens::FONT_COMPACT)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(accent_fg)
        .hover(move |s| s.bg(accent_bg).border_color(accent_bd))
        .child(wf_icon(icon, tokens::ICON_SM))
        .child(label.into())
}

/// Concentric segmented control outer track (`RADIUS_LG` 8px + `SPACE_0_5` 2px padding).
pub fn segmented_track(pal: UiPalette) -> Div {
    h_flex()
        .p(tokens::SPACE_0_5)
        .gap(tokens::SPACE_0_5)
        .items_center()
        .rounded(tokens::RADIUS_LG)
        .border_1()
        .border_color(pal.border)
        .bg(pal.shell)
}

/// Concentric segmented control item (`RADIUS_MD` 6px inside 8px track with 2px inset).
pub fn segmented_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    pal: UiPalette,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(tokens::CONTROL_H_XS)
        .px(tokens::SPACE_2)
        .flex()
        .items_center()
        .rounded(tokens::RADIUS_MD)
        .cursor_pointer()
        .text_size(tokens::FONT_COMPACT)
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .bg(if active { pal.surface } else { pal.transparent })
        .text_color(if active { pal.fg } else { pal.muted })
        .when(active, |el| el.shadow_xs())
        .when(!active, |el| {
            el.hover(move |s| s.bg(pal.surface_hover).text_color(pal.fg))
        })
        .child(label.into())
}
