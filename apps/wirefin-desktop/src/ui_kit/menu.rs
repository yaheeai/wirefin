use gpui_kit::assets::IconName;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{Div, ElementId, FontWeight, Pixels, Point, SharedString, Size, Stateful, div, px};

use crate::ui_kit::icon::wf_icon;
use crate::ui_tokens::{UiPalette, tokens};

/// Resolved viewport-safe placement for a floating context/popup menu.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MenuPlacement {
    pub left: Pixels,
    pub top: Option<Pixels>,
    pub bottom: Option<Pixels>,
}

/// Computes a viewport-clamped menu placement anchored to `anchor`.
///
/// Defaults to opening bottom-right of `anchor` with a subtle 2px nudge, flipping
/// leftward or upward whenever the menu would cross `VIEWPORT_MARGIN`.
pub fn compute_context_menu_placement(
    anchor: Point<Pixels>,
    viewport: Size<Pixels>,
    est_width: Pixels,
    est_height: Pixels,
) -> MenuPlacement {
    let margin = tokens::VIEWPORT_MARGIN;
    let nudge = tokens::SPACE_0_5;

    let raw_x = anchor.x + nudge;
    let max_x = (viewport.width - est_width - margin).max(margin);
    let left = if raw_x + est_width + margin > viewport.width {
        (anchor.x - est_width - nudge).clamp(margin, max_x)
    } else {
        raw_x.clamp(margin, max_x)
    };

    let raw_y = anchor.y + nudge;
    let flip_up = raw_y + est_height + margin > viewport.height;
    if flip_up {
        let bottom = (viewport.height - anchor.y + nudge).max(margin);
        MenuPlacement {
            left,
            top: None,
            bottom: Some(bottom),
        }
    } else {
        MenuPlacement {
            left,
            top: Some(raw_y.max(margin)),
            bottom: None,
        }
    }
}

/// Standardized floating menu container (`RADIUS_POPOVER` 10px, `MENU_PADDING` 4px, `shadow_md`).
pub fn menu_panel(pal: UiPalette, min_w: Pixels) -> Div {
    v_flex()
        .min_w(min_w)
        .max_w(tokens::MENU_MAX_W)
        .p(tokens::MENU_PADDING)
        .rounded(tokens::RADIUS_POPOVER)
        .border_1()
        .border_color(pal.border_strong)
        .bg(pal.surface)
        .shadow_md()
}

/// Estimates vertical height of a menu panel from item & separator counts for flip calculations.
pub fn estimate_menu_height(item_count: usize, separator_count: usize) -> Pixels {
    let pad = tokens::MENU_PADDING * 2. + px(4.);
    let items = tokens::MENU_ITEM_H * (item_count as f32);
    let seps = px(9.) * (separator_count as f32);
    pad + items + seps
}

/// Style configuration for a single menu row.
#[derive(Debug, Clone, Copy, Default)]
pub struct MenuItemStyle {
    pub icon: Option<IconName>,
    pub checked: bool,
    pub danger: bool,
    pub disabled: bool,
    pub reserve_icon_gutter: bool,
}

/// Standardized Apple-HIG-inspired menu item row:
/// - Height: `26px` (`MENU_ITEM_H`)
/// - Concentric corner radius: `6px` (`RADIUS_MD` inside `10px` panel with `4px` pad)
/// - Typography: `13px` Regular (`FONT_BODY`)
/// - Hover highlight: Apple system blue background (`pal.primary`) + crisp white foreground (`pal.primary_fg`),
///   including leading icon and trailing shortcut via group hover!
pub fn menu_item_shell(
    id: impl Into<ElementId>,
    group_name: impl Into<SharedString>,
    label: impl Into<SharedString>,
    shortcut: Option<SharedString>,
    mono: SharedString,
    style: MenuItemStyle,
    pal: UiPalette,
) -> Stateful<Div> {
    let group: SharedString = group_name.into();
    let hover_bg = if style.danger { pal.red } else { pal.primary };
    let normal_fg = if style.disabled {
        pal.disabled
    } else if style.danger {
        pal.red
    } else {
        pal.fg
    };

    let show_gutter = style.reserve_icon_gutter || style.icon.is_some() || style.checked;
    let leading_icon = if style.checked {
        Some(IconName::Check)
    } else {
        style.icon
    };

    let mut row = h_flex()
        .id(id)
        .group(group.clone())
        .h(tokens::MENU_ITEM_H)
        .px(tokens::MENU_ITEM_PX)
        .rounded(tokens::RADIUS_MD)
        .items_center()
        .justify_between()
        .gap(tokens::MENU_SHORTCUT_GAP)
        .text_color(normal_fg)
        .when(!style.disabled, |el| {
            el.cursor_pointer()
                .hover(move |s| s.bg(hover_bg).text_color(pal.primary_fg))
        });

    let mut left_group = h_flex().min_w_0().items_center().gap(tokens::SPACE_2);
    if show_gutter {
        let icon_slot = div()
            .w(tokens::MENU_ICON_SLOT_W)
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .when_some(leading_icon, |slot, icon_name| {
                slot.when(style.checked && !style.disabled && !style.danger, |s| {
                    let g = group.clone();
                    s.text_color(pal.primary)
                        .group_hover(g, move |hs| hs.text_color(pal.primary_fg))
                })
                .child(wf_icon(icon_name, tokens::ICON_SM))
            });
        left_group = left_group.child(icon_slot);
    }

    left_group = left_group.child(
        div()
            .min_w_0()
            .truncate()
            .text_size(tokens::FONT_BODY)
            .font_weight(FontWeight::NORMAL)
            .child(label.into()),
    );

    row = row.child(left_group);

    if let Some(kbd) = shortcut {
        let shortcut_hover = pal.primary_fg.opacity(0.88);
        let g = group.clone();
        row = row.child(
            div()
                .flex_shrink_0()
                .font_family(mono)
                .text_size(tokens::FONT_CAPTION)
                .text_color(if style.disabled {
                    pal.disabled
                } else {
                    pal.muted
                })
                .when(!style.disabled, move |el| {
                    el.group_hover(g, move |hs| hs.text_color(shortcut_hover))
                })
                .child(kbd),
        );
    }

    row
}

/// Standardized `1px` menu separator inset `8px` horizontally with `4px` vertical margin.
pub fn menu_separator(pal: UiPalette) -> Div {
    div()
        .h(px(1.))
        .my(tokens::SPACE_1)
        .mx(tokens::SPACE_2)
        .bg(pal.border)
}

/// Optional non-interactive section heading inside long menus (`22px`, `11px Semibold`).
#[allow(dead_code)]
pub fn menu_group_label(label: impl Into<SharedString>, pal: UiPalette) -> Div {
    h_flex()
        .h(tokens::MENU_GROUP_H)
        .px(tokens::MENU_ITEM_PX)
        .items_center()
        .text_size(tokens::FONT_CAPTION)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(pal.muted)
        .child(label.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{point, size};

    #[test]
    fn context_menu_opens_bottom_right_when_space_allows() {
        let pos = compute_context_menu_placement(
            point(px(100.), px(120.)),
            size(px(1200.), px(800.)),
            px(220.),
            px(260.),
        );
        assert_eq!(pos.left, px(102.));
        assert_eq!(pos.top, Some(px(122.)));
        assert_eq!(pos.bottom, None);
    }

    #[test]
    fn context_menu_flips_up_near_bottom_edge() {
        let pos = compute_context_menu_placement(
            point(px(100.), px(700.)),
            size(px(1200.), px(800.)),
            px(220.),
            px(260.),
        );
        assert_eq!(pos.top, None);
        assert!(pos.bottom.is_some());
        assert!(pos.bottom.unwrap() >= tokens::VIEWPORT_MARGIN);
    }

    #[test]
    fn context_menu_flips_left_near_right_edge() {
        let pos = compute_context_menu_placement(
            point(px(1150.), px(120.)),
            size(px(1200.), px(800.)),
            px(220.),
            px(260.),
        );
        assert!(pos.left + px(220.) + tokens::VIEWPORT_MARGIN <= px(1200.));
        assert!(pos.left >= tokens::VIEWPORT_MARGIN);
    }
}
