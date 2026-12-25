use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::{App, Hsla, Pixels, Window, hsla, px};
use wirefin_core::{AppProto, LayerLevel};

/// Apple macOS HIG + pro developer tool design tokens for Wirefin Desktop.
///
/// Single source of truth for typography, 4px spacing grid, concentric corner
/// radii, icon sizes, control heights, menu geometry, window chrome, and modal
/// tiers. See `docs/UI_DESIGN_SPEC.md`.
#[allow(dead_code)]
pub mod tokens {
    use super::{Pixels, px};

    // 1. Typography scale (strict integer pt values)
    pub const FONT_MICRO: Pixels = px(10.);
    pub const FONT_CAPTION: Pixels = px(11.);
    pub const FONT_COMPACT: Pixels = px(12.);
    pub const FONT_BODY: Pixels = px(13.);
    pub const FONT_SUBHEAD: Pixels = px(14.);
    pub const FONT_TITLE: Pixels = px(16.);
    pub const FONT_PAGE_TITLE: Pixels = px(20.);

    // 2. Spacing scale (4px baseline grid)
    pub const SPACE_0_5: Pixels = px(2.);
    pub const SPACE_1: Pixels = px(4.);
    pub const SPACE_1_5: Pixels = px(6.);
    pub const SPACE_2: Pixels = px(8.);
    pub const SPACE_3: Pixels = px(12.);
    pub const SPACE_4: Pixels = px(16.);
    pub const SPACE_5: Pixels = px(20.);
    pub const SPACE_6: Pixels = px(24.);

    // 3. Corner radii (concentric: R_inner = max(R_outer - P, 3px))
    pub const RADIUS_NONE: Pixels = px(0.);
    pub const RADIUS_XS: Pixels = px(3.);
    pub const RADIUS_SM: Pixels = px(4.);
    pub const RADIUS_MD: Pixels = px(6.);
    pub const RADIUS_LG: Pixels = px(8.);
    pub const RADIUS_POPOVER: Pixels = px(10.);
    pub const RADIUS_MODAL_INNER: Pixels = px(11.);
    pub const RADIUS_MODAL: Pixels = px(12.);

    // Legacy semantic aliases mapped to the strict concentric tokens
    pub const RADIUS_BADGE: Pixels = RADIUS_SM;
    pub const RADIUS_CONTROL: Pixels = RADIUS_MD;
    pub const RADIUS_CARD: Pixels = RADIUS_LG;

    // 4. Vector icon sizes (Lucide SVG via gpui-kit)
    pub const ICON_XS: Pixels = px(12.);
    pub const ICON_SM: Pixels = px(14.);
    pub const ICON_MD: Pixels = px(16.);
    pub const ICON_LG: Pixels = px(20.);

    // 5. Control heights
    pub const CONTROL_H_XS: Pixels = px(22.);
    pub const CONTROL_H_SM: Pixels = px(26.);
    pub const CONTROL_H_MD: Pixels = px(30.);
    pub const ICON_BTN_XS: Pixels = px(22.);
    pub const ICON_BTN_SM: Pixels = px(26.);
    pub const CLOSE_BTN_SIZE: Pixels = px(28.);

    // 6. Menus, dropdowns & popovers
    pub const MENU_PADDING: Pixels = px(4.);
    pub const MENU_OFFSET: Pixels = px(4.);
    pub const MENU_MIN_W: Pixels = px(180.);
    pub const MENU_COMPACT_W: Pixels = px(140.);
    pub const MENU_MAX_W: Pixels = px(320.);
    pub const MENU_COMBO_MAX_W: Pixels = px(380.);
    pub const MENU_MAX_H: Pixels = px(360.);
    pub const MENU_ITEM_H: Pixels = px(26.);
    pub const MENU_ITEM_H_TWO_LINE: Pixels = px(40.);
    pub const MENU_ITEM_PX: Pixels = px(8.);
    pub const MENU_ICON_SLOT_W: Pixels = px(16.);
    pub const MENU_SHORTCUT_GAP: Pixels = px(24.);
    pub const MENU_GROUP_H: Pixels = px(22.);
    pub const VIEWPORT_MARGIN: Pixels = px(8.);

    // 7. Window chrome & layout
    pub const WINDOW_DEFAULT_W: Pixels = px(1440.);
    pub const WINDOW_DEFAULT_H: Pixels = px(900.);
    pub const WINDOW_MIN_W: Pixels = px(1040.);
    pub const WINDOW_MIN_H: Pixels = px(640.);
    pub const TITLE_BAR_H: Pixels = px(34.);
    pub const FILTER_BAR_H: Pixels = px(36.);
    pub const PANE_HEADER_H: Pixels = px(32.);
    pub const STATUS_BAR_H: Pixels = px(24.);
    pub const MODAL_HEADER_H: Pixels = px(48.);
    pub const MODAL_FOOTER_H: Pixels = px(52.);
    pub const SETTINGS_SIDEBAR_W: Pixels = px(196.);

    // 8. Resizable pane defaults & constraints
    pub const FLOWS_DEFAULT_W: Pixels = px(300.);
    pub const FLOWS_MIN_W: Pixels = px(240.);
    pub const FLOWS_MAX_W: Pixels = px(440.);
    pub const PACKET_DEFAULT_W: Pixels = px(460.);
    pub const PACKET_MIN_W: Pixels = px(380.);
    pub const PACKET_MAX_W: Pixels = px(680.);
    pub const AI_DEFAULT_W: Pixels = px(340.);
    pub const AI_MIN_W: Pixels = px(280.);
    pub const AI_MAX_W: Pixels = px(480.);

    // 9. Standardized modal tiers
    pub const MODAL_COMPACT_W: Pixels = px(560.);
    pub const MODAL_COMPACT_H: Pixels = px(480.);
    pub const MODAL_STANDARD_W: Pixels = px(820.);
    pub const MODAL_STANDARD_H: Pixels = px(580.);
    pub const MODAL_SETTINGS_W: Pixels = px(920.);
    pub const MODAL_SETTINGS_H: Pixels = px(640.);
    pub const MODAL_WIDE_W: Pixels = px(960.);
    pub const MODAL_WIDE_H: Pixels = px(660.);
}

/// Semantic color palette shared across all Wirefin views (Dark & Light modes).
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct UiPalette {
    pub shell: Hsla,
    pub workspace: Hsla,
    pub surface: Hsla,
    pub elevated: Hsla,
    pub surface_hover: Hsla,
    pub surface_selected: Hsla,
    pub border: Hsla,
    pub border_strong: Hsla,
    pub fg: Hsla,
    pub muted: Hsla,
    pub faint: Hsla,
    pub placeholder: Hsla,
    pub disabled: Hsla,
    pub brand: Hsla,
    pub primary: Hsla,
    pub primary_fg: Hsla,
    pub primary_bg: Hsla,
    pub primary_bd: Hsla,
    pub violet: Hsla,
    pub violet_bg: Hsla,
    pub violet_bd: Hsla,
    pub green: Hsla,
    pub green_bg: Hsla,
    pub green_bd: Hsla,
    pub red: Hsla,
    pub red_bg: Hsla,
    pub red_bd: Hsla,
    pub amber: Hsla,
    pub amber_bg: Hsla,
    pub amber_bd: Hsla,
    pub blue: Hsla,
    pub blue_bg: Hsla,
    pub blue_bd: Hsla,
    pub bar_track: Hsla,
    pub pair_bg: Hsla,
    pub hex_focus: Hsla,
    pub drag_scrim: Hsla,
    pub transparent: Hsla,
}

/// Resolves the canonical Wirefin semantic palette for dark or light mode.
pub fn ui_palette(dark: bool) -> UiPalette {
    if dark {
        UiPalette {
            shell: hsla(240. / 360., 0.06, 0.135, 1.0),
            workspace: hsla(240. / 360., 0.06, 0.105, 1.0),
            surface: hsla(240. / 360., 0.06, 0.165, 1.0),
            elevated: hsla(240. / 360., 0.06, 0.190, 1.0),
            surface_hover: hsla(240. / 360., 0.07, 0.210, 1.0),
            surface_selected: hsla(213. / 360., 0.42, 0.230, 1.0),
            border: hsla(240. / 360., 0.06, 0.225, 1.0),
            border_strong: hsla(240. / 360., 0.07, 0.305, 1.0),
            fg: hsla(220. / 360., 0.22, 0.93, 1.0),
            muted: hsla(220. / 360., 0.12, 0.62, 1.0),
            faint: hsla(220. / 360., 0.10, 0.45, 1.0),
            placeholder: hsla(220. / 360., 0.10, 0.44, 1.0),
            disabled: hsla(220. / 360., 0.08, 0.36, 1.0),
            brand: hsla(160. / 360., 0.76, 0.44, 1.0),
            // Apple macOS system blue highlight
            primary: hsla(211. / 360., 0.95, 0.54, 1.0),
            primary_fg: hsla(0., 0., 1.0, 1.0),
            primary_bg: hsla(211. / 360., 0.85, 0.54, 0.16),
            primary_bd: hsla(211. / 360., 0.85, 0.58, 0.44),
            violet: hsla(262. / 360., 0.88, 0.72, 1.0),
            violet_bg: hsla(262. / 360., 0.80, 0.58, 0.16),
            violet_bd: hsla(262. / 360., 0.80, 0.64, 0.44),
            green: hsla(152. / 360., 0.72, 0.50, 1.0),
            green_bg: hsla(152. / 360., 0.72, 0.44, 0.16),
            green_bd: hsla(152. / 360., 0.72, 0.48, 0.44),
            red: hsla(0., 0.84, 0.64, 1.0),
            red_bg: hsla(0., 0.78, 0.52, 0.14),
            red_bd: hsla(0., 0.78, 0.58, 0.44),
            amber: hsla(38. / 360., 0.92, 0.58, 1.0),
            amber_bg: hsla(38. / 360., 0.88, 0.50, 0.13),
            amber_bd: hsla(38. / 360., 0.88, 0.54, 0.42),
            blue: hsla(206. / 360., 0.88, 0.64, 1.0),
            blue_bg: hsla(205. / 360., 0.86, 0.55, 0.10),
            blue_bd: hsla(205. / 360., 0.86, 0.55, 0.32),
            bar_track: hsla(0., 0., 0.50, 0.18),
            pair_bg: hsla(210. / 360., 0.70, 0.50, 0.12),
            hex_focus: hsla(211. / 360., 0.80, 0.56, 0.30),
            drag_scrim: hsla(240. / 360., 0.08, 0.09, 0.62),
            transparent: hsla(0., 0., 0., 0.0),
        }
    } else {
        UiPalette {
            shell: hsla(240. / 360., 0.08, 0.955, 1.0),
            workspace: hsla(0., 0., 0.992, 1.0),
            surface: hsla(0., 0., 1.0, 1.0),
            elevated: hsla(220. / 360., 0.14, 0.968, 1.0),
            surface_hover: hsla(220. / 360., 0.10, 0.935, 1.0),
            surface_selected: hsla(213. / 360., 0.82, 0.935, 1.0),
            border: hsla(220. / 360., 0.09, 0.880, 1.0),
            border_strong: hsla(220. / 360., 0.10, 0.790, 1.0),
            fg: hsla(224. / 360., 0.24, 0.14, 1.0),
            muted: hsla(220. / 360., 0.10, 0.42, 1.0),
            faint: hsla(220. / 360., 0.08, 0.56, 1.0),
            placeholder: hsla(220. / 360., 0.08, 0.65, 1.0),
            disabled: hsla(220. / 360., 0.06, 0.68, 1.0),
            brand: hsla(160. / 360., 0.78, 0.36, 1.0),
            // Apple macOS system blue highlight
            primary: hsla(211. / 360., 0.96, 0.48, 1.0),
            primary_fg: hsla(0., 0., 1.0, 1.0),
            primary_bg: hsla(211. / 360., 0.88, 0.50, 0.11),
            primary_bd: hsla(211. / 360., 0.86, 0.48, 0.36),
            violet: hsla(262. / 360., 0.76, 0.50, 1.0),
            violet_bg: hsla(262. / 360., 0.75, 0.55, 0.11),
            violet_bd: hsla(262. / 360., 0.75, 0.52, 0.34),
            green: hsla(152. / 360., 0.76, 0.34, 1.0),
            green_bg: hsla(152. / 360., 0.72, 0.42, 0.12),
            green_bd: hsla(152. / 360., 0.72, 0.38, 0.38),
            red: hsla(0., 0.76, 0.48, 1.0),
            red_bg: hsla(0., 0.76, 0.52, 0.10),
            red_bd: hsla(0., 0.76, 0.50, 0.36),
            amber: hsla(34. / 360., 0.90, 0.42, 1.0),
            amber_bg: hsla(38. / 360., 0.90, 0.50, 0.12),
            amber_bd: hsla(36. / 360., 0.88, 0.46, 0.38),
            blue: hsla(208. / 360., 0.86, 0.46, 1.0),
            blue_bg: hsla(205. / 360., 0.86, 0.52, 0.08),
            blue_bd: hsla(205. / 360., 0.86, 0.48, 0.28),
            bar_track: hsla(0., 0., 0.50, 0.16),
            pair_bg: hsla(210. / 360., 0.72, 0.50, 0.10),
            hex_focus: hsla(211. / 360., 0.82, 0.52, 0.22),
            drag_scrim: hsla(0., 0., 1.0, 0.64),
            transparent: hsla(0., 0., 0., 0.0),
        }
    }
}

/// Returns `(fg, bg, border)` for a protocol layer badge (`L7..L1`).
pub fn layer_badge_colors(level: LayerLevel, dark: bool) -> (Hsla, Hsla, Hsla) {
    let hue = match level {
        LayerLevel::L7 => 262. / 360.,
        LayerLevel::L4 => 205. / 360.,
        LayerLevel::L3 => 156. / 360.,
        LayerLevel::L2 => 36. / 360.,
        LayerLevel::L1 => 215. / 360.,
    };
    if dark {
        (
            hsla(hue, 0.82, 0.70, 1.0),
            hsla(hue, 0.75, 0.52, 0.15),
            hsla(hue, 0.75, 0.56, 0.38),
        )
    } else {
        (
            hsla(hue, 0.76, 0.38, 1.0),
            hsla(hue, 0.72, 0.52, 0.12),
            hsla(hue, 0.70, 0.46, 0.34),
        )
    }
}

/// Returns `(fg, bg, border)` for a compact protocol badge.
pub fn proto_badge_colors(proto: AppProto, dark: bool) -> (Hsla, Hsla, Hsla) {
    let hue = match proto {
        AppProto::Https | AppProto::Tls => 262. / 360.,
        AppProto::Http1 => 205. / 360.,
        AppProto::Dns => 36. / 360.,
        AppProto::Sip => 142. / 360.,
        AppProto::Rtp => 334. / 360.,
        AppProto::Icmp => 96. / 360.,
        AppProto::Icmpv6 => 116. / 360.,
        AppProto::Igmp => 54. / 360.,
        AppProto::Arp => 28. / 360.,
        AppProto::Ospf => 164. / 360.,
        AppProto::Bgp => 246. / 360.,
        AppProto::Isis => 296. / 360.,
        AppProto::Bfd => 352. / 360.,
        AppProto::Vrrp => 44. / 360.,
        AppProto::Eigrp => 80. / 360.,
        AppProto::Gre => 196. / 360.,
        AppProto::Ipsec => 272. / 360.,
        AppProto::Pim => 66. / 360.,
        AppProto::Lldp => 130. / 360.,
        AppProto::Stp => 12. / 360.,
        AppProto::WebSocket => 312. / 360.,
        AppProto::Grpc => 176. / 360.,
        AppProto::Redis => 4. / 360.,
        AppProto::MySql => 214. / 360.,
        AppProto::Postgres => 228. / 360.,
        AppProto::Kafka => 282. / 360.,
        AppProto::Oracle => 18. / 360.,
        AppProto::Tcp => 156. / 360.,
        AppProto::Udp => 188. / 360.,
        AppProto::Unknown => 220. / 360.,
    };
    if dark {
        (
            hsla(hue, 0.84, 0.70, 1.0),
            hsla(hue, 0.78, 0.52, 0.15),
            hsla(hue, 0.78, 0.56, 0.40),
        )
    } else {
        (
            hsla(hue, 0.78, 0.38, 1.0),
            hsla(hue, 0.75, 0.52, 0.12),
            hsla(hue, 0.72, 0.46, 0.34),
        )
    }
}

/// Consistent sheet dimming backdrop for all modals (macOS-like light/dark contrast).
pub fn modal_backdrop(dark: bool) -> Hsla {
    if dark {
        hsla(0., 0., 0., 0.48)
    } else {
        hsla(0., 0., 0., 0.22)
    }
}

/// Applies `ThemeMode` and aligns `gpui-kit` component tokens (including Apple
/// system blue menu highlight and Wirefin concentric radii) with `UiPalette`.
pub fn apply_wirefin_theme(mode: ThemeMode, window: Option<&mut Window>, cx: &mut App) {
    Theme::change(mode, window, cx);
    let pal = ui_palette(mode.is_dark());
    let theme = Theme::global_mut(cx);
    // Align gpui-kit menu / popover / input / control colors with Apple HIG & UiPalette
    theme.colors.background = pal.surface;
    theme.colors.foreground = pal.fg;
    theme.colors.muted_foreground = pal.placeholder;
    theme.colors.input = pal.border;
    theme.colors.ring = pal.primary_bd;
    theme.colors.caret = pal.primary;
    theme.colors.selection = pal.primary_bg;
    theme.colors.accent = pal.primary;
    theme.colors.accent_foreground = pal.primary_fg;
    theme.tokens.accent = pal.primary.into();
    theme.colors.primary = pal.primary;
    theme.colors.primary_foreground = pal.primary_fg;
    theme.colors.popover = pal.surface;
    theme.colors.popover_foreground = pal.fg;
    theme.colors.border = pal.border;
    theme.radius = tokens::RADIUS_MD;
    theme.radius_lg = tokens::RADIUS_POPOVER;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typography_scale_is_strictly_increasing_integers() {
        let scale = [
            tokens::FONT_MICRO,
            tokens::FONT_CAPTION,
            tokens::FONT_COMPACT,
            tokens::FONT_BODY,
            tokens::FONT_SUBHEAD,
            tokens::FONT_TITLE,
            tokens::FONT_PAGE_TITLE,
        ];
        for px_val in scale {
            let v: f32 = px_val.into();
            assert_eq!(v.fract(), 0.0, "font token must be an integer pt: {v}");
        }
        for pair in scale.windows(2) {
            assert!(pair[0] < pair[1], "font scale must strictly increase");
        }
    }

    #[test]
    fn concentric_radii_hold() {
        // Popover (10px) - Menu padding (4px) = Menu item (6px)
        assert_eq!(
            tokens::RADIUS_POPOVER - tokens::MENU_PADDING,
            tokens::RADIUS_MD
        );
        // Segmented outer (8px) - inset (2px) = Segment item (6px)
        assert_eq!(tokens::RADIUS_LG - tokens::SPACE_0_5, tokens::RADIUS_MD);
        assert!(tokens::RADIUS_XS < tokens::RADIUS_SM);
        assert!(tokens::RADIUS_SM < tokens::RADIUS_MD);
        assert!(tokens::RADIUS_MD < tokens::RADIUS_LG);
        assert!(tokens::RADIUS_LG < tokens::RADIUS_POPOVER);
        assert!(tokens::RADIUS_POPOVER < tokens::RADIUS_MODAL_INNER);
        assert_eq!(tokens::RADIUS_MODAL - px(1.), tokens::RADIUS_MODAL_INNER);
    }

    #[test]
    fn modal_tiers_increase_monotonically() {
        assert!(tokens::MODAL_COMPACT_W < tokens::MODAL_STANDARD_W);
        assert!(tokens::MODAL_STANDARD_W < tokens::MODAL_SETTINGS_W);
        assert!(tokens::MODAL_SETTINGS_W < tokens::MODAL_WIDE_W);
        assert!(tokens::MODAL_COMPACT_H < tokens::MODAL_STANDARD_H);
        assert!(tokens::MODAL_STANDARD_H < tokens::MODAL_SETTINGS_H);
        assert!(tokens::MODAL_SETTINGS_H < tokens::MODAL_WIDE_H);
    }

    #[test]
    fn backdrop_is_lighter_in_light_mode() {
        assert!(modal_backdrop(false).a < modal_backdrop(true).a);
    }

    #[test]
    fn palette_provides_distinct_surfaces_in_both_modes() {
        for dark in [true, false] {
            let pal = ui_palette(dark);
            assert_ne!(pal.workspace, pal.shell);
            assert_ne!(pal.fg, pal.muted);
            assert_ne!(pal.muted, pal.placeholder);
            assert_ne!(pal.primary, pal.primary_fg);
        }
        // Placeholder must be visually softer than secondary labels (`muted`) in both modes
        assert!(ui_palette(false).placeholder.l > ui_palette(false).muted.l);
        assert!(ui_palette(true).placeholder.l < ui_palette(true).muted.l);
    }

    #[test]
    fn desktop_views_comply_with_ui_design_spec() {
        let app_src = include_str!("app.rs");
        let audited: &[(&str, &str)] = &[
            ("app.rs", app_src),
            ("ui_kit/badge.rs", include_str!("ui_kit/badge.rs")),
            ("ui_kit/button.rs", include_str!("ui_kit/button.rs")),
            ("ui_kit/icon.rs", include_str!("ui_kit/icon.rs")),
            ("ui_kit/input.rs", include_str!("ui_kit/input.rs")),
            ("ui_kit/menu.rs", include_str!("ui_kit/menu.rs")),
            ("ui_kit/modal.rs", include_str!("ui_kit/modal.rs")),
            ("ui_kit/panel.rs", include_str!("ui_kit/panel.rs")),
        ];
        let forbidden = [
            ".text_xs()",
            ".text_sm()",
            ".text_base()",
            ".text_lg()",
            ".text_size(px(",
            ".rounded(px(",
            "hsla(",
            "tokens::TEXT_",
        ];
        for (file, src) in audited {
            for pattern in forbidden {
                assert!(
                    !src.contains(pattern),
                    "UI spec violation in {file}: forbidden pattern `{pattern}` found; use `ui_tokens` / `UiPalette` instead"
                );
            }
        }
        // All business-view inputs must go through `ui_kit::input::{wf_input, wf_textarea}`
        for raw_input in ["Input::new(", "Textarea::new("] {
            assert!(
                !app_src.contains(raw_input),
                "UI spec violation in app.rs: raw `{raw_input}` found; use `ui_kit::input::wf_input` / `wf_textarea`"
            );
        }
    }
}
