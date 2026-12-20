use gpui_kit::{Hsla, Pixels, hsla, px};

/// Apple macOS HIG-inspired design tokens for Wirefin Desktop.
#[allow(dead_code)]
pub mod tokens {
    use super::{Pixels, px};

    // Typography scale
    pub const TEXT_TITLE: Pixels = px(16.);
    pub const TEXT_SECTION: Pixels = px(15.);
    pub const TEXT_BODY: Pixels = px(13.5);
    pub const TEXT_CAPTION: Pixels = px(12.);

    // Corner radii
    pub const RADIUS_MODAL: Pixels = px(12.);
    pub const RADIUS_CARD: Pixels = px(8.);
    pub const RADIUS_CONTROL: Pixels = px(6.);
    pub const RADIUS_BADGE: Pixels = px(4.);

    // Standardized modal tiers
    pub const MODAL_COMPACT_W: Pixels = px(560.);
    pub const MODAL_COMPACT_H: Pixels = px(500.);
    pub const MODAL_STANDARD_W: Pixels = px(820.);
    pub const MODAL_STANDARD_H: Pixels = px(580.);
    pub const MODAL_SETTINGS_W: Pixels = px(920.);
    pub const MODAL_SETTINGS_H: Pixels = px(640.);
    pub const MODAL_WIDE_W: Pixels = px(960.);
    pub const MODAL_WIDE_H: Pixels = px(660.);

    // Chrome heights
    pub const MODAL_HEADER_H: Pixels = px(52.);
    pub const CLOSE_BTN_SIZE: Pixels = px(28.);
    pub const SETTINGS_SIDEBAR_W: Pixels = px(196.);
}

/// Consistent sheet dimming backdrop for all modals (macOS-like light/dark contrast).
pub fn modal_backdrop(dark: bool) -> Hsla {
    if dark {
        hsla(0., 0., 0., 0.48)
    } else {
        hsla(0., 0., 0., 0.22)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
