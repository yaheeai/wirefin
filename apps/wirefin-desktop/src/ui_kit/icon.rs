use gpui_kit::assets::IconName;
use gpui_kit::component::{Icon, Sizable as _};
use gpui_kit::{Hsla, Pixels, Styled as _};

/// Renders a Lucide vector icon sized by `ui_tokens::tokens::ICON_*`.
///
/// Does not override `text_color`, so it automatically inherits parent foreground
/// and hover colors (essential for Apple blue-bg + white-fg menu items).
pub fn wf_icon(name: IconName, size: Pixels) -> Icon {
    Icon::new(name).with_size(size)
}

/// Renders a Lucide vector icon with an explicit semantic color.
pub fn wf_icon_colored(name: IconName, size: Pixels, color: Hsla) -> Icon {
    Icon::new(name).with_size(size).text_color(color)
}
