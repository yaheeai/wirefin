use gpui_kit::component::Sizable as _;
use gpui_kit::component::input::{Input, InputState, Textarea, TextareaState};
use gpui_kit::{Entity, Styled as _};

use crate::ui_tokens::tokens;

/// Standardized single-line Wirefin text input aligned with Apple macOS HIG density.
///
/// Overrides `gpui-kit`'s web-sized 14px default input typography with crisp `FONT_COMPACT` (12px)
/// and `.small()` control height so inputs stay proportionate to 11px captions and 12–13px controls.
/// Placeholder, text, border, and focus-ring colors are governed globally by `apply_wirefin_theme`.
pub fn wf_input(state: &Entity<InputState>) -> Input {
    Input::new(state)
        .small()
        .text_size(tokens::FONT_COMPACT)
}

/// Standardized multi-line Wirefin textarea aligned with Apple macOS HIG density.
pub fn wf_textarea(state: &Entity<TextareaState>) -> Textarea {
    Textarea::new(state)
        .small()
        .text_size(tokens::FONT_COMPACT)
}
