//! Embedded official Wirefin brand assets (Option 1 dark-obsidian W-Fin icon + T1-A wordmark).
//!
//! All raster assets are bundled directly into the binary via `include_bytes!` and cached in
//! `OnceLock` so rendering in TitleBar, Welcome Hero, and Settings/About incurs zero disk I/O
//! and zero per-frame allocations.

use std::sync::{Arc, OnceLock};

use gpui_kit::component::h_flex;
use gpui_kit::prelude::*;
use gpui_kit::{Image, ImageFormat, ObjectFit, Pixels, img, px};

const ICON_UI_PNG: &[u8] = include_bytes!("../../../assets/brand/wirefin-icon-ui-256.png");
const WORDMARK_DARK_PNG: &[u8] = include_bytes!("../../../assets/brand/wirefin-wordmark-dark.png");
const WORDMARK_LIGHT_PNG: &[u8] =
    include_bytes!("../../../assets/brand/wirefin-wordmark-light.png");

/// Exact aspect ratio of `wirefin-wordmark-{dark,light}.png` (768 x 204).
const WORDMARK_ASPECT: f32 = 768.0 / 204.0;

fn icon_image() -> Arc<Image> {
    static CACHE: OnceLock<Arc<Image>> = OnceLock::new();
    Arc::clone(
        CACHE.get_or_init(|| Arc::new(Image::from_bytes(ImageFormat::Png, ICON_UI_PNG.to_vec()))),
    )
}

fn wordmark_image(dark: bool) -> Arc<Image> {
    static DARK_CACHE: OnceLock<Arc<Image>> = OnceLock::new();
    static LIGHT_CACHE: OnceLock<Arc<Image>> = OnceLock::new();
    if dark {
        Arc::clone(DARK_CACHE.get_or_init(|| {
            Arc::new(Image::from_bytes(
                ImageFormat::Png,
                WORDMARK_DARK_PNG.to_vec(),
            ))
        }))
    } else {
        Arc::clone(LIGHT_CACHE.get_or_init(|| {
            Arc::new(Image::from_bytes(
                ImageFormat::Png,
                WORDMARK_LIGHT_PNG.to_vec(),
            ))
        }))
    }
}

/// Renders the unified Wirefin icon mark (full-bleed squircle) at `size x size`.
pub fn brand_icon(size: Pixels) -> impl IntoElement {
    img(icon_image())
        .w(size)
        .h(size)
        .flex_shrink_0()
        .object_fit(ObjectFit::Contain)
}

/// Renders the bespoke pure-vector-rasterized T1-A `Wirefin` wordmark at exact aspect ratio.
pub fn brand_wordmark(height: Pixels, dark: bool) -> impl IntoElement {
    let w = px(f32::from(height) * WORDMARK_ASPECT);
    img(wordmark_image(dark))
        .w(w)
        .h(height)
        .flex_shrink_0()
        .object_fit(ObjectFit::Contain)
}

/// Renders the horizontal `[Icon] Wirefin` brand lockup with optical vertical centering.
pub fn brand_lockup(
    icon_size: Pixels,
    wordmark_height: Pixels,
    gap: Pixels,
    dark: bool,
) -> impl IntoElement {
    h_flex()
        .gap(gap)
        .items_center()
        .child(brand_icon(icon_size))
        .child(brand_wordmark(wordmark_height, dark))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_brand_pngs_have_valid_headers() {
        const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
        assert!(ICON_UI_PNG.starts_with(PNG_SIG));
        assert!(WORDMARK_DARK_PNG.starts_with(PNG_SIG));
        assert!(WORDMARK_LIGHT_PNG.starts_with(PNG_SIG));
        assert!(!icon_image().bytes().is_empty());
        assert!(!wordmark_image(true).bytes().is_empty());
        assert!(!wordmark_image(false).bytes().is_empty());
    }
}
