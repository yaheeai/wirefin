//! Embedded official Wirefin brand assets (W-Fin icon + T1-A wordmark).
//!
//! GPUI's Metal polychrome sprite sampler uses single-level bilinear filtering without
//! mipmaps (`min_filter::linear`, no `mip_filter`). Downscaling a 256px/768px PNG by
//! 5x–8x on the GPU therefore skips most edge texels and produces visible aliasing.
//!
//! We embed a tiny pre-filtered `@2x` Retina mip pyramid (rasterized at 4x supersampling
//! from the master SVGs with premultiplied-alpha Lanczos downsampling + transparent-edge
//! RGB bleed) so every UI size renders at exact 1:1 physical Retina pixels (and exact
//! alias-free 2:1 on 1x displays) with zero disk I/O and zero per-frame allocations.

use std::sync::{Arc, OnceLock};

use gpui_kit::component::h_flex;
use gpui_kit::prelude::*;
use gpui_kit::{Image, ImageFormat, ObjectFit, Pixels, img, px};

const ICON_32_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-32.png");
const ICON_40_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-40.png");
const ICON_48_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-48.png");
const ICON_80_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-80.png");
const ICON_88_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-88.png");
const ICON_96_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/icon-96.png");
const ICON_256_PNG: &[u8] = include_bytes!("../../../assets/brand/wirefin-icon-ui-256.png");

const WORDMARK_DARK_30_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/wordmark-dark-30.png");
const WORDMARK_DARK_40_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/wordmark-dark-40.png");
const WORDMARK_DARK_64_PNG: &[u8] = include_bytes!("../../../assets/brand/ui/wordmark-dark-64.png");
const WORDMARK_DARK_HI_PNG: &[u8] =
    include_bytes!("../../../assets/brand/wirefin-wordmark-dark.png");

const WORDMARK_LIGHT_30_PNG: &[u8] =
    include_bytes!("../../../assets/brand/ui/wordmark-light-30.png");
const WORDMARK_LIGHT_40_PNG: &[u8] =
    include_bytes!("../../../assets/brand/ui/wordmark-light-40.png");
const WORDMARK_LIGHT_64_PNG: &[u8] =
    include_bytes!("../../../assets/brand/ui/wordmark-light-64.png");
const WORDMARK_LIGHT_HI_PNG: &[u8] =
    include_bytes!("../../../assets/brand/wirefin-wordmark-light.png");

/// Exact aspect ratio of `wirefin-wordmark-{dark,light}.png` (768 x 204).
const WORDMARK_HI_ASPECT: f32 = 768.0 / 204.0;

fn cached_png(slot: &'static OnceLock<Arc<Image>>, bytes: &'static [u8]) -> Arc<Image> {
    Arc::clone(slot.get_or_init(|| Arc::new(Image::from_bytes(ImageFormat::Png, bytes.to_vec()))))
}

fn icon_image_for_pt(size_pt: f32) -> Arc<Image> {
    static C32: OnceLock<Arc<Image>> = OnceLock::new();
    static C40: OnceLock<Arc<Image>> = OnceLock::new();
    static C48: OnceLock<Arc<Image>> = OnceLock::new();
    static C80: OnceLock<Arc<Image>> = OnceLock::new();
    static C88: OnceLock<Arc<Image>> = OnceLock::new();
    static C96: OnceLock<Arc<Image>> = OnceLock::new();
    static C256: OnceLock<Arc<Image>> = OnceLock::new();

    if size_pt <= 16.5 {
        cached_png(&C32, ICON_32_PNG)
    } else if size_pt <= 20.5 {
        cached_png(&C40, ICON_40_PNG)
    } else if size_pt <= 24.5 {
        cached_png(&C48, ICON_48_PNG)
    } else if size_pt <= 40.5 {
        cached_png(&C80, ICON_80_PNG)
    } else if size_pt <= 44.5 {
        cached_png(&C88, ICON_88_PNG)
    } else if size_pt <= 48.5 {
        cached_png(&C96, ICON_96_PNG)
    } else {
        cached_png(&C256, ICON_256_PNG)
    }
}

fn wordmark_image_and_width(height_pt: f32, dark: bool) -> (Arc<Image>, Pixels) {
    static D30: OnceLock<Arc<Image>> = OnceLock::new();
    static D40: OnceLock<Arc<Image>> = OnceLock::new();
    static D64: OnceLock<Arc<Image>> = OnceLock::new();
    static DHI: OnceLock<Arc<Image>> = OnceLock::new();
    static L30: OnceLock<Arc<Image>> = OnceLock::new();
    static L40: OnceLock<Arc<Image>> = OnceLock::new();
    static L64: OnceLock<Arc<Image>> = OnceLock::new();
    static LHI: OnceLock<Arc<Image>> = OnceLock::new();

    if height_pt <= 16.5 {
        let img = if dark {
            cached_png(&D30, WORDMARK_DARK_30_PNG)
        } else {
            cached_png(&L30, WORDMARK_LIGHT_30_PNG)
        };
        (img, px((height_pt * (114.0 / 30.0)).round()))
    } else if height_pt <= 24.5 {
        let img = if dark {
            cached_png(&D40, WORDMARK_DARK_40_PNG)
        } else {
            cached_png(&L40, WORDMARK_LIGHT_40_PNG)
        };
        (img, px((height_pt * (150.0 / 40.0)).round()))
    } else if height_pt <= 36.5 {
        let img = if dark {
            cached_png(&D64, WORDMARK_DARK_64_PNG)
        } else {
            cached_png(&L64, WORDMARK_LIGHT_64_PNG)
        };
        (img, px((height_pt * (242.0 / 64.0)).round()))
    } else {
        let img = if dark {
            cached_png(&DHI, WORDMARK_DARK_HI_PNG)
        } else {
            cached_png(&LHI, WORDMARK_LIGHT_HI_PNG)
        };
        (img, px((height_pt * WORDMARK_HI_ASPECT).round()))
    }
}

/// Renders the unified Wirefin icon mark (full-bleed squircle) at `size x size`
/// using the exact pre-filtered `@2x` mip level to prevent GPU downscale aliasing.
pub fn brand_icon(size: Pixels) -> impl IntoElement {
    let pt = f32::from(size);
    img(icon_image_for_pt(pt))
        .w(size)
        .h(size)
        .flex_shrink_0()
        .object_fit(ObjectFit::Contain)
}

/// Renders the bespoke T1-A `Wirefin` wordmark at exact integer pixel-snapped dimensions.
pub fn brand_wordmark(height: Pixels, dark: bool) -> impl IntoElement {
    let (image, w) = wordmark_image_and_width(f32::from(height), dark);
    img(image)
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

    fn png_dimensions(bytes: &[u8]) -> (u32, u32) {
        const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
        assert!(bytes.starts_with(PNG_SIG), "invalid PNG header");
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        (w, h)
    }

    #[test]
    fn embedded_brand_pngs_have_exact_retina_dimensions() {
        assert_eq!(png_dimensions(ICON_32_PNG), (32, 32));
        assert_eq!(png_dimensions(ICON_40_PNG), (40, 40));
        assert_eq!(png_dimensions(ICON_48_PNG), (48, 48));
        assert_eq!(png_dimensions(ICON_80_PNG), (80, 80));
        assert_eq!(png_dimensions(ICON_88_PNG), (88, 88));
        assert_eq!(png_dimensions(ICON_96_PNG), (96, 96));
        assert_eq!(png_dimensions(ICON_256_PNG), (256, 256));

        for (bytes, expected) in [
            (WORDMARK_DARK_30_PNG, (114, 30)),
            (WORDMARK_LIGHT_30_PNG, (114, 30)),
            (WORDMARK_DARK_40_PNG, (150, 40)),
            (WORDMARK_LIGHT_40_PNG, (150, 40)),
            (WORDMARK_DARK_64_PNG, (242, 64)),
            (WORDMARK_LIGHT_64_PNG, (242, 64)),
        ] {
            assert_eq!(png_dimensions(bytes), expected);
        }

        // Verify exact 1:1 logical width snapping for TitleBar (15pt), About (20pt), Welcome (32pt)
        assert_eq!(wordmark_image_and_width(15.0, true).1, px(57.));
        assert_eq!(wordmark_image_and_width(20.0, false).1, px(75.));
        assert_eq!(wordmark_image_and_width(32.0, true).1, px(121.));
        assert!(!icon_image_for_pt(20.0).bytes().is_empty());
    }
}
