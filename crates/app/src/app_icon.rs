//! Embedded 5-variant v4 bird application icons (`RT_GROUP_ICON 1` default Carrier Dove and
//! `11..=14` optional variants), cached `128x128` PNG preview data URIs, and live OS-wide icon
//! hot-swapping delegated to [`ecclesiamail_platform::app_icon`].

use std::sync::OnceLock;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ecclesiamail_core::{AppIconStyle, ICON_VARIANT_COUNT};
use ecclesiamail_platform::app_icon::{
    ShellIconSyncMode, active_icon as platform_active_icon, apply_current_window_icons,
    apply_icon_os_wide, apply_process_window_icons,
};

const ICON_01_PNG: &[u8] = include_bytes!("../assets/app_icons/app-icon-01-carrier-dove.png");
const ICON_02_PNG: &[u8] = include_bytes!("../assets/app_icons/app-icon-02-barn-swallow.png");
const ICON_03_PNG: &[u8] = include_bytes!("../assets/app_icons/app-icon-03-peace-dove.png");
const ICON_04_PNG: &[u8] = include_bytes!("../assets/app_icons/app-icon-04-eastern-bluebird.png");
const ICON_05_PNG: &[u8] = include_bytes!("../assets/app_icons/app-icon-05-golden-oriole.png");

const ICON_01_ICO: &[u8] =
    include_bytes!("../../../platforms/windows/app_icons/app-icon-01-carrier-dove.ico");
const ICON_02_ICO: &[u8] =
    include_bytes!("../../../platforms/windows/app_icons/app-icon-02-barn-swallow.ico");
const ICON_03_ICO: &[u8] =
    include_bytes!("../../../platforms/windows/app_icons/app-icon-03-peace-dove.ico");
const ICON_04_ICO: &[u8] =
    include_bytes!("../../../platforms/windows/app_icons/app-icon-04-eastern-bluebird.ico");
const ICON_05_ICO: &[u8] =
    include_bytes!("../../../platforms/windows/app_icons/app-icon-05-golden-oriole.ico");

/// Returns the embedded `128x128` transparent RGBA preview PNG bytes for `style`.
#[must_use]
pub const fn preview_png_bytes(style: AppIconStyle) -> &'static [u8] {
    match style {
        AppIconStyle::CarrierDove => ICON_01_PNG,
        AppIconStyle::BarnSwallow => ICON_02_PNG,
        AppIconStyle::PeaceDove => ICON_03_PNG,
        AppIconStyle::EasternBluebird => ICON_04_PNG,
        AppIconStyle::GoldenOriole => ICON_05_PNG,
    }
}

/// Returns the embedded 8-size Windows DPI `.ico` bytes for `style`.
#[must_use]
pub const fn ico_bytes(style: AppIconStyle) -> &'static [u8] {
    match style {
        AppIconStyle::CarrierDove => ICON_01_ICO,
        AppIconStyle::BarnSwallow => ICON_02_ICO,
        AppIconStyle::PeaceDove => ICON_03_ICO,
        AppIconStyle::EasternBluebird => ICON_04_ICO,
        AppIconStyle::GoldenOriole => ICON_05_ICO,
    }
}

/// Returns a `OnceLock`-cached `data:image/png;base64,...` URI for rendering `style` in NSH UI.
#[must_use]
pub fn preview_data_uri(style: AppIconStyle) -> &'static str {
    static CACHE: [OnceLock<String>; ICON_VARIANT_COUNT] =
        [const { OnceLock::new() }; ICON_VARIANT_COUNT];
    let slot = style.slot_index();
    CACHE[slot]
        .get_or_init(|| {
            let encoded = STANDARD.encode(preview_png_bytes(style));
            format!("data:image/png;base64,{encoded}")
        })
        .as_str()
}

/// Returns the active [`AppIconStyle`] for the running process.
#[must_use]
pub fn active_icon() -> AppIconStyle {
    platform_active_icon()
}

/// Applies `style` across live process windows without rewriting shell shortcuts.
pub fn apply_process_icon(style: AppIconStyle) {
    apply_process_window_icons(style, ico_bytes(style));
}

/// Applies `style` immediately across all open OS windows and optionally synchronizes shell
/// shortcuts and registry icons according to `sync_mode`.
pub fn apply_icon_live(style: AppIconStyle, sync_mode: ShellIconSyncMode) {
    apply_icon_os_wide(style, ico_bytes(style), sync_mode);
}

/// Re-applies the active [`AppIconStyle`] to every open process window (including newly opened
/// Settings dialog windows).
pub fn refresh_open_window_icons() {
    let style = active_icon();
    apply_current_window_icons(ico_bytes(style));
}

#[cfg(test)]
mod tests {
    use ecclesiamail_platform::app_icon::EXPECTED_ICON_FRAME_SIZES;

    use super::*;

    #[test]
    fn all_five_v4_icons_are_valid_png_and_ico_assets() {
        for style in AppIconStyle::ALL {
            let png = preview_png_bytes(style);
            assert!(
                png.starts_with(b"\x89PNG\r\n\x1a\n"),
                "preview PNG header invalid for {style:?}"
            );
            let ico = ico_bytes(style);
            assert!(
                ico.len() > 6 && ico[0] == 0 && ico[1] == 0 && ico[2] == 1 && ico[3] == 0,
                "ICO header invalid for {style:?}"
            );
            let frame_count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
            assert_eq!(
                frame_count,
                EXPECTED_ICON_FRAME_SIZES.len(),
                "expected {} DPI frames for {style:?}",
                EXPECTED_ICON_FRAME_SIZES.len()
            );
            assert!(preview_data_uri(style).starts_with("data:image/png;base64,"));
        }
    }
}
