//! OS-calibrated shell material helpers (Liquid Glass, Acrylic/Mica Alt, opaque GTK 4) and the
//! opaque message-canvas legibility boundary.
//!
//! Shell surfaces (navigation rail, command palette, popovers, toasts) adapt to the host OS's
//! native translucency capability, while the email reading and composing canvas stays strictly
//! opaque so message typography and QR boarding passes never fight wallpaper bleed.

use nsh_base::theme;
use nsh_core::GlassEffect;
use nsh_core::element::StyleRefinement;
use nsh_core::platform::Os;
use nsh_core::prelude::*;
use nsh_ui::foundation::menu::MENU_PADDING;
use nsh_ui::foundation::popup::{POPOVER_BORDER, POPOVER_RADIUS, POPOVER_SHADOW};
use nsh_ui::foundation::shadow as nsh_shadow;
use nsh_ui::theme::{
    semantic::{BORDER_WIDTH, POPOVER, POPOVER_FOREGROUND},
    theme as nsh_ui_theme,
};

use crate::theme::{
    canvas_bg, canvas_fg, paper_dark_bg, paper_dark_fg, paper_light_bg, paper_light_fg,
};

fn major_os_version() -> u32 {
    u32::from(os_version().0)
}

/// Returns `true` on macOS 26 or newer where native Liquid Glass draws.
#[must_use]
pub fn is_macos_liquid_glass() -> bool {
    os() == Os::MacOs && major_os_version() >= 26
}

/// Returns `true` on macOS 14-15 where behind-window `NSVisualEffectView` supplies frosted glass.
#[must_use]
pub fn is_pre_liquid_macos() -> bool {
    os() == Os::MacOs && major_os_version() < 26
}

/// Returns `true` on iOS 26 or newer where bare native Liquid Glass draws on floating surfaces.
#[must_use]
pub fn is_ios_liquid_glass() -> bool {
    os() == Os::Ios && major_os_version() >= 26
}

/// Returns a behind-window `MacOsBackdrop` on macOS 14-15 only (left `None` on macOS 26+ so an
/// explicit backdrop never overrides Liquid Glass).
#[must_use]
pub fn macos_pre_liquid_backdrop() -> Option<MacOsBackdrop> {
    if !is_pre_liquid_macos() {
        return None;
    }
    let mut b = MacOsBackdrop::default();
    b.material = MacOsBackdropMaterial::UnderWindowBackground;
    b.blending = MacOsBackdropBlending::BehindWindow;
    b.state = MacOsBackdropState::Active;
    Some(b)
}

/// Applies the OS-calibrated shell material to the persistent navigation rail.
pub fn shell_rail_surface(rail: View) -> View {
    match os() {
        Os::MacOs if is_macos_liquid_glass() => rail
            .glass_effect(GlassEffect::Regular)
            .backdrop_blur(px(24.0))
            .bg(move || theme().sidebar.opacity(0.72)),
        Os::MacOs => rail
            .macos_backdrop(macos_pre_liquid_backdrop())
            .bg(move || theme().sidebar.opacity(0.82)),
        Os::Windows => rail.bg(move || theme().sidebar),
        _ => rail.bg(move || theme().sidebar),
    }
}

/// Unified floating popup surface shared across `Menu`, `Popover`, `Select`, and `Tooltip`,
/// driven directly by `nsh-ui`'s `popover-*` and `menu-padding` tokens.
#[must_use]
pub fn floating_popup_style(s: StyleRefinement) -> StyleRefinement {
    let t = nsh_ui_theme();
    let base = s
        .p(move || t.length(MENU_PADDING))
        .rounded(move || t.length(POPOVER_RADIUS))
        .border_curve(BorderCurve::Continuous)
        .text_color(move || t.color(POPOVER_FOREGROUND));
    if is_ios_liquid_glass() {
        base.glass_effect(GlassEffect::Regular)
            .backdrop_blur(px(20.0))
    } else if is_macos_liquid_glass() {
        base.glass_effect(GlassEffect::Regular)
            .backdrop_blur(px(24.0))
            .bg(move || t.color(POPOVER).opacity(0.76))
            .border(move || t.length(BORDER_WIDTH))
            .border_color(move || t.color(POPOVER_BORDER).opacity(0.5))
            .style_with(move |st| {
                st.shadow(nsh_shadow::box_shadows(
                    t,
                    nsh_shadow::level(t.number(POPOVER_SHADOW)),
                ))
            })
    } else {
        base.bg(move || t.color(POPOVER))
            .border(move || t.length(BORDER_WIDTH))
            .border_color(move || t.color(POPOVER_BORDER))
            .style_with(move |st| {
                st.shadow(nsh_shadow::box_shadows(
                    t,
                    nsh_shadow::level(t.number(POPOVER_SHADOW)),
                ))
            })
    }
}

/// Applies the strictly opaque reading or composing canvas surface token so message content and
/// QR codes never lose legibility over desktop wallpaper.
pub fn opaque_canvas(
    container: View,
    surface_override: impl Fn() -> Option<bool> + Copy + 'static,
) -> View {
    container
        .bg(move || match surface_override() {
            Some(true) => paper_light_bg(),
            Some(false) => paper_dark_bg(),
            None => canvas_bg(),
        })
        .text_color(move || match surface_override() {
            Some(true) => paper_light_fg(),
            Some(false) => paper_dark_fg(),
            None => canvas_fg(),
        })
}
