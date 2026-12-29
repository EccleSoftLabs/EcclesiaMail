//! Motion tokens, harmonic spring presets, and reduced-motion guards for EcclesiaMail.
//!
//! All transitions run on NSH's native UI thread (`opacity` and `transform` only) and collapse to
//! instant state changes whenever `reduce_motion()` is active.

use nsh_core::element::ComponentBuilder;
use nsh_core::prelude::*;
use nsh_core::{LayoutAnimation, LayoutTransition};

/// Fast hover/color wash duration in milliseconds.
pub const INSTANT_MS: f32 = 120.0;

/// Overlay entrance/exit and tactile press settle duration in milliseconds.
pub const FAST_MS: f32 = 160.0;

/// Selection slide, glyph swap, and structural collapse duration in milliseconds.
pub const BASE_MS: f32 = 240.0;

/// Unhurried modal or toast slide-in duration in milliseconds.
pub const SLOW_MS: f32 = 320.0;

/// Tactile press settle scale for standard buttons.
pub const PRESS_SCALE: f32 = 0.97;

/// Tactile press settle scale for compact square icon buttons.
pub const ICON_PRESS_SCALE: f32 = 0.95;

/// Structural harmonic spring (`k = 280, c = 30, m = 1`).
#[must_use]
pub fn structural_spring() -> Spring {
    Spring {
        stiffness: 280.0,
        damping: 30.0,
        mass: 1.0,
        ..Spring::default()
    }
}

/// Schedules a native structural layout animation before a user-triggered layout toggle
/// (such as collapsing the navigation rail or opening the Contact Dossier drawer).
///
/// Does nothing when the platform requests reduced motion.
pub fn animate_structural_layout() {
    if reduce_motion() {
        return;
    }
    animate_layout(LayoutAnimation::all(LayoutTransition::spring(
        structural_spring(),
    )));
}

/// Applies the app's layered color + press-scale motion to an interactive control, honoring
/// `reduce_motion()`.
pub fn with_press_motion<E: Styled + ComponentBuilder>(el: E, is_icon_button: bool) -> E {
    let scale = if is_icon_button {
        ICON_PRESS_SCALE
    } else {
        PRESS_SCALE
    };
    if reduce_motion() {
        el
    } else {
        el.transition_all()
            .duration(FAST_MS)
            .active(move |s| s.scale(scale))
    }
}

/// Applies subtle color-transition feedback to list rows and navigation items without scaling them.
pub fn with_row_motion<E: Styled>(el: E) -> E {
    if reduce_motion() {
        el
    } else {
        el.transition_colors().duration(INSTANT_MS)
    }
}
