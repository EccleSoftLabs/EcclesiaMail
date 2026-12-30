//! Searchable command palette and quick-dialog surfaces (`72px` from window top, `560px` wide,
//! `384px` max row viewport, live preview behind without an opaque scrim).
//!
//! All quick dialogs render as centered in-window [`dismissible_dialog`] overlays so `Escape` and
//! outside clicks always dismiss reliably and secondary dialogs never stack over the main window.

use std::cell::Cell;
use std::rc::Rc;

use nsh_base::{CommandElement, dialog, theme};
use nsh_core::keymap::When;
use nsh_core::prelude::*;
use nsh_ui::components::dialog::{
    DIALOG, DIALOG_BORDER, DIALOG_FOREGROUND, DIALOG_RADIUS, DIALOG_SHADOW,
};
use nsh_ui::foundation::shadow as nsh_shadow;
use nsh_ui::theme::{semantic::BORDER_WIDTH, theme as nsh_ui_theme};

use crate::i18n::current_direction;

/// Top offset for the centered command palette (`72px` from window top).
pub const PALETTE_TOP_OFFSET: Points = px(72.0);

/// Palette card width (`560px`).
pub const PALETTE_WIDTH: Points = px(560.0);

/// Test id on the transparent click-outside dismissal backdrop.
pub const BACKDROP_TEST_ID: &str = "dialog-backdrop";

/// Returns `false`: quick dialogs render as centered in-window overlays so Escape and
/// click-outside dismissal stay deterministic without stacking separate OS dialogs.
#[must_use]
pub const fn use_native_dialog_window() -> bool {
    false
}

/// Applies EcclesiaMail's palette styling to an `nsh_base::command()` element (`560px` wide,
/// `max-h-96` = `384px` max viewport height, driven by `nsh-ui` `dialog-*` tokens).
#[must_use]
pub fn style_command(list: CommandElement) -> CommandElement {
    let t = nsh_ui_theme();
    list.search_bar_class("flex-row items-center h-12 px-4 border-b border-border")
        .search_class("flex-1 text-base")
        .search_style(|s| {
            s.text_color(move || t.color(DIALOG_FOREGROUND))
                .placeholder_color(move || theme().muted_foreground)
                .caret_color(move || theme().primary)
        })
        .list_class("max-h-96 py-2")
        .group_class("px-4 pt-3 pb-1 text-xs text-muted-foreground")
        .item_class(
            "mx-2 px-3 py-2 rounded-md text-sm text-popover-foreground \
             focus:bg-accent focus:text-accent-foreground checked:font-medium",
        )
        .w(PALETTE_WIDTH)
        .bg(move || t.color(DIALOG))
        .rounded(move || t.length(DIALOG_RADIUS))
        .border_curve(BorderCurve::Continuous)
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(DIALOG_BORDER))
        .style_with(move |s| {
            s.shadow(nsh_shadow::box_shadows(
                t,
                nsh_shadow::level(t.number(DIALOG_SHADOW)),
            ))
        })
}

/// Wraps modal card content inside EcclesiaMail's elevated dialog frame driven by `nsh-ui`'s
/// `dialog-*` tokens (`dialog-radius`, `dialog-border`, `dialog-shadow`).
#[must_use]
pub fn dialog_card(content: View) -> View {
    let t = nsh_ui_theme();
    content
        .overflow_hidden()
        .bg(move || t.color(DIALOG))
        .text_color(move || t.color(DIALOG_FOREGROUND))
        .rounded(move || t.length(DIALOG_RADIUS))
        .border_curve(BorderCurve::Continuous)
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(DIALOG_BORDER))
        .style_with(move |s| {
            s.shadow(nsh_shadow::box_shadows(
                t,
                nsh_shadow::level(t.number(DIALOG_SHADOW)),
            ))
        })
}

/// Where an in-window modal card sits inside the window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DialogPlacement {
    /// Horizontally centered `top` points below the window top edge.
    Centered {
        /// Vertical offset from the top edge.
        top: Points,
    },
}

impl DialogPlacement {
    fn wrap(self, content: impl IntoElement) -> View {
        let positioned = match self {
            Self::Centered { top } => view().flex_1().items_center().pt(top),
        };
        positioned
            .pointer_events(PointerEvents::BoxNone)
            .child(view().pointer_events(PointerEvents::Auto).child(content))
    }
}

/// Renders a dismissible modal dialog (no heavy scrim so live theme previews remain visible).
pub fn dismissible_dialog(
    label: String,
    placement: DialogPlacement,
    cancel: impl Fn() + Copy + 'static,
    content: impl IntoElement,
) -> AnyElement {
    dismissible_dialog_inner(label, placement, Rc::new(cancel), content.into_element())
}

fn dismissible_dialog_inner(
    label: String,
    placement: DialogPlacement,
    cancel: Rc<dyn Fn()>,
    content: AnyElement,
) -> AnyElement {
    let dismissed = Rc::new(Cell::new(false));
    let dismiss_once = Rc::new(move || {
        if !dismissed.replace(true) {
            cancel();
        }
    });
    let in_fields = KeyOptions {
        when: When::Always,
        ..KeyOptions::default()
    };
    let cancel_key = Rc::clone(&dismiss_once);
    let cancel_dialog = Rc::clone(&dismiss_once);
    let cancel_backdrop = Rc::clone(&dismiss_once);
    on_key_with("escape", in_fields, move |_| cancel_key());
    dialog()
        .label(label)
        .animation(if reduce_motion() {
            ModalAnimation::None
        } else {
            ModalAnimation::Fade
        })
        .on_cancel(move || cancel_dialog())
        .child(
            view()
                .flex_1()
                .relative()
                .direction(current_direction)
                .child(
                    view()
                        .test_id(BACKDROP_TEST_ID)
                        .absolute()
                        .inset_0()
                        .focusable(false)
                        .on_press(move || cancel_backdrop()),
                )
                .child(placement.wrap(content)),
        )
        .into_element()
}

/// Hosts a lazily constructed quick dialog (`Command` palette, live Theme Picker, etc.) as a
/// centered `72px`-top in-window dismissible overlay so Escape and click-outside always dismiss
/// cleanly without OS dialog window stacking.
pub fn list_dialog_lazy<E: IntoElement + 'static>(
    label: String,
    cancel: impl Fn() + Copy + 'static,
    build: impl Fn() -> E + 'static,
) -> AnyElement {
    dismissible_dialog_inner(
        label,
        DialogPlacement::Centered {
            top: PALETTE_TOP_OFFSET,
        },
        Rc::new(cancel),
        build().into_element(),
    )
}
