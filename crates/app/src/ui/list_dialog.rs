//! Searchable command palette and quick-dialog surfaces (`72px` from window top, `560px` wide,
//! `384px` max row viewport, live preview behind without an opaque scrim).
//!
//! All quick dialogs render as centered in-window [`dismissible_dialog`] overlays so `Escape` and
//! outside clicks always dismiss reliably and secondary dialogs never stack over the main window.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::OnceLock;

use nsh_base::{CommandElement, button, dialog, theme};
use nsh_core::element::{ImageSrc, svg};
use nsh_core::keymap::When;
use nsh_core::prelude::*;
use nsh_ui::components::dialog::{DIALOG, DIALOG_BORDER, DIALOG_FOREGROUND, DIALOG_SHADOW};
use nsh_ui::foundation::shadow as nsh_shadow;
use nsh_ui::theme::{semantic::BORDER_WIDTH, theme as nsh_ui_theme};

use crate::i18n::current_direction;
use crate::ui::overlays::ui_tooltip;

/// Outer corner radius of pop-up dialogs (`17px`), concentrically matched to the `22px`
/// (`r = 11px`) circular close button at `6px` uniform corner gap (`11 + 6 = 17px`).
pub const DIALOG_CORNER_RADIUS: f32 = 17.0;

/// Visible diameter of the circular top-right dialog close button (`22px`, radius `11px`).
pub const DIALOG_CLOSE_DIAMETER: f32 = 22.0;

/// Uniform gap (`6px`) between the circular close button and the pop-up's top, right, and 45 deg
/// corner edges (`r = 11px + gap = 6px => R = 17px`).
pub const DIALOG_CORNER_GAP: f32 = 6.0;

/// Header vertical padding (`7px` top / `7px` bottom; combined with `34px` minimum height).
pub const DIALOG_HEADER_PAD_Y: f32 = 7.0;

/// Body horizontal padding (`13px`) shared across dialog headers and bodies.
pub const DIALOG_BODY_PAD_X: f32 = 13.0;

/// Body vertical padding (`8px` top, `10px` bottom for balanced optical grounding).
pub const DIALOG_BODY_PAD_Y: f32 = 8.0;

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
        .rounded(px(DIALOG_CORNER_RADIUS))
        .border_curve(BorderCurve::Circular)
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(DIALOG_BORDER))
        .style_with(move |s| {
            s.shadow(nsh_shadow::box_shadows(
                t,
                nsh_shadow::level(t.number(DIALOG_SHADOW)),
            ))
        })
}

/// Wraps modal card content inside EcclesiaMail's elevated dialog frame with exact `17px`
/// circular outer corner radius (concentric with the `22px` close circle at `6px` gap) and
/// `nsh-ui`'s `dialog-*` surface/border/shadow tokens.
#[must_use]
pub fn dialog_card(content: View) -> View {
    let t = nsh_ui_theme();
    content
        .relative()
        .overflow_hidden()
        .bg(move || t.color(DIALOG))
        .text_color(move || t.color(DIALOG_FOREGROUND))
        .rounded(px(DIALOG_CORNER_RADIUS))
        .border_curve(BorderCurve::Circular)
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(DIALOG_BORDER))
        .style_with(move |s| {
            s.shadow(nsh_shadow::box_shadows(
                t,
                nsh_shadow::level(t.number(DIALOG_SHADOW)),
            ))
        })
}

fn dialog_close_x_source() -> ImageSrc {
    static X_MARK: OnceLock<ImageSrc> = OnceLock::new();
    X_MARK
        .get_or_init(|| {
            ImageSrc::svg_markup(
                r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 6.5 17.5 17.5"/><path d="M17.5 6.5 6.5 17.5"/></svg>"#,
            )
        })
        .clone()
}

/// Circular `22px` (`r = 11px`) close button matching EcclesiaMail's concentric dialog frame,
/// with a `4px` expanded pointer target (`30x30px` click area) and zero outer visual margin.
pub fn dialog_close_inline_button(on_press: impl Fn() + 'static) -> impl IntoElement {
    button()
        .test_id("dialog-close-btn")
        .w(px(DIALOG_CLOSE_DIAMETER))
        .h(px(DIALOG_CLOSE_DIAMETER))
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .rounded_full()
        .hit_slop(EdgeInsets::all(px(4.0)))
        .bg(move || theme().muted_foreground.opacity(0.14))
        .border_1()
        .border_color(move || theme().muted_foreground.opacity(0.55))
        .hover(|s| {
            s.bg(move || theme().accent)
                .border_color(move || theme().foreground.opacity(0.45))
        })
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .accessibility_label(move || Some(SharedString::from(t!("viewport.close"))))
        .tooltip(ui_tooltip(move || SharedString::from(t!("viewport.close"))))
        .on_press(on_press)
        .child(
            svg(dialog_close_x_source())
                .w(px(11.0))
                .h(px(11.0))
                .flex_shrink(0.0)
                .text_color(move || theme().muted_foreground)
                .accessibility_elements_hidden(true),
        )
}

/// Corner-pinned circular `22px` (`r = 11px`) close button anchored at exact `top: 6px, end: 6px`
/// inside any `dialog_card(...)` (`17px` outer corner radius => exact concentric arc match).
pub fn dialog_close_button(on_press: impl Fn() + 'static) -> View {
    view()
        .absolute()
        .top(px(DIALOG_CORNER_GAP))
        .end(px(DIALOG_CORNER_GAP))
        .z_index(15)
        .child(dialog_close_inline_button(on_press))
}

/// Compact full-width dialog header strip (`min-h: 34px`, `py: 7px`, `ps: 13px`, `pe: 40px`)
/// reserving exact clearance for [`dialog_close_button`] without adding dead top margin.
#[must_use]
pub fn dialog_header(leading: impl IntoElement) -> View {
    view()
        .w_full()
        .min_w(px(0.0))
        .min_h(px(DIALOG_CLOSE_DIAMETER + DIALOG_CORNER_GAP * 2.0))
        .ps(px(DIALOG_BODY_PAD_X))
        .pe(px(DIALOG_CLOSE_DIAMETER + DIALOG_CORNER_GAP + 12.0))
        .py(px(DIALOG_HEADER_PAD_Y))
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(leading)
}

/// Standard dialog body container (`px: 13px`, `pt: 8px`, `pb: 10px`) placed directly below the
/// edge-to-edge header separator.
#[must_use]
pub fn dialog_body() -> View {
    view()
        .w_full()
        .min_w(px(0.0))
        .px(px(DIALOG_BODY_PAD_X))
        .pt(px(DIALOG_BODY_PAD_Y))
        .pb(px(DIALOG_BODY_PAD_Y + 2.0))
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
