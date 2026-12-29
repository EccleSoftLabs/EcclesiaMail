//! Core styled UI controls wrapping `nsh_base` primitives with semantic OKLCH tokens.
//!
//! Feature screens compose exclusively from this module and [`super::overlays`], never styling
//! unstyled `nsh_base` controls directly or writing raw color literals.

use std::rc::Rc;

use ecclesiamail_core::UiIconPack;
use nsh_base::{
    ButtonElement, SelectElement, SelectEntry, SelectItem, SwitchElement, TabElement, TabsElement,
    button, input, select, switch, tab, tabs, theme,
};
use nsh_core::element::ImageSrc;
use nsh_core::platform::Appearance;
use nsh_core::prelude::*;
use nsh_ui::{SeparatorElement, separator as nsh_ui_separator};

use crate::theme::{
    Contrast, ThemeFamily, destructive_foreground, encrypted, encrypted_foreground, success,
    success_foreground, theme_of, vip, vip_foreground, warning, warning_foreground,
};
use crate::ui::glass::floating_popup_style;
use crate::ui::icons::{UiIcon, icon, icon_in_pack};
use crate::ui::motion::{with_press_motion, with_row_motion};
use crate::ui::overlays::ui_tooltip;

/// Semantic visual variant for buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonVariant {
    /// Principal default commit action on a surface (scarce: at most one per decision area).
    Primary,
    /// Quiet filled control for standard toolbar and secondary commands.
    #[default]
    Secondary,
    /// Bordered control with clear silhouette and neutral fill.
    Outline,
    /// Low-emphasis window-bar/toolbar action without resting fill.
    Ghost,
    /// Irreversible or warning destructive action.
    Danger,
}

/// Shared size scale driving height, horizontal padding, text size, icon size, gap, and radius.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlSize {
    /// Compact desktop toolbar and dense panel controls (`24pt`).
    Sm,
    /// Default desktop control height (`32pt`).
    #[default]
    Md,
    /// Comfortable onboarding and primary decision controls (`40pt`).
    Lg,
}

impl ControlSize {
    /// Control frame height in logical points.
    #[must_use]
    pub const fn height(self) -> f32 {
        match self {
            Self::Sm => 26.0,
            Self::Md => 32.0,
            Self::Lg => 40.0,
        }
    }

    /// Horizontal padding in logical points.
    #[must_use]
    pub const fn pad_x(self) -> f32 {
        match self {
            Self::Sm => 8.0,
            Self::Md => 12.0,
            Self::Lg => 16.0,
        }
    }

    /// Icon glyph size in logical points.
    #[must_use]
    pub const fn icon_pt(self) -> f32 {
        match self {
            Self::Sm => 14.0,
            Self::Md => 15.0,
            Self::Lg => 16.0,
        }
    }
}

/// Semantic badge tone. Ordinary metadata stays [`BadgeTone::Neutral`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BadgeTone {
    /// Muted neutral metadata pill.
    #[default]
    Neutral,
    /// Active emphasis pill.
    Primary,
    /// Verified / clean status (`SPF/DKIM/DMARC pass`, `https://`).
    Success,
    /// Caution / attention needed (`pre-flight warning`, `pending`).
    Warning,
    /// Security alert / insecure / destructive (`Punycode homograph`, `http://`).
    Danger,
    /// Cryptographic / encrypted channel status (`OHTTP`, `E2EE`, `Internal Only`).
    Encrypted,
    /// Priority VIP sender marker.
    Vip,
}

fn button_fg(variant: ButtonVariant) -> AdaptiveColor {
    match variant {
        ButtonVariant::Primary => theme().primary_foreground,
        ButtonVariant::Secondary => theme().secondary_foreground,
        ButtonVariant::Outline | ButtonVariant::Ghost => theme().foreground,
        ButtonVariant::Danger => destructive_foreground(),
    }
}

/// Styled semantic button wrapping `nsh_base::button()` with hover, press, focus-visible, and
/// disabled states driven strictly by theme tokens.
pub fn ui_button(
    label: impl IntoReactive<SharedString>,
    variant: ButtonVariant,
    size: ControlSize,
    leading_icon: Option<UiIcon>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let base = with_press_motion(
        button()
            .on_press(on_press)
            .min_h(px(size.height()))
            .px(px(size.pad_x()))
            .flex_row()
            .items_center()
            .justify_center()
            .gap_2()
            .rounded(px(6.0))
            .border_curve(BorderCurve::Continuous)
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .disabled_style(|s| s.opacity(0.45)),
        false,
    );

    let styled = match variant {
        ButtonVariant::Primary => base
            .bg(move || theme().primary)
            .hover(|s| s.bg(move || theme().primary.opacity(0.90)))
            .active(|s| s.bg(move || theme().primary.opacity(0.82))),
        ButtonVariant::Secondary => base
            .bg(move || theme().secondary)
            .hover(|s| s.bg(move || theme().accent))
            .active(|s| s.bg(move || theme().accent.opacity(0.85))),
        ButtonVariant::Outline => base
            .bg(move || theme().background)
            .border_1()
            .border_color(move || theme().border)
            .hover(|s| s.bg(move || theme().accent))
            .active(|s| s.bg(move || theme().muted)),
        ButtonVariant::Ghost => base
            .hover(|s| s.bg(move || theme().accent.opacity(0.70)))
            .active(|s| s.bg(move || theme().accent)),
        ButtonVariant::Danger => base
            .bg(move || theme().destructive)
            .hover(|s| s.bg(move || theme().destructive.opacity(0.90)))
            .active(|s| s.bg(move || theme().destructive.opacity(0.80))),
    };

    let fg = move || button_fg(variant);
    let label_el = match size {
        ControlSize::Sm => text(label)
            .text_xs()
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg),
        ControlSize::Md | ControlSize::Lg => text(label)
            .text_sm()
            .font_weight(FontWeight::MEDIUM)
            .text_color(fg),
    };

    styled
        .children(leading_icon.map(|k| icon(k, size.icon_pt(), fg)))
        .child(label_el)
}

/// Square icon-only button wrapping `nsh_base::button()` with mandatory `accessibility_label`
/// and automatic hover tooltip whenever a label is provided.
pub fn ui_icon_button(
    kind: UiIcon,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    size: ControlSize,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let dim = size.height();
    let label_fn = Rc::new(a11y_label);
    let label_a11y = Rc::clone(&label_fn);
    let label_tip = Rc::clone(&label_fn);
    let has_tip = label_fn().is_some();

    let btn = with_press_motion(
        button()
            .on_press(on_press)
            .selected(selected)
            .accessibility_label(move || label_a11y())
            .w(px(dim))
            .h(px(dim))
            .items_center()
            .justify_center()
            .rounded(px(6.0))
            .border_curve(BorderCurve::Continuous)
            .hover(|s| s.bg(move || theme().accent.opacity(0.75)))
            .active(|s| s.bg(move || theme().accent))
            .selected_style(|s| s.bg(move || theme().accent))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .disabled_style(|s| s.opacity(0.45))
            .child(icon(kind, size.icon_pt(), move || {
                if selected() {
                    theme().accent_foreground
                } else {
                    theme().foreground
                }
            })),
        true,
    );
    if has_tip {
        btn.tooltip(ui_tooltip(move || label_tip().unwrap_or_default()))
    } else {
        btn
    }
}

/// Styled single-line controlled text input wrapping `nsh_base::input()`.
pub fn ui_input(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    size: ControlSize,
) -> Input {
    input()
        .value(move || value.get())
        .on_change(move |next: &str| value.set(next.to_owned()))
        .placeholder(move || placeholder().to_string())
        .placeholder_color(|| color(theme().muted_foreground))
        .caret_color(|| color(theme().primary))
        .min_h(px(size.height()))
        .px(px(size.pad_x()))
        .text_sm()
        .text_color(move || theme().foreground)
        .rounded(px(6.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().background)
        .border_1()
        .border_color(move || theme().input)
        .focus(|s| s.border_color(move || theme().ring))
}

/// Styled single-line controlled text input with native OS spell check (`auto_correct(true)`).
pub fn ui_input_spellcheck(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    size: ControlSize,
) -> Input {
    ui_input(value, placeholder, size).auto_correct(true)
}

/// Styled multi-line text area wrapping `nsh_base::input().multiline(true)` with native OS spell
/// check (`auto_correct(true)`).
pub fn ui_textarea(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    min_height_pt: f32,
) -> Input {
    input()
        .multiline(true)
        .auto_correct(true)
        .value(move || value.get())
        .on_change(move |next: &str| value.set(next.to_owned()))
        .placeholder(move || placeholder().to_string())
        .placeholder_color(|| color(theme().muted_foreground))
        .caret_color(|| color(theme().primary))
        .min_h(px(min_height_pt))
        .p_3()
        .text_sm()
        .text_color(move || theme().foreground)
        .rounded(px(8.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().background)
        .border_1()
        .border_color(move || theme().input)
        .focus(|s| s.border_color(move || theme().ring))
}

/// Styled toggle switch wrapping `nsh_base::switch()` with explicit track and thumb styles.
pub fn ui_switch(
    checked: impl Fn() -> bool + Copy + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    on_change: impl Fn(&bool) + 'static,
) -> SwitchElement {
    switch()
        .checked(checked)
        .accessibility_label(a11y_label)
        .on_change(on_change)
        .flex_row()
        .items_center()
        .gap_2()
        .disabled_style(|s| s.opacity(0.45))
        .track_style(|s| {
            s.w(px(38.0))
                .h(px(22.0))
                .p(px(2.0))
                .rounded_full()
                .bg(move || theme().input)
                .transition_colors()
                .checked(|s| s.bg(move || theme().primary))
                .group_focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        })
        .thumb_style(|s| {
            s.size(px(18.0))
                .rounded_full()
                .bg(move || theme().background)
                .shadow_sm()
                .transition_transform()
                .checked(|s| s.translate_x(px(16.0)))
        })
}

/// Styled dropdown select wrapping `nsh_base::select()` with a chevron SVG trigger and unified
/// floating popup surface matching trigger width on desktop.
pub fn ui_select(
    items: Vec<SelectItem>,
    selected_value: impl Fn() -> Option<SharedString> + Copy + 'static,
    display_label: impl Fn() -> SharedString + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    on_change: impl Fn(&Option<SharedString>) + 'static,
) -> SelectElement {
    select()
        .items(items)
        .value(selected_value)
        .on_change(on_change)
        .accessibility_label(a11y_label)
        .offset(px(4.0))
        .popup_style(floating_popup_style)
        .item_class(
            "rounded-md px-2.5 py-1.5 text-sm text-popover-foreground \
             focus:bg-accent focus:text-accent-foreground selected:font-medium disabled:opacity-50",
        )
        .render_item(|entry: &SelectEntry| {
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(text(entry.title.clone()).text_sm())
        })
        .trigger(
            view()
                .min_h(px(32.0))
                .px_3()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .rounded(px(6.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().background)
                .border_1()
                .border_color(move || theme().input)
                .hover(|s| s.bg(move || theme().accent.opacity(0.5)))
                .child(
                    text(display_label)
                        .text_sm()
                        .text_color(move || theme().foreground),
                )
                .child(icon(UiIcon::ChevronDown, 14.0, move || {
                    theme().muted_foreground
                })),
        )
}

/// Styled horizontal tab strip wrapping `nsh_base::tabs()` with native sliding indicator.
pub fn ui_tabs() -> TabsElement {
    tabs()
        .flex_row()
        .items_center()
        .gap_1()
        .p_1()
        .rounded(px(8.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().muted)
        .indicator_style(|s| {
            s.top_1()
                .bottom_1()
                .rounded(px(6.0))
                .bg(move || theme().background)
                .shadow_sm()
        })
}

/// Single selectable tab button wrapping `nsh_base::tab()`.
pub fn ui_tab(
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> TabElement {
    tab()
        .selected(selected)
        .on_press(move |_: &()| on_press())
        .px_3()
        .py_1()
        .rounded(px(6.0))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if selected() {
                        theme().foreground
                    } else {
                        theme().muted_foreground
                    }
                }),
        )
}

/// Compact semantic status badge (4pt concentric radius).
pub fn ui_badge(
    label: impl IntoReactive<SharedString>,
    tone: BadgeTone,
    leading_icon: Option<UiIcon>,
) -> View {
    ui_badge_reactive(label, move || tone, leading_icon)
}

/// Compact semantic status badge whose [`BadgeTone`] updates reactively when state changes.
pub fn ui_badge_reactive(
    label: impl IntoReactive<SharedString>,
    tone: impl Fn() -> BadgeTone + Copy + 'static,
    leading_icon: Option<UiIcon>,
) -> View {
    let bg = move || match tone() {
        BadgeTone::Neutral => theme().muted,
        BadgeTone::Primary => theme().primary,
        BadgeTone::Success => success(),
        BadgeTone::Warning => warning(),
        BadgeTone::Danger => theme().destructive,
        BadgeTone::Encrypted => encrypted(),
        BadgeTone::Vip => vip(),
    };
    let fg = move || match tone() {
        BadgeTone::Neutral => theme().muted_foreground,
        BadgeTone::Primary => theme().primary_foreground,
        BadgeTone::Success => success_foreground(),
        BadgeTone::Warning => warning_foreground(),
        BadgeTone::Danger => destructive_foreground(),
        BadgeTone::Encrypted => encrypted_foreground(),
        BadgeTone::Vip => vip_foreground(),
    };

    view()
        .flex_row()
        .items_center()
        .gap_1()
        .px_2()
        .py_0p5()
        .rounded(px(4.0))
        .bg(bg)
        .children(leading_icon.map(|k| icon(k, 12.0, fg)))
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg),
        )
}

/// Miniature three-pane window preview (`sidebar` / `list` / `reader` + primary accent bar) so
/// users can judge a theme's surfaces at a glance.
pub fn ui_mini_theme_preview(
    sidebar_bg: impl Fn() -> AdaptiveColor + Copy + 'static,
    list_bg: impl Fn() -> AdaptiveColor + Copy + 'static,
    reader_bg: impl Fn() -> AdaptiveColor + Copy + 'static,
    primary_accent: impl Fn() -> AdaptiveColor + Copy + 'static,
    border_col: impl Fn() -> AdaptiveColor + Copy + 'static,
) -> View {
    view()
        .w(px(44.0))
        .h(px(28.0))
        .flex_row()
        .flex_shrink(0.0)
        .overflow_hidden()
        .rounded(px(5.0))
        .border_1()
        .border_color(border_col)
        .accessibility_elements_hidden(true)
        .child(
            view()
                .w(px(11.0))
                .h_full()
                .p(px(2.0))
                .gap(px(2.0))
                .bg(sidebar_bg)
                .border_e(px(1.0))
                .border_e_color(border_col)
                .child(view().w_full().h(px(3.0)).rounded_full().bg(primary_accent))
                .child(view().w(px(5.0)).h(px(2.0)).rounded_full().bg(border_col)),
        )
        .child(
            view()
                .w(px(13.0))
                .h_full()
                .p(px(2.0))
                .gap(px(2.0))
                .bg(list_bg)
                .border_e(px(1.0))
                .border_e_color(border_col)
                .child(
                    view()
                        .w_full()
                        .h(px(4.0))
                        .rounded(px(1.5))
                        .bg(move || primary_accent().opacity(0.35)),
                )
                .child(view().w(px(8.0)).h(px(2.0)).rounded_full().bg(border_col)),
        )
        .child(
            view()
                .flex_1()
                .h_full()
                .p(px(3.0))
                .gap(px(2.0))
                .bg(reader_bg)
                .child(
                    view()
                        .w(px(12.0))
                        .h(px(3.0))
                        .rounded_full()
                        .bg(primary_accent),
                )
                .child(view().w_full().h(px(2.0)).rounded_full().bg(border_col))
                .child(view().w(px(10.0)).h(px(2.0)).rounded_full().bg(border_col)),
        )
}

/// Miniature three-pane window preview bound directly to a built-in [`ThemeFamily`] and reactive
/// [`Contrast`] tier.
pub fn ui_theme_family_preview(
    family: &'static ThemeFamily,
    contrast: impl Fn() -> Contrast + Copy + 'static,
) -> View {
    let pick = move |sel: fn(&nsh_base::Theme) -> AdaptiveColor| {
        let colors = theme_of(family, contrast());
        let c = sel(&colors);
        match family.preferred_appearance {
            Some(Appearance::Light) => AdaptiveColor::from(c.light),
            Some(Appearance::Dark) => AdaptiveColor::from(c.dark),
            _ => c,
        }
    };
    let pick_canvas = move || {
        let colors = theme_of(family, contrast());
        let c = colors.color("canvas").unwrap_or(colors.card);
        match family.preferred_appearance {
            Some(Appearance::Light) => AdaptiveColor::from(c.light),
            Some(Appearance::Dark) => AdaptiveColor::from(c.dark),
            _ => c,
        }
    };
    ui_mini_theme_preview(
        move || pick(|t| t.sidebar),
        move || pick(|t| t.background),
        pick_canvas,
        move || pick(|t| t.primary),
        move || pick(|t| t.border),
    )
}

/// Selectable theme preview chip used in Settings so screens never import raw `nsh_base::button`.
/// Displays a clear active highlight and checkmark badge when `selected()` is true.
pub fn ui_theme_chip(
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    swatch: impl IntoElement,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    with_press_motion(
        button()
            .selected(selected)
            .on_press(on_press)
            .px_2p5()
            .py_1p5()
            .flex_row()
            .items_center()
            .gap_2()
            .rounded(px(8.0))
            .border_curve(BorderCurve::Continuous)
            .border_1()
            .border_color(move || {
                if selected() {
                    theme().primary
                } else {
                    theme().border
                }
            })
            .bg(move || {
                if selected() {
                    theme().accent.opacity(0.45)
                } else {
                    theme().background
                }
            })
            .hover(|s| s.bg(move || theme().accent.opacity(0.65)))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(swatch)
            .child(
                text(label)
                    .text_xs()
                    .style_when(selected, |s| s.font_weight(FontWeight::SEMIBOLD))
                    .text_color(move || theme().foreground),
            )
            .child(when(selected, move || {
                icon(UiIcon::Check, 13.0, move || theme().primary)
            })),
        false,
    )
}

/// Selectable application icon preview tile used in Settings so feature screens never import raw
/// `nsh_base::button`. Displays a `56x56` transparent RGBA icon preview, localized short label,
/// active border highlight, and primary `"Active"` badge when `selected()` is true.
pub fn ui_app_icon_tile(
    preview_uri: &'static str,
    short_label: impl IntoReactive<SharedString>,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    active_badge: impl Fn() -> SharedString + Copy + 'static,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    with_press_motion(
        button()
            .accessibility_label(a11y_label)
            .selected(selected)
            .on_press(on_press)
            .w(px(164.0))
            .h(px(128.0))
            .p_3()
            .gap_2()
            .items_center()
            .justify_center()
            .rounded(px(10.0))
            .border_curve(BorderCurve::Continuous)
            .border_1()
            .border_color(move || {
                if selected() {
                    theme().primary
                } else {
                    theme().border
                }
            })
            .bg(move || {
                if selected() {
                    theme().accent.opacity(0.45)
                } else {
                    theme().background
                }
            })
            .hover(|s| s.bg(move || theme().accent.opacity(0.65)))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(
                image(ImageSrc::from(SharedString::from(preview_uri)))
                    .w(px(56.0))
                    .h(px(56.0))
                    .object_fit(ResizeMode::Contain)
                    .accessibility_elements_hidden(true),
            )
            .child(
                text(short_label)
                    .text_xs()
                    .style_when(selected, |s| s.font_weight(FontWeight::SEMIBOLD))
                    .text_color(move || theme().foreground),
            )
            .child(
                view()
                    .h(px(20.0))
                    .items_center()
                    .justify_center()
                    .child(when(selected, move || {
                        ui_badge(active_badge, BadgeTone::Primary, None)
                    })),
            ),
        false,
    )
}

/// Selectable interface icon pack tile used in Settings -> Appearance with live preview icons
/// (hovering Kubai tiles animates their preview glyphs directly).
pub fn ui_icon_pack_tile(
    pack: UiIconPack,
    title: impl IntoReactive<SharedString>,
    description: impl IntoReactive<SharedString>,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    active_badge: impl Fn() -> SharedString + Copy + 'static,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let preview_tint = move || {
        if selected() {
            theme().primary
        } else {
            theme().foreground
        }
    };
    with_press_motion(
        button()
            .accessibility_label(a11y_label)
            .selected(selected)
            .on_press(on_press)
            .w(px(268.0))
            .p_3()
            .gap_2()
            .items_start()
            .rounded(px(10.0))
            .border_curve(BorderCurve::Continuous)
            .border_1()
            .border_color(move || {
                if selected() {
                    theme().primary
                } else {
                    theme().border
                }
            })
            .bg(move || {
                if selected() {
                    theme().accent.opacity(0.45)
                } else {
                    theme().background
                }
            })
            .hover(|s| s.bg(move || theme().accent.opacity(0.65)))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(
                view()
                    .w_full()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        text(title)
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || theme().foreground),
                    )
                    .child(when(selected, move || {
                        ui_badge(active_badge, BadgeTone::Primary, None)
                    })),
            )
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .py_1()
                    .child(icon_in_pack(pack, UiIcon::Inbox, 20.0, preview_tint))
                    .child(icon_in_pack(pack, UiIcon::Mail, 20.0, preview_tint))
                    .child(icon_in_pack(pack, UiIcon::Folder, 20.0, preview_tint))
                    .child(icon_in_pack(pack, UiIcon::Lock, 20.0, preview_tint))
                    .child(icon_in_pack(pack, UiIcon::Star, 20.0, preview_tint)),
            )
            .child(
                text(description)
                    .text_xs()
                    .text_color(move || theme().muted_foreground),
            ),
        false,
    )
}

/// Styled inline hyperlink button for Mode A email bodies with hover inspection and focus ring.
pub fn ui_inline_link(
    display_text: String,
    a11y_label: String,
    is_warning: bool,
    on_hover: impl Fn() + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .cursor(Cursor::Pointer)
        .accessibility_label(a11y_label)
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .on_mouse_enter(move |_: &MouseEvent| on_hover())
        .on_press(on_press)
        .child(
            text(display_text)
                .text_sm()
                .underline()
                .text_color(move || {
                    if is_warning {
                        theme().destructive
                    } else {
                        theme().primary
                    }
                }),
        )
}

/// Styled email-authored CTA button for Mode A `ButtonLink` nodes using data-driven email colors.
pub fn ui_email_cta_button(
    label: String,
    bg: AdaptiveColor,
    fg: AdaptiveColor,
    radius_pt: f32,
    on_hover: impl Fn() + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    button()
        .cursor(Cursor::Pointer)
        .self_start()
        .px_4()
        .py_2()
        .rounded(px(radius_pt.clamp(4.0, 20.0)))
        .bg(bg)
        .active(|s| s.opacity(0.86))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .on_mouse_enter(move |_: &MouseEvent| on_hover())
        .on_press(on_press)
        .child(
            text(label)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg),
        )
}

/// Surface container card (`10pt` radius, `card` background, single hairline `border`).
pub fn ui_card() -> View {
    view()
        .p_4()
        .gap_3()
        .rounded(px(10.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().card)
        .border_1()
        .border_color(move || theme().border)
}

/// Single hairline horizontal separator backed by `nsh_ui::separator()` and EcclesiaMail's
/// active theme `border` token.
#[must_use]
pub fn ui_separator() -> SeparatorElement {
    nsh_ui_separator()
}

/// Monogram avatar circle (`rounded-full`) tinted semantically from theme tokens.
pub fn ui_avatar(initials: impl IntoReactive<SharedString>, size_pt: f32) -> View {
    view()
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .rounded_full()
        .items_center()
        .justify_center()
        .bg(move || theme().accent)
        .child(
            text(initials)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().accent_foreground),
        )
}

fn avatar_tint_bg(seed: u64) -> AdaptiveColor {
    const HUE_OFFSETS: [f32; 8] = [0.0, 42.0, 88.0, 140.0, 192.0, 238.0, 286.0, 326.0];
    let idx = usize::try_from(seed % (HUE_OFFSETS.len() as u64)).unwrap_or(0);
    let angle = HUE_OFFSETS[idx];
    let base = theme().primary;
    let accent = theme().accent;
    AdaptiveColor::new(
        base.light.spin(angle).mix_oklab(accent.light, 0.25),
        base.dark.spin(angle).mix_oklab(accent.dark, 0.25),
    )
}

/// Monogram avatar circle deterministically tinted from `color_seed` using theme-derived hue
/// rotations (zero raw hex literals) with automatic WCAG-readable contrast on the initials.
pub fn ui_avatar_tinted(
    initials: impl IntoReactive<SharedString>,
    color_seed: impl Fn() -> u64 + Copy + 'static,
    size_pt: f32,
) -> View {
    view()
        .w(px(size_pt))
        .h(px(size_pt))
        .flex_shrink(0.0)
        .rounded_full()
        .items_center()
        .justify_center()
        .bg(move || avatar_tint_bg(color_seed()))
        .child(
            text(initials)
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || avatar_tint_bg(color_seed()).map(|c| c.readable_text())),
        )
}

/// Compact 6pt primary unread dot for crisp scannability in the conversation thread list.
#[must_use]
pub fn ui_unread_dot() -> View {
    view()
        .w(px(6.0))
        .h(px(6.0))
        .flex_shrink(0.0)
        .rounded_full()
        .bg(move || theme().primary)
        .accessibility_elements_hidden(true)
}

/// Consistent section heading (`role = Header`) for screen-reader landmark navigation.
pub fn ui_section_header(title: impl IntoReactive<SharedString>) -> Text {
    text(title)
        .role(AccessibilityRole::Header)
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(move || theme().muted_foreground)
}

/// Consistent navigation rail row with icon slot, label, optional count badge, and active tint.
pub fn ui_nav_row(
    kind: UiIcon,
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    badge_count: impl Fn() -> Option<usize> + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let fg = move || {
        if selected() {
            theme().sidebar_accent_foreground
        } else {
            theme().sidebar_foreground
        }
    };
    with_row_motion(
        button()
            .on_press(on_press)
            .selected(selected)
            .w_full()
            .min_h(px(32.0))
            .px_2()
            .py_1()
            .flex_row()
            .items_center()
            .gap_2()
            .rounded(px(6.0))
            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.60)))
            .active(|s| s.bg(move || theme().sidebar_accent))
            .selected_style(|s| s.bg(move || theme().sidebar_accent))
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(
                view()
                    .w(px(18.0))
                    .items_center()
                    .justify_center()
                    .child(icon(kind, 15.0, fg)),
            )
            .child(
                text(label)
                    .flex_1()
                    .min_w(px(0.0))
                    .number_of_lines(1)
                    .text_sm()
                    .text_color(fg),
            )
            .child(when(
                move || badge_count().is_some_and(|n| n > 0),
                move || {
                    view()
                        .px_1p5()
                        .py_0p5()
                        .rounded_full()
                        .bg(move || theme().muted)
                        .child(
                            text(move || badge_count().unwrap_or(0).to_string())
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        )
                },
            )),
    )
}

/// Structured empty-state region with centered icon, title, and helpful next step.
pub fn ui_empty_state(
    kind: UiIcon,
    title: impl IntoReactive<SharedString>,
    hint: impl IntoReactive<SharedString>,
) -> View {
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_3()
        .p_8()
        .child(
            view()
                .size(px(44.0))
                .rounded_full()
                .items_center()
                .justify_center()
                .bg(move || theme().muted)
                .child(icon(kind, 20.0, move || theme().muted_foreground)),
        )
        .child(
            text(title)
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(move || theme().foreground),
        )
        .child(
            text(hint)
                .text_sm()
                .text_color(move || theme().muted_foreground),
        )
}
