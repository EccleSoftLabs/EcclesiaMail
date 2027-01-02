//! Core styled UI controls backed by `nsh-ui` (`0.2.0`) and EcclesiaMail's semantic OKLCH
//! design tokens.
//!
//! Feature screens compose exclusively from this module and [`super::overlays`], sharing one
//! consistent `nsh-ui` control height scale, spacing rhythm, radius ladder, focus ring, press
//! feedback, and elevation hierarchy without raw color literals.

use std::rc::Rc;

use ecclesiamail_core::UiIconPack;
use nsh_base::{
    ButtonElement as BaseButtonElement, SelectItem, TabElement, TabsElement, button, tab, tabs,
    theme,
};
use nsh_core::element::ImageSrc;
use nsh_core::platform::Appearance;
use nsh_core::prelude::*;
use nsh_ui::components::button::{
    BUTTON_DEFAULT_FOREGROUND, BUTTON_DESTRUCTIVE_FOREGROUND, BUTTON_GHOST_FOREGROUND,
    BUTTON_OUTLINE_FOREGROUND, BUTTON_SECONDARY_FOREGROUND,
};
use nsh_ui::components::card::{CARD_BORDER, CARD_GAP, CARD_PADDING, CARD_RADIUS, CARD_SHADOW};
use nsh_ui::components::tabs::{
    TABS_LIST, TABS_LIST_BORDER, TABS_LIST_PADDING, TABS_LIST_RADIUS, TABS_TRIGGER_FOREGROUND,
    TABS_TRIGGER_PADDING_X, TABS_TRIGGER_RADIUS, TABS_TRIGGER_SELECTED,
    TABS_TRIGGER_SELECTED_BORDER, TABS_TRIGGER_SELECTED_FOREGROUND, TABS_TRIGGER_SELECTED_SHADOW,
};
use nsh_ui::foundation::shadow as nsh_shadow;
use nsh_ui::theme::{
    semantic::{BORDER_WIDTH, CARD, CARD_FOREGROUND, RADIUS_LG, RADIUS_MD},
    theme as nsh_ui_theme,
};
use nsh_ui::{
    AlertElement, AlertVariant, BadgeElement, BadgeVariant, ButtonElement,
    ButtonVariant as NshButtonVariant, EmptyElement, EmptyMediaVariant, InputElement, KbdElement,
    NumberInputElement, ProgressElement, SelectElement, SelectValue, SeparatorElement,
    Size as NshSize, SpinnerElement, SwitchElement, TextareaElement, alert as nsh_ui_alert,
    alert_description, alert_title, badge as nsh_ui_badge, button as nsh_ui_button,
    empty as nsh_ui_empty, empty_description, empty_header, empty_media, empty_title,
    input as nsh_ui_input, kbd as nsh_ui_kbd, number_input as nsh_ui_number_input,
    progress as nsh_ui_progress, select as nsh_ui_select, separator as nsh_ui_separator,
    spinner as nsh_ui_spinner, switch as nsh_ui_switch, textarea as nsh_ui_textarea,
};

use crate::state::AppStore;
use crate::theme::{
    Contrast, ThemeFamily, destructive_foreground, encrypted, encrypted_foreground, theme_of, vip,
    vip_foreground,
};
use crate::ui::icons::{
    UiIcon, icon, monochrome_icon, sized_icon, sized_icon_in_pack, sized_icon_tinted,
};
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

impl ButtonVariant {
    const fn to_nsh_ui(self) -> NshButtonVariant {
        match self {
            Self::Primary => NshButtonVariant::Default,
            Self::Secondary => NshButtonVariant::Secondary,
            Self::Outline => NshButtonVariant::Outline,
            Self::Ghost => NshButtonVariant::Ghost,
            Self::Danger => NshButtonVariant::Destructive,
        }
    }
}

/// Shared size scale driving height, horizontal padding, text size, icon size, gap, and radius,
/// aligned directly to `nsh_ui::Size` (`28 / 32 / 36pt` desktop, `36 / 40 / 48pt` touch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlSize {
    /// Compact desktop toolbar and dense panel controls (`nsh_ui::Size::Sm`).
    Sm,
    /// Default desktop control height (`nsh_ui::Size::Md`).
    #[default]
    Md,
    /// Comfortable onboarding and primary decision controls (`nsh_ui::Size::Lg`).
    Lg,
}

impl ControlSize {
    /// Maps this size directly to [`nsh_ui::Size`].
    #[must_use]
    pub const fn to_nsh_ui(self) -> NshSize {
        match self {
            Self::Sm => NshSize::Sm,
            Self::Md => NshSize::Md,
            Self::Lg => NshSize::Lg,
        }
    }

    /// Control frame height in logical points (`nsh-ui` desktop scale).
    #[must_use]
    pub const fn height(self) -> f32 {
        match self {
            Self::Sm => 28.0,
            Self::Md => 32.0,
            Self::Lg => 36.0,
        }
    }

    /// Horizontal padding in logical points (`nsh-ui` desktop scale).
    #[must_use]
    pub const fn pad_x(self) -> f32 {
        match self {
            Self::Sm => 12.0,
            Self::Md => 16.0,
            Self::Lg => 24.0,
        }
    }

    /// Icon glyph size in logical points (`nsh-ui` icon scale, normalized for clear legibility).
    #[must_use]
    pub const fn icon_pt(self) -> f32 {
        match self {
            Self::Sm => 16.0,
            Self::Md => 19.0,
            Self::Lg => 20.0,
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
    let t = nsh_ui_theme();
    match variant {
        ButtonVariant::Primary => t.color(BUTTON_DEFAULT_FOREGROUND),
        ButtonVariant::Secondary => t.color(BUTTON_SECONDARY_FOREGROUND),
        ButtonVariant::Outline => t.color(BUTTON_OUTLINE_FOREGROUND),
        ButtonVariant::Ghost => t.color(BUTTON_GHOST_FOREGROUND),
        ButtonVariant::Danger => t.color(BUTTON_DESTRUCTIVE_FOREGROUND),
    }
}

/// Styled semantic button with an explicit leading icon size (`icon_pt`), backed by
/// `nsh_ui::button()` with unified heights, focus ring, press sink, and Kubai / Classic icons.
pub fn ui_button_icon_sized(
    label: impl IntoReactive<SharedString>,
    variant: ButtonVariant,
    size: ControlSize,
    leading_icon: Option<UiIcon>,
    icon_pt: f32,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let fg = move || button_fg(variant);
    let solid_fill = matches!(variant, ButtonVariant::Primary | ButtonVariant::Danger);
    nsh_ui_button()
        .variant(variant.to_nsh_ui())
        .size(size.to_nsh_ui())
        .on_press(move |_: &nsh_ui::PressEvent| on_press())
        .children(leading_icon.map(|k| {
            if solid_fill {
                monochrome_icon(k, icon_pt, fg).into_element()
            } else {
                icon(k, icon_pt, fg).into_element()
            }
        }))
        .child(text(label))
}

/// Styled semantic button backed by `nsh_ui::button()` with unified heights, icon spacing,
/// focus ring, outline shadow, active press sink, and Kubai / Classic icon support.
pub fn ui_button(
    label: impl IntoReactive<SharedString>,
    variant: ButtonVariant,
    size: ControlSize,
    leading_icon: Option<UiIcon>,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_button_icon_sized(label, variant, size, leading_icon, size.icon_pt(), on_press)
}

/// Square icon-only button with an explicit glyph size (`icon_pt`) and a custom vivid color
/// when `colored_icons` is enabled (falling back to neutral foreground in monochrome mode).
pub fn ui_tinted_icon_button(
    kind: UiIcon,
    icon_pt: f32,
    custom_color: impl Fn() -> AdaptiveColor + Copy + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    size: ControlSize,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_tinted_icon_button_reactive(
        kind,
        move || icon_pt,
        custom_color,
        a11y_label,
        size,
        selected,
        on_press,
    )
}

/// Square icon-only button whose glyph size tracks a reactive closure (for example
/// `store.ui_icon_size`) with a custom vivid color when `colored_icons` is enabled.
pub fn ui_tinted_icon_button_reactive(
    kind: UiIcon,
    icon_pt: impl Fn() -> f32 + Copy + 'static,
    custom_color: impl Fn() -> AdaptiveColor + Copy + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    size: ControlSize,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let label_fn = Rc::new(a11y_label);
    let label_a11y = Rc::clone(&label_fn);
    let label_tip = Rc::clone(&label_fn);
    let has_tip = label_fn().is_some();

    let btn = nsh_ui_button()
        .variant(NshButtonVariant::Ghost)
        .size(size.to_nsh_ui())
        .icon_only(true)
        .selected(selected)
        .accessibility_label(move || label_a11y())
        .on_press(move |_: &nsh_ui::PressEvent| on_press())
        .child(sized_icon_tinted(kind, icon_pt, custom_color, move || {
            if selected() {
                theme().accent_foreground
            } else {
                theme().foreground
            }
        }));
    if has_tip {
        btn.tooltip(ui_tooltip(move || label_tip().unwrap_or_default()))
    } else {
        btn
    }
}

/// Square icon-only button with an explicit glyph size (`icon_pt`) backed by
/// `nsh_ui::button().variant(Ghost).icon_only(true)` with mandatory `accessibility_label` and
/// automatic `nsh_ui::tooltip()` hover hint.
pub fn ui_icon_button_sized(
    kind: UiIcon,
    icon_pt: f32,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    size: ControlSize,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    let label_fn = Rc::new(a11y_label);
    let label_a11y = Rc::clone(&label_fn);
    let label_tip = Rc::clone(&label_fn);
    let has_tip = label_fn().is_some();

    let btn = nsh_ui_button()
        .variant(NshButtonVariant::Ghost)
        .size(size.to_nsh_ui())
        .icon_only(true)
        .selected(selected)
        .accessibility_label(move || label_a11y())
        .on_press(move |_: &nsh_ui::PressEvent| on_press())
        .child(icon(kind, icon_pt, move || {
            if selected() {
                theme().accent_foreground
            } else {
                theme().foreground
            }
        }));
    if has_tip {
        btn.tooltip(ui_tooltip(move || label_tip().unwrap_or_default()))
    } else {
        btn
    }
}

/// Square icon-only button backed by `nsh_ui::button().variant(Ghost).icon_only(true)` with
/// mandatory `accessibility_label` and automatic `nsh_ui::tooltip()` hover hint.
pub fn ui_icon_button(
    kind: UiIcon,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    size: ControlSize,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> ButtonElement {
    ui_icon_button_sized(kind, size.icon_pt(), a11y_label, size, selected, on_press)
}

/// Converts an `f32` setting into a clean 2-decimal-place `f64` so controlled `NumberInput`
/// comparisons stay exact without binary float drift (for example `26.1_f32 -> 26.1_f64`).
#[must_use]
pub fn clean_f32_to_f64(value: f32) -> f64 {
    (f64::from(value) * 100.0).round() / 100.0
}

/// Formats a decimal number cleanly without trailing `.0` (`26.0 -> "26"`, `26.1 -> "26.1"`,
/// `26.15 -> "26.15"`).
#[must_use]
pub fn format_compact_decimal(value: f64) -> String {
    let rounded = (value * 100.0).round() / 100.0;
    let formatted = format!("{rounded:.2}");
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Styled decimal-capable numeric input backed by `nsh_ui::number_input()`.
///
/// Users can directly type arbitrary integer or decimal values (such as `26.1`, `14.5`, or
/// `105.5`) or step with `-`/`+` buttons and Up/Down keys. Out-of-range intermediate keystrokes
/// are never clobbered mid-edit and automatically clamp to `[min, max]` on Enter or blur.
#[allow(
    clippy::too_many_arguments,
    reason = "reusable numeric control binds value, bounds, step, suffix, placeholder, size, label, and commit callback"
)]
pub fn ui_number_input(
    value: impl Fn() -> Option<f64> + Copy + 'static,
    min: f64,
    max: f64,
    step: f64,
    suffix: Option<&'static str>,
    placeholder: Option<SharedString>,
    size: ControlSize,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    on_commit: impl Fn(f64) + Copy + 'static,
) -> NumberInputElement {
    let mut el = nsh_ui_number_input()
        .size(size.to_nsh_ui())
        .controls_right(Some(false))
        .value(value)
        .min(Some(min))
        .max(Some(max))
        .step(step)
        .accessibility_label(a11y_label)
        .on_change(move |next: &Option<f64>| {
            if let Some(v) = *next
                && v.is_finite()
                && v >= min
                && v <= max
            {
                on_commit((v * 100.0).round() / 100.0);
            }
        })
        .on_submit(move |next: &Option<f64>| {
            if let Some(v) = *next
                && v.is_finite()
            {
                on_commit((v.clamp(min, max) * 100.0).round() / 100.0);
            }
        });
    if let Some(ph) = placeholder {
        el = el.placeholder(move || Some(ph.clone()));
    }
    if let Some(unit) = suffix {
        el = el.suffix(text(unit).text_xs().tabular_nums());
    }
    el
}

/// Optional decimal-capable numeric input paired with a one-click reset button that reverts the
/// setting back to its style default (`None`), used across Settings -> Advanced.
#[allow(
    clippy::too_many_arguments,
    reason = "optional override control binds value, bounds, step, suffix, placeholder, labels, commit, and clear handlers"
)]
pub fn ui_optional_number_input(
    value: impl Fn() -> Option<f64> + Copy + 'static,
    min: f64,
    max: f64,
    step: f64,
    suffix: Option<&'static str>,
    placeholder: SharedString,
    reset_label: impl Fn() -> Option<SharedString> + Copy + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    test_id: &'static str,
    on_commit: impl Fn(f64) + Copy + 'static,
    on_clear: impl Fn() + Copy + 'static,
) -> View {
    view()
        .flex_row()
        .items_center()
        .gap_1p5()
        .child(
            ui_number_input(
                value,
                min,
                max,
                step,
                suffix,
                Some(placeholder),
                ControlSize::Md,
                a11y_label,
                on_commit,
            )
            .w(px(158.0))
            .test_id(test_id),
        )
        .child(when(
            move || value().is_some(),
            move || {
                ui_icon_button_sized(
                    UiIcon::Undo,
                    16.0,
                    reset_label,
                    ControlSize::Md,
                    || false,
                    on_clear,
                )
                .test_id(&format!("{test_id}-reset"))
            },
        ))
}

/// Styled single-line controlled text input backed by `nsh_ui::input()`.
pub fn ui_input(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    size: ControlSize,
) -> InputElement {
    nsh_ui_input()
        .size(size.to_nsh_ui())
        .value(move || Some(SharedString::from(value.get())))
        .on_change(move |next: &String| value.set(next.clone()))
        .placeholder(move || Some(placeholder()))
}

/// Styled single-line controlled text input backed by `nsh_ui::input()` with native OS spell
/// check enabled.
pub fn ui_input_spellcheck(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    size: ControlSize,
) -> InputElement {
    ui_input(value, placeholder, size).auto_correct(Some(true))
}

/// Styled multi-line text area backed by `nsh_ui::textarea()` with native OS spell check enabled.
pub fn ui_textarea(
    value: Signal<String>,
    placeholder: impl Fn() -> SharedString + 'static,
    min_height_pt: f32,
) -> TextareaElement {
    nsh_ui_textarea()
        .size(NshSize::Md)
        .auto_correct(Some(true))
        .value(move || Some(SharedString::from(value.get())))
        .on_change(move |next: &String| value.set(next.clone()))
        .placeholder(move || Some(placeholder()))
        .min_h(px(min_height_pt))
}

/// Styled toggle switch backed by `nsh_ui::switch()` with thumb-stretch press physics, RTL
/// travel, and focus ring.
pub fn ui_switch(
    checked: impl Fn() -> bool + Copy + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    on_change: impl Fn(&bool) + 'static,
) -> SwitchElement {
    nsh_ui_switch()
        .checked(checked)
        .accessibility_label(a11y_label)
        .on_change(on_change)
}

/// Styled dropdown select backed by `nsh_ui::select()` with unified field trigger (`NshSize::Md`
/// matching `control-height`), trailing chevron, checkmark selection rows, and anchored popup.
pub fn ui_select<M>(
    items: impl nsh_core::element::IntoProp<Vec<SelectItem>, M>,
    selected_value: impl Fn() -> Option<SharedString> + Copy + 'static,
    display_label: impl Fn() -> SharedString + 'static,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    on_change: impl Fn(&Option<SharedString>) + 'static,
) -> SelectElement {
    nsh_ui_select()
        .items(items)
        .size(NshSize::Md)
        .value(move || SelectValue::Controlled(selected_value()))
        .placeholder(move || Some(display_label()))
        .accessibility_label(a11y_label)
        .cover(Some(false))
        .placement(Placement::Bottom)
        .align(Align::End)
        .on_change(on_change)
}

/// Styled horizontal tab strip driven directly by `nsh-ui`'s `Tabs` surface, border, padding,
/// radius, and indicator shadow tokens so every visual style (`Showcase`, `Sharp`, `Crisp`, etc.)
/// reshapes tab strips consistently.
pub fn ui_tabs() -> TabsElement {
    let t = nsh_ui_theme();
    tabs()
        .flex_row()
        .items_center()
        .gap_1()
        .p(move || t.length(TABS_LIST_PADDING))
        .rounded(move || t.length(TABS_LIST_RADIUS))
        .border_curve(BorderCurve::Continuous)
        .bg(move || t.color(TABS_LIST))
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(TABS_LIST_BORDER))
        .indicator_style(move |s| {
            s.top(move || t.length(TABS_LIST_PADDING))
                .bottom(move || t.length(TABS_LIST_PADDING))
                .rounded(move || t.length(TABS_TRIGGER_RADIUS).max(px(0.0)))
                .bg(move || t.color(TABS_TRIGGER_SELECTED))
                .border(move || t.length(BORDER_WIDTH))
                .border_color(move || t.color(TABS_TRIGGER_SELECTED_BORDER))
                .style_with(move |st| {
                    st.shadow(nsh_shadow::box_shadows(
                        t,
                        nsh_shadow::level(t.number(TABS_TRIGGER_SELECTED_SHADOW)),
                    ))
                })
        })
}

/// Single selectable tab button driven by `nsh-ui`'s `TabsTrigger` radius, padding, and foreground
/// tokens.
pub fn ui_tab(
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> TabElement {
    let t = nsh_ui_theme();
    tab()
        .selected(selected)
        .on_press(move |_: &()| on_press())
        .px(move || t.length(TABS_TRIGGER_PADDING_X))
        .py_1()
        .rounded(move || t.length(TABS_TRIGGER_RADIUS).max(px(0.0)))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(
            text(label)
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || {
                    if selected() {
                        t.color(TABS_TRIGGER_SELECTED_FOREGROUND)
                    } else {
                        t.color(TABS_TRIGGER_FOREGROUND)
                    }
                }),
        )
}

fn badge_variant_for(tone: BadgeTone) -> BadgeVariant {
    match tone {
        BadgeTone::Neutral => BadgeVariant::Secondary,
        BadgeTone::Primary => BadgeVariant::Default,
        BadgeTone::Success => BadgeVariant::Success,
        BadgeTone::Warning => BadgeVariant::Warning,
        BadgeTone::Danger => BadgeVariant::Destructive,
        BadgeTone::Encrypted => BadgeVariant::Info,
        BadgeTone::Vip => BadgeVariant::Warning,
    }
}

fn badge_icon_tint(tone: BadgeTone) -> AdaptiveColor {
    match tone {
        BadgeTone::Neutral => theme().secondary_foreground,
        BadgeTone::Primary => theme().primary_foreground,
        BadgeTone::Success => crate::theme::success(),
        BadgeTone::Warning => crate::theme::warning(),
        BadgeTone::Danger => destructive_foreground(),
        BadgeTone::Encrypted => encrypted_foreground(),
        BadgeTone::Vip => vip_foreground(),
    }
}

/// Compact semantic status badge backed by `nsh_ui::badge()`.
pub fn ui_badge(
    label: impl IntoReactive<SharedString>,
    tone: BadgeTone,
    leading_icon: Option<UiIcon>,
) -> BadgeElement {
    ui_badge_reactive(label, move || tone, leading_icon)
}

/// Compact semantic status badge backed by `nsh_ui::badge()` whose [`BadgeTone`] updates
/// reactively when state changes.
pub fn ui_badge_reactive(
    label: impl IntoReactive<SharedString>,
    tone: impl Fn() -> BadgeTone + Copy + 'static,
    leading_icon: Option<UiIcon>,
) -> BadgeElement {
    let icon_fg = move || badge_icon_tint(tone());
    let base = nsh_ui_badge()
        .variant(move || badge_variant_for(tone()))
        .children(leading_icon.map(|k| monochrome_icon(k, 15.0, icon_fg)))
        .child(text(label));
    // Preserve distinctive encrypted/VIP semantic colors when requested while keeping nsh-ui
    // pill geometry, typography, and truncation intact.
    base.style_when(
        move || matches!(tone(), BadgeTone::Encrypted),
        |s| s.bg(encrypted).text_color(encrypted_foreground),
    )
    .style_when(
        move || matches!(tone(), BadgeTone::Vip),
        |s| s.bg(vip).text_color(vip_foreground),
    )
}

/// Progress indicator backed by `nsh_ui::progress()` with smooth motion and reduced-motion safety.
pub fn ui_progress(
    value: f32,
    indeterminate: bool,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
) -> ProgressElement {
    nsh_ui_progress()
        .value(value)
        .indeterminate(indeterminate)
        .accessibility_label(a11y_label)
}

/// Animated loading spinner backed by `nsh_ui::spinner()`.
#[must_use]
pub fn ui_spinner(size: ControlSize) -> SpinnerElement {
    nsh_ui_spinner().size(Some(size.to_nsh_ui()))
}

/// Styled keyboard shortcut keycap backed by `nsh_ui::kbd()`.
pub fn ui_kbd(shortcut: impl IntoReactive<SharedString>) -> KbdElement {
    nsh_ui_kbd().child(text(shortcut))
}

/// Inline status alert surface backed by `nsh_ui::alert()`.
pub fn ui_alert(
    variant: AlertVariant,
    title: impl IntoReactive<SharedString>,
    description: impl IntoReactive<SharedString>,
) -> AlertElement {
    nsh_ui_alert()
        .variant(variant)
        .child(alert_title().child(text(title)))
        .child(alert_description().child(text(description)))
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

/// Selectable theme preview chip used in Settings with `nsh-ui` radius and surface tokens.
pub fn ui_theme_chip(
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    swatch: impl IntoElement,
    on_press: impl Fn() + 'static,
) -> BaseButtonElement {
    let t = nsh_ui_theme();
    with_press_motion(
        button()
            .selected(selected)
            .on_press(on_press)
            .px_2p5()
            .py_1p5()
            .flex_row()
            .items_center()
            .gap_2()
            .rounded(move || t.length(RADIUS_MD))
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
                icon(UiIcon::Check, 16.0, move || theme().primary)
            })),
        false,
    )
}

/// Selectable application icon preview tile used in Settings with `nsh-ui` radius, spacing, and
/// active badge treatment.
pub fn ui_app_icon_tile(
    preview_uri: &'static str,
    short_label: impl IntoReactive<SharedString>,
    a11y_label: impl Fn() -> Option<SharedString> + 'static,
    active_badge: impl Fn() -> SharedString + Copy + 'static,
    selected: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> BaseButtonElement {
    let t = nsh_ui_theme();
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
            .rounded(move || t.length(RADIUS_LG))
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
) -> BaseButtonElement {
    let t = nsh_ui_theme();
    let icon_size_sig = use_context::<AppStore>().map(|s| s.ui_icon_size);
    let icon_size = move || icon_size_sig.map_or(26.0, |sig| sig.get());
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
            .rounded(move || t.length(RADIUS_LG))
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
                    .child(sized_icon_in_pack(
                        pack,
                        UiIcon::Inbox,
                        icon_size,
                        preview_tint,
                    ))
                    .child(sized_icon_in_pack(
                        pack,
                        UiIcon::Mail,
                        icon_size,
                        preview_tint,
                    ))
                    .child(sized_icon_in_pack(
                        pack,
                        UiIcon::Folder,
                        icon_size,
                        preview_tint,
                    ))
                    .child(sized_icon_in_pack(
                        pack,
                        UiIcon::Lock,
                        icon_size,
                        preview_tint,
                    ))
                    .child(sized_icon_in_pack(
                        pack,
                        UiIcon::Star,
                        icon_size,
                        preview_tint,
                    )),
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
) -> BaseButtonElement {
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
) -> BaseButtonElement {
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

/// Surface container card driven directly by `nsh-ui`'s `Card` tokens (`card-padding`,
/// `card-gap`, `card-radius`, `card-border`, `card-shadow`, `border-width`).
pub fn ui_card() -> View {
    let t = nsh_ui_theme();
    view()
        .p(move || t.length(CARD_PADDING))
        .gap(move || t.length(CARD_GAP))
        .rounded(move || t.length(CARD_RADIUS))
        .border_curve(BorderCurve::Continuous)
        .bg(move || t.color(CARD))
        .text_color(move || t.color(CARD_FOREGROUND))
        .border(move || t.length(BORDER_WIDTH))
        .border_color(move || t.color(CARD_BORDER))
        .style_with(move |s| {
            s.shadow(nsh_shadow::box_shadows(
                t,
                nsh_shadow::level(t.number(CARD_SHADOW)),
            ))
        })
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

/// Monogram avatar deterministically tinted from `color_seed` using theme-derived hue rotations
/// with a custom corner radius (`rounded(px(radius_pt))`, continuous corner curve), crisp `3px`
/// optical inset sizing (`40px` box -> `34px` inner box -> `24.5px` bold letters), and automatic
/// WCAG-readable contrast on the initials.
pub fn ui_avatar_tinted_rounded(
    initials: impl IntoReactive<SharedString>,
    color_seed: impl Fn() -> u64 + Copy + 'static,
    size_pt: f32,
    radius_pt: f32,
) -> View {
    let inset_pt = if size_pt >= 38.0 {
        3.0
    } else if size_pt >= 30.0 {
        2.5
    } else {
        2.0
    };
    let inner_pt = (size_pt - 2.0 * inset_pt).max(12.0);
    let font_pt = if size_pt >= 30.0 {
        (inner_pt * 0.72).clamp(13.0, 26.0)
    } else {
        (inner_pt * 0.62).clamp(10.0, 14.0)
    };
    let label = text(initials)
        .text_size(px(font_pt))
        .line_height(px(inner_pt))
        .font_weight(if size_pt >= 30.0 {
            FontWeight::BOLD
        } else {
            FontWeight::SEMIBOLD
        })
        .text_color(move || avatar_tint_bg(color_seed()).map(|c| c.readable_text()));
    view()
        .w(px(size_pt))
        .h(px(size_pt))
        .p(px(inset_pt))
        .overflow_hidden()
        .flex_shrink(0.0)
        .rounded(px(radius_pt))
        .border_curve(BorderCurve::Continuous)
        .items_center()
        .justify_center()
        .bg(move || avatar_tint_bg(color_seed()))
        .border_1()
        .border_color(move || theme().border.opacity(0.28))
        .child(label)
}

/// Monogram avatar circle deterministically tinted from `color_seed` using theme-derived hue
/// rotations (zero raw hex literals) with automatic WCAG-readable contrast on the initials.
pub fn ui_avatar_tinted(
    initials: impl IntoReactive<SharedString>,
    color_seed: impl Fn() -> u64 + Copy + 'static,
    size_pt: f32,
) -> View {
    ui_avatar_tinted_rounded(initials, color_seed, size_pt, size_pt / 2.0)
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

/// Consistent navigation rail row accepting any custom leading visual (standard icon,
/// user-colored folder icon, colored label dot, or disclosure chevron) while enforcing uniform
/// geometry, spacing, active highlight, and focus ring across the sidebar.
pub fn ui_nav_row_custom_icon(
    leading: impl IntoElement,
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    badge_count: impl Fn() -> Option<usize> + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> BaseButtonElement {
    let t = nsh_ui_theme();
    let app_ctx = use_context::<AppStore>();
    let icon_size_sig = app_ctx.map(|s| s.ui_icon_size);
    let theme_sig = app_ctx.map(|s| s.theme_choice);
    let icon_size = move || icon_size_sig.map_or(26.0, |sig| sig.get());
    let row_pad_y = move || {
        theme_sig.map_or(6.0, |sig| {
            sig.get().look.advanced.effective_sidebar_row_pad_y()
        })
    };
    let icon_gap = move || {
        theme_sig.map_or(10.0, |sig| {
            sig.get().look.advanced.effective_sidebar_icon_gap()
        })
    };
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
            .min_h(move || px((icon_size() + row_pad_y() * 2.0).max(28.0)))
            .ps(px(6.0))
            .pe_2p5()
            .py(move || px(row_pad_y()))
            .flex_row()
            .items_center()
            .gap(move || px(icon_gap()))
            .rounded(move || t.length(RADIUS_MD))
            .border_curve(BorderCurve::Continuous)
            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.60)))
            .active(|s| s.bg(move || theme().sidebar_accent))
            .selected_style(|s| s.bg(move || theme().sidebar_accent))
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(
                view()
                    .w(move || px(icon_size()))
                    .h(move || px(icon_size()))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .child(leading),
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

/// Consistent navigation rail row with user-configurable icon size (`26px` default), label,
/// optional count badge, and active tint aligned to `nsh-ui` radius and sidebar tokens (shared by
/// the main left rail and Settings sidebar).
pub fn ui_nav_row(
    kind: UiIcon,
    label: impl IntoReactive<SharedString>,
    selected: impl Fn() -> bool + Copy + 'static,
    badge_count: impl Fn() -> Option<usize> + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> BaseButtonElement {
    let icon_size_sig = use_context::<AppStore>().map(|s| s.ui_icon_size);
    let icon_size = move || icon_size_sig.map_or(26.0, |sig| sig.get());
    let fg = move || {
        if selected() {
            theme().sidebar_accent_foreground
        } else {
            theme().sidebar_foreground
        }
    };
    ui_nav_row_custom_icon(
        sized_icon(kind, icon_size, fg),
        label,
        selected,
        badge_count,
        on_press,
    )
}

/// Compact icon-only navigation rail item for `SidebarMode::Compact` showing only the icon,
/// optional unread indicator dot, active highlight, and hover tooltip without visible text labels.
pub fn ui_nav_icon_row(
    kind: UiIcon,
    label: impl Fn() -> SharedString + 'static,
    selected: impl Fn() -> bool + Copy + 'static,
    badge_count: impl Fn() -> Option<usize> + Copy + 'static,
    show_dot: impl Fn() -> bool + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> BaseButtonElement {
    let t = nsh_ui_theme();
    let app_ctx = use_context::<AppStore>();
    let icon_size_sig = app_ctx.map(|s| s.ui_icon_size);
    let theme_sig = app_ctx.map(|s| s.theme_choice);
    let icon_size = move || icon_size_sig.map_or(26.0, |sig| sig.get());
    let row_pad_y = move || {
        theme_sig.map_or(6.0, |sig| {
            sig.get().look.advanced.effective_sidebar_row_pad_y()
        })
    };
    let fg = move || {
        if selected() {
            theme().sidebar_accent_foreground
        } else {
            theme().sidebar_foreground
        }
    };
    let label_rc = Rc::new(label);
    let label_a11y = Rc::clone(&label_rc);
    let label_tip = Rc::clone(&label_rc);
    with_row_motion(
        button()
            .on_press(on_press)
            .selected(selected)
            .accessibility_label(move || Some(label_a11y()))
            .tooltip(ui_tooltip(move || {
                let base = label_tip();
                match badge_count().filter(|&n| n > 0) {
                    Some(n) => SharedString::from(format!("{base} ({n})")),
                    None => base,
                }
            }))
            .w_full()
            .min_h(move || px((icon_size() + row_pad_y() * 2.0).max(32.0)))
            .py(move || px(row_pad_y()))
            .relative()
            .items_center()
            .justify_center()
            .rounded(move || t.length(RADIUS_MD))
            .border_curve(BorderCurve::Continuous)
            .hover(|s| s.bg(move || theme().sidebar_accent.opacity(0.60)))
            .active(|s| s.bg(move || theme().sidebar_accent))
            .selected_style(|s| s.bg(move || theme().sidebar_accent))
            .focus_visible(|s| {
                s.outline(px(2.0))
                    .outline_color(move || theme().sidebar_ring)
            })
            .child(
                view()
                    .w(move || px(icon_size()))
                    .h(move || px(icon_size()))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .child(sized_icon(kind, icon_size, fg)),
            )
            .child(when(
                move || badge_count().is_some_and(|n| n > 0) || show_dot(),
                move || {
                    view()
                        .absolute()
                        .top(px(4.0))
                        .end(px(6.0))
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded_full()
                        .bg(move || theme().primary)
                        .accessibility_elements_hidden(true)
                },
            )),
    )
}

/// Structured empty-state region backed by `nsh_ui::empty()` with centered icon media, title,
/// and muted description.
pub fn ui_empty_state(
    kind: UiIcon,
    title: impl IntoReactive<SharedString>,
    hint: impl IntoReactive<SharedString>,
) -> EmptyElement {
    nsh_ui_empty().child(
        empty_header()
            .child(empty_media().variant(EmptyMediaVariant::Icon).child(icon(
                kind,
                22.0,
                move || theme().muted_foreground,
            )))
            .child(empty_title().child(text(title)))
            .child(empty_description().child(text(hint))),
    )
}
