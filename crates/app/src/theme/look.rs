//! Official `nsh-ui` Theme Studio (`https://ui.nsh.dev/customize`) visual style presets,
//! corner radius overrides, control density, and menu surface/accent token composers.
//!
//! Layers cleanly over any of EcclesiaMail's color palettes so every combination of
//! `(Color Theme, Visual Style, Corner Radius, Control Density, Menu Style, Menu Accent, Contrast)`
//! parses into zero-ignored `nsh_base::Theme` design tokens at runtime.

use ecclesiamail_core::{
    AdvancedThemeOverrides, UiControlHeight, UiDensity, UiMenuAccent, UiMenuStyle, UiRadius,
    UiStyle,
};
use serde_json::{Map, Value};

use crate::theme::palette::Contrast;

/// Complete `nsh-ui` visual Look configuration applied alongside a color palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LookConfig {
    /// Selected visual style preset (`Showcase` by default).
    pub style: UiStyle,
    /// Corner radius override (`Large` / `16px` by default).
    pub radius: UiRadius,
    /// Control height & spacing density (`Default` or `Compact`).
    pub density: UiDensity,
    /// Optional explicit base control height (`StyleDefault` = `32px` for Showcase).
    pub control_height: UiControlHeight,
    /// Floating menu & popover surface treatment (`Solid`, `Inverted`, `Translucent`, etc.).
    pub menu_style: UiMenuStyle,
    /// Menu focus/hover accent emphasis (`Subtle` or `Bold`).
    pub menu_accent: UiMenuAccent,
    /// Advanced `theme.json` token and sidebar layout spacing overrides.
    pub advanced: AdvancedThemeOverrides,
}

fn put(map: &mut Map<String, Value>, pairs: &[(&str, &str)]) {
    for &(k, v) in pairs {
        map.insert(k.to_owned(), Value::String(v.to_owned()));
    }
}

/// Applies the `LookConfig` token overlay directly onto `cssVars.{theme,light,dark}` maps.
pub(crate) fn apply_look_tokens(
    look: LookConfig,
    contrast: Contrast,
    theme_vars: &mut Map<String, Value>,
    light_vars: &mut Map<String, Value>,
    dark_vars: &mut Map<String, Value>,
) {
    let explicit_radius = look.radius.seed_px();
    apply_style_preset(
        look.style,
        explicit_radius.is_none(),
        theme_vars,
        light_vars,
        dark_vars,
    );

    if let Some(radius_px) = explicit_radius {
        // Explicit radius overrides style-fixed corner radii so every component derives its
        // corners proportionally from `--radius` (matching Theme Studio's `Large` = `16px` export).
        for key in [
            "button-radius",
            "toggle-radius",
            "filter-chip-radius",
            "input-radius",
            "card-radius",
            "alert-radius",
            "toast-radius",
            "item-radius",
            "popover-radius",
            "dialog-radius",
            "tabs-list-radius",
            "tabs-trigger-radius",
            "tabs-metric-radius",
            "tabs-outline-radius",
            "tooltip-radius",
            "badge-radius",
            "checkbox-radius",
            "avatar-radius",
            "progress-radius",
            "switch-radius",
            "scrollbar-thumb-radius",
            "field-choice-card-radius",
            "menu-item-radius",
        ] {
            theme_vars.remove(key);
        }
        theme_vars.insert("radius".to_owned(), Value::String(format!("{radius_px}px")));
    }

    if look.density == UiDensity::Compact {
        put(
            theme_vars,
            &[
                ("spacing", "3px"),
                ("control-height", "28px"),
                ("card-padding", "12px"),
                ("card-gap", "4px"),
                ("dialog-padding", "18px"),
            ],
        );
    }

    if let Some(height_px) = look.control_height.height_px() {
        theme_vars.insert(
            "control-height".to_owned(),
            Value::String(format!("{height_px}px")),
        );
    }

    apply_menu_style(look.menu_style, light_vars, dark_vars);
    apply_menu_accent(look.menu_accent, light_vars, dark_vars);
    apply_advanced_overrides(look.advanced, theme_vars, light_vars, dark_vars);

    // High-contrast mode (WCAG AAA) always keeps visible borders on cards, inputs, and dialogs.
    if contrast == Contrast::High {
        for side in [&mut *light_vars, &mut *dark_vars] {
            put(
                side,
                &[
                    ("card-border", "var(--border)"),
                    ("input-border", "var(--input)"),
                    ("checkbox-border", "var(--input)"),
                    ("radio-group-item-border", "var(--input)"),
                    ("dialog-border", "var(--border)"),
                    ("popover-border", "var(--border)"),
                ],
            );
        }
    }
}

fn format_decimal(value: u16, divisor: u16) -> String {
    let whole = value / divisor;
    let frac = value % divisor;
    if frac == 0 {
        whole.to_string()
    } else if divisor == 10 {
        format!("{whole}.{frac}")
    } else {
        let trimmed = format!("{frac:02}").trim_end_matches('0').to_owned();
        format!("{whole}.{trimmed}")
    }
}

fn apply_advanced_overrides(
    adv: AdvancedThemeOverrides,
    theme_vars: &mut Map<String, Value>,
    light_vars: &mut Map<String, Value>,
    dark_vars: &mut Map<String, Value>,
) {
    let mut set_theme = |key: &str, val: String| {
        theme_vars.insert(key.to_owned(), Value::String(val));
    };
    if let Some(v) = adv.spacing_px {
        set_theme("spacing", format!("{}px", v.clamp_range(2.0, 8.0)));
    }
    if let Some(v) = adv.card_padding_px {
        set_theme("card-padding", format!("{}px", v.clamp_range(6.0, 32.0)));
    }
    if let Some(v) = adv.card_gap_px {
        let clamped = v.clamp_range(2.0, 24.0);
        set_theme("card-gap", format!("{clamped}px"));
        set_theme(
            "card-header-gap",
            format!("{}px", clamped.clamp_range(2.0, 12.0)),
        );
    }
    if let Some(v) = adv.dialog_padding_px {
        set_theme("dialog-padding", format!("{}px", v.clamp_range(12.0, 40.0)));
    }
    if let Some(v) = adv.menu_padding_px {
        set_theme("menu-padding", format!("{}px", v.clamp_range(2.0, 14.0)));
    }
    if let Some(v) = adv.button_padding_x_px {
        set_theme(
            "button-padding-x-md",
            format!("{}px", v.clamp_range(8.0, 28.0)),
        );
    }
    if let Some(v) = adv.tabs_list_padding_px {
        set_theme(
            "tabs-list-padding",
            format!("{}px", v.clamp_range(0.0, 8.0)),
        );
    }
    if let Some(tenths) = adv.border_width_tenths {
        let s = format_decimal(u16::from(tenths.clamp(0, 30)), 10);
        set_theme("border-width", format!("{s}px"));
    }
    if let Some(level) = adv.card_shadow {
        set_theme("card-shadow", level.min(4).to_string());
    }
    if let Some(level) = adv.popover_shadow {
        set_theme("popover-shadow", level.min(4).to_string());
    }
    if let Some(level) = adv.input_shadow {
        let s = level.min(1).to_string();
        set_theme("input-shadow", s.clone());
        set_theme("button-outline-shadow", s.clone());
        set_theme("toggle-outline-shadow", s.clone());
        set_theme("checkbox-shadow", s.clone());
        set_theme("switch-shadow", s.clone());
        set_theme("radio-group-item-shadow", s);
    }
    if let Some(visible) = adv.card_border_visible {
        let val = if visible {
            "var(--border)"
        } else {
            "transparent"
        };
        light_vars.insert("card-border".to_owned(), Value::String(val.to_owned()));
        dark_vars.insert("card-border".to_owned(), Value::String(val.to_owned()));
    }
    if let Some(w) = adv.ring_width_px {
        set_theme("ring-width", format!("{}px", w.clamp_range(1.0, 4.0)));
    }
    if let Some(h) = adv.icon_stroke_hundredths {
        set_theme("icon-stroke-width", format_decimal(h.clamp(100, 300), 100));
    }
    if let Some(v) = adv.text_control_px {
        set_theme("text-control", format!("{}px", v.clamp_range(11.0, 18.0)));
    }
    if let Some(v) = adv.card_title_font_size_px {
        set_theme(
            "card-title-font-size",
            format!("{}px", v.clamp_range(13.0, 28.0)),
        );
    }
    if let Some(v) = adv.dialog_title_font_size_px {
        set_theme(
            "dialog-title-font-size",
            format!("{}px", v.clamp_range(14.0, 30.0)),
        );
    }
    if let Some(w) = adv.button_font_weight {
        set_theme("button-font-weight", w.clamp(300, 700).to_string());
    }
    if let Some(ms) = adv.duration_ms {
        set_theme("duration", format!("{}", ms.clamp_range(0.0, 500.0)));
    }
    if let Some(h) = adv.scale_active_hundredths {
        set_theme("scale-active", format_decimal(h.clamp(90, 100), 100));
    }
    if let Some(ms) = adv.tooltip_delay_ms {
        set_theme("tooltip-delay", format!("{}", ms.clamp_range(0.0, 1000.0)));
    }
    let bool_str = |b: bool| if b { "1" } else { "0" }.to_owned();
    if let Some(b) = adv.menu_item_icon_visible {
        set_theme("menu-item-icon-visible", bool_str(b));
    }
    if let Some(b) = adv.menu_group_separator_visible {
        set_theme("menu-group-separator-visible", bool_str(b));
    }
    if let Some(b) = adv.menu_shortcut_visible {
        set_theme("menu-shortcut-visible", bool_str(b));
    }
    if let Some(b) = adv.input_clear_button_visible {
        set_theme("input-clear-button-visible", bool_str(b));
    }
    if let Some(b) = adv.link_hover_underline {
        set_theme("link-hover-underline", bool_str(b));
    }
    if let Some(b) = adv.table_row_stripe_visible {
        set_theme("table-row-stripe-visible", bool_str(b));
    }
    if let Some(pos) = adv.toast_placement {
        set_theme("toast-placement", pos.min(5).to_string());
    }
}

fn apply_style_preset(
    style: UiStyle,
    include_style_radii: bool,
    theme_vars: &mut Map<String, Value>,
    light_vars: &mut Map<String, Value>,
    dark_vars: &mut Map<String, Value>,
) {
    match style {
        UiStyle::Classic => {
            // Library baseline proportions (`radius: 10px` from `nsh-base` default theme).
        }
        UiStyle::Showcase => {
            put(
                theme_vars,
                &[
                    ("control-height", "32px"),
                    ("button-padding-x-md", "16px"),
                    ("button-font-weight", "400"),
                    ("card-padding", "14px"),
                    ("card-gap", "6px"),
                    ("card-header-gap", "6px"),
                    ("card-title-font-size", "21px"),
                    ("card-shadow", "3"),
                    ("menu-padding", "6px"),
                    ("popover-shadow", "4"),
                    ("dialog-padding", "13px"),
                    ("dialog-title-font-size", "24px"),
                    ("tabs-list-padding", "3px"),
                    ("tabs-trigger-font-weight", "400"),
                    ("tabs-trigger-selected-shadow", "1"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("switch-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "12px"),
                        ("button-radius", "9999px"),
                        ("toggle-radius", "9999px"),
                        ("filter-chip-radius", "9999px"),
                        ("input-radius", "12px"),
                        ("card-radius", "28px"),
                        ("alert-radius", "18px"),
                        ("toast-radius", "18px"),
                        ("item-radius", "14px"),
                        ("popover-radius", "18px"),
                        ("dialog-radius", "28px"),
                        ("tabs-list-radius", "9999px"),
                        ("tabs-metric-radius", "18px"),
                        ("tooltip-radius", "8px"),
                    ],
                );
            }
            let shared = [
                ("card-border", "transparent"),
                (
                    "input-border",
                    "color-mix(in oklab, var(--muted-foreground) 75%, transparent)",
                ),
                (
                    "checkbox-border",
                    "color-mix(in oklab, var(--muted-foreground) 75%, transparent)",
                ),
                (
                    "radio-group-item-border",
                    "color-mix(in oklab, var(--muted-foreground) 75%, transparent)",
                ),
                (
                    "button-default-hover",
                    "color-mix(in oklab, var(--primary) 95%, #ffffff)",
                ),
                ("button-outline", "transparent"),
                ("button-outline-foreground", "var(--button-link-foreground)"),
                ("button-outline-border", "var(--button-link-foreground)"),
                ("button-outline-hover", "var(--primary)"),
                (
                    "button-outline-hover-foreground",
                    "var(--primary-foreground)",
                ),
                ("toggle-pressed", "var(--foreground)"),
                ("toggle-pressed-foreground", "var(--background)"),
                ("switch-thumb", "#ffffff"),
                ("switch-checked-thumb", "#ffffff"),
                ("dialog", "var(--popover)"),
                ("sheet", "var(--popover)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            // Fall back to `var(--primary)` when a color palette does not set a distinct link hue.
            if !light_vars.contains_key("button-link-foreground") {
                light_vars.insert(
                    "button-link-foreground".to_owned(),
                    Value::String("var(--primary)".to_owned()),
                );
            }
            if !dark_vars.contains_key("button-link-foreground") {
                dark_vars.insert(
                    "button-link-foreground".to_owned(),
                    Value::String("var(--primary)".to_owned()),
                );
            }
            put(
                light_vars,
                &[
                    ("input-background", "var(--card)"),
                    ("checkbox", "var(--card)"),
                    ("radio-group-item", "var(--card)"),
                    ("tabs-trigger-selected", "var(--card)"),
                ],
            );
            put(
                dark_vars,
                &[
                    ("input-background", "var(--muted)"),
                    ("checkbox", "var(--muted)"),
                    ("radio-group-item", "var(--muted)"),
                    (
                        "tabs-trigger-selected",
                        "color-mix(in oklab, var(--foreground) 22%, transparent)",
                    ),
                ],
            );
        }
        UiStyle::Nsh => {
            put(
                theme_vars,
                &[
                    ("control-height", "36px"),
                    ("button-padding-x-xs", "10px"),
                    ("button-font-weight", "400"),
                    ("card-padding", "28px"),
                    ("card-title-font-size", "18px"),
                    ("card-shadow", "0"),
                    ("font-weight-semibold", "500"),
                    ("menu-padding", "6px"),
                    ("ring-opacity", "1"),
                    ("ring-width", "1px"),
                    ("tabs-list-padding", "2px"),
                    ("tabs-trigger-padding-x", "12px"),
                    ("tabs-trigger-selected-shadow", "1"),
                    ("toggle-padding-x-md", "10px"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("switch-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "10px"),
                        ("alert-radius", "16px"),
                        ("button-radius", "9999px"),
                        ("card-radius", "28px"),
                        ("checkbox-radius", "4px"),
                        ("dialog-radius", "28px"),
                        ("filter-chip-radius", "9999px"),
                        ("input-radius", "8px"),
                        ("popover-radius", "14px"),
                        ("tabs-list-radius", "9999px"),
                        ("tabs-metric-radius", "20px"),
                        ("toast-radius", "16px"),
                        ("toggle-radius", "9999px"),
                    ],
                );
            }
            let shared = [
                ("avatar-fallback", "var(--secondary)"),
                ("badge-destructive-foreground", "var(--destructive)"),
                ("badge-outline-foreground", "var(--muted-foreground)"),
                ("badge-secondary", "var(--secondary)"),
                ("badge-secondary-foreground", "var(--muted-foreground)"),
                (
                    "button-destructive",
                    "color-mix(in oklab, var(--destructive) 8%, transparent)",
                ),
                ("button-destructive-foreground", "var(--destructive)"),
                (
                    "button-destructive-hover",
                    "color-mix(in oklab, var(--destructive) 13%, transparent)",
                ),
                ("button-ghost-foreground", "var(--muted-foreground)"),
                ("card-border", "transparent"),
                ("checkbox-checked", "var(--foreground)"),
                ("checkbox-checked-foreground", "var(--background)"),
                ("combobox-chip", "var(--secondary)"),
                ("dialog", "var(--popover)"),
                ("empty-media", "var(--secondary)"),
                ("field-choice-card-checked-border", "var(--foreground)"),
                ("filter-chip-applied", "var(--secondary)"),
                ("item-media", "var(--secondary)"),
                ("radio-group-item-dot", "var(--foreground)"),
                ("sheet", "var(--popover)"),
                ("slider-range", "var(--foreground)"),
                ("slider-thumb", "#ffffff"),
                ("stepper-indicator", "var(--secondary)"),
                ("switch-thumb", "#ffffff"),
                ("switch-checked-thumb", "#ffffff"),
                ("tabs-metric-indicator", "var(--foreground)"),
                ("tabs-outline-selected-border", "var(--foreground)"),
                ("tabs-trigger-foreground", "var(--muted-foreground)"),
                ("toggle-foreground", "var(--muted-foreground)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    (
                        "badge-destructive",
                        "color-mix(in oklab, var(--destructive) 10%, transparent)",
                    ),
                    ("button-outline", "var(--card)"),
                    (
                        "button-outline-border",
                        "color-mix(in oklab, var(--foreground) 20%, transparent)",
                    ),
                    ("checkbox", "var(--card)"),
                    ("input-background", "var(--card)"),
                    ("kbd", "var(--muted)"),
                    ("radio-group-item", "var(--card)"),
                    (
                        "slider-track",
                        "color-mix(in oklab, var(--foreground) 12%, transparent)",
                    ),
                    ("tabs-list", "var(--muted)"),
                    ("tabs-trigger-selected", "var(--card)"),
                    ("toggle-outline", "var(--card)"),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--foreground) 12%, transparent)",
                    ),
                ],
            );
            put(
                dark_vars,
                &[
                    (
                        "badge-destructive",
                        "color-mix(in oklab, var(--destructive) 15%, transparent)",
                    ),
                    ("button-outline", "var(--secondary)"),
                    (
                        "button-outline-border",
                        "color-mix(in oklab, var(--foreground) 16%, transparent)",
                    ),
                    ("checkbox", "var(--background)"),
                    ("input-background", "var(--background)"),
                    (
                        "kbd",
                        "color-mix(in oklab, var(--foreground) 12%, transparent)",
                    ),
                    ("radio-group-item", "var(--background)"),
                    (
                        "slider-track",
                        "color-mix(in oklab, var(--foreground) 14%, transparent)",
                    ),
                    ("tabs-list", "var(--muted)"),
                    ("tabs-trigger-selected", "var(--secondary)"),
                    ("toggle-outline", "var(--secondary)"),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--foreground) 22%, transparent)",
                    ),
                ],
            );
        }
        UiStyle::Market => {
            put(
                theme_vars,
                &[
                    ("button-font-weight", "600"),
                    ("button-padding-x-md", "20px"),
                    ("card-header-gap", "4px"),
                    ("card-padding", "20px"),
                    ("card-gap", "20px"),
                    ("card-shadow", "0"),
                    ("field-group-gap", "18px"),
                    ("popover-shadow", "3"),
                    ("tabs-line-gap", "16px"),
                    ("tabs-line-indicator-width", "3px"),
                    ("tabs-list-padding", "3px"),
                    ("tabs-trigger-padding-x", "10px"),
                    ("tabs-trigger-selected-font-weight", "600"),
                    ("tabs-trigger-selected-shadow", "0"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("switch-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "8px"),
                        ("badge-radius", "4px"),
                        ("button-radius", "9999px"),
                        ("card-radius", "12px"),
                        ("dialog-radius", "18px"),
                        ("filter-chip-radius", "6px"),
                        ("input-radius", "8px"),
                        ("popover-radius", "12px"),
                        ("tabs-list-radius", "6px"),
                        ("tabs-trigger-radius", "4px"),
                        ("toggle-radius", "6px"),
                    ],
                );
            }
            let shared = [
                ("card-border", "var(--border)"),
                ("dialog", "var(--popover)"),
                ("sheet", "var(--popover)"),
                ("table-head-foreground", "var(--muted-foreground)"),
                ("tabs-line-border", "var(--border)"),
                ("tabs-line-indicator", "var(--foreground)"),
                ("tabs-list", "var(--background)"),
                ("tabs-list-border", "var(--border)"),
                ("tabs-outline-selected-border", "var(--foreground)"),
                ("tabs-trigger-foreground", "var(--muted-foreground)"),
                ("tabs-trigger-selected-border", "transparent"),
                ("tabs-trigger-selected-foreground", "var(--foreground)"),
                ("toggle-pressed-foreground", "var(--foreground)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    ("input-background", "var(--card)"),
                    ("button-outline", "var(--card)"),
                    (
                        "button-default-hover",
                        "color-mix(in oklab, var(--primary) 86%, #ffffff)",
                    ),
                    (
                        "menu-item-focus",
                        "color-mix(in oklab, var(--primary) 12%, transparent)",
                    ),
                    (
                        "tabs-trigger-selected",
                        "color-mix(in oklab, var(--foreground) 9%, transparent)",
                    ),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 12%, transparent)",
                    ),
                ],
            );
            put(
                dark_vars,
                &[
                    ("input-background", "var(--background)"),
                    ("button-outline", "var(--background)"),
                    (
                        "button-default-hover",
                        "color-mix(in oklab, var(--primary) 75%, var(--background))",
                    ),
                    (
                        "menu-item-focus",
                        "color-mix(in oklab, var(--primary) 20%, transparent)",
                    ),
                    (
                        "tabs-trigger-selected",
                        "color-mix(in oklab, var(--foreground) 18%, transparent)",
                    ),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 20%, transparent)",
                    ),
                ],
            );
        }
        UiStyle::Soft => {
            put(
                theme_vars,
                &[
                    ("control-height", "36px"),
                    ("card-shadow", "2"),
                    ("menu-padding", "6px"),
                    ("scale-active", "0.96"),
                    ("tabs-list-padding", "3px"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "14px"),
                        ("button-radius", "9999px"),
                        ("toggle-radius", "9999px"),
                        ("filter-chip-radius", "9999px"),
                        ("input-radius", "12px"),
                        ("card-radius", "24px"),
                        ("alert-radius", "18px"),
                        ("toast-radius", "18px"),
                        ("item-radius", "14px"),
                        ("popover-radius", "16px"),
                        ("dialog-radius", "24px"),
                        ("tabs-list-radius", "9999px"),
                        ("tabs-metric-radius", "20px"),
                        ("tooltip-radius", "10px"),
                    ],
                );
            }
            let shared = [
                ("card-border", "transparent"),
                ("file-upload-border", "var(--input)"),
                ("input-border", "transparent"),
                ("select-trigger-hover", "var(--accent)"),
                (
                    "toggle-pressed",
                    "color-mix(in oklab, var(--primary) 14%, transparent)",
                ),
                ("toggle-pressed-foreground", "var(--foreground)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    ("button-outline", "var(--card)"),
                    ("checkbox", "var(--muted)"),
                    ("input-background", "var(--muted)"),
                    ("radio-group-item", "var(--muted)"),
                    ("tabs-trigger-selected", "var(--card)"),
                ],
            );
            put(
                dark_vars,
                &[
                    ("button-outline", "var(--secondary)"),
                    ("checkbox", "var(--muted)"),
                    ("input-background", "var(--muted)"),
                    ("radio-group-item", "var(--muted)"),
                    ("tabs-trigger-selected", "var(--accent)"),
                ],
            );
        }
        UiStyle::Crisp => {
            put(
                theme_vars,
                &[
                    ("button-outline-shadow", "1"),
                    ("card-padding", "24px"),
                    ("card-shadow", "3"),
                    ("font-weight-semibold", "650"),
                    ("input-shadow", "1"),
                    ("popover-shadow", "4"),
                    ("tabs-trigger-selected-shadow", "2"),
                    ("toggle-outline-shadow", "1"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "8px"),
                        ("badge-radius", "5px"),
                        ("button-radius", "6px"),
                        ("card-radius", "12px"),
                        ("filter-chip-radius", "6px"),
                        ("input-radius", "6px"),
                        ("toggle-radius", "6px"),
                    ],
                );
            }
            let shared = [
                (
                    "badge-outline-border",
                    "color-mix(in oklab, var(--primary) 35%, transparent)",
                ),
                (
                    "select-trigger-hover",
                    "color-mix(in oklab, var(--primary) 5%, transparent)",
                ),
                (
                    "tabs-trigger-foreground",
                    "color-mix(in oklab, var(--primary) 35%, var(--foreground))",
                ),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    ("card-border", "transparent"),
                    (
                        "badge-outline-foreground",
                        "color-mix(in oklab, var(--primary) 75%, var(--foreground))",
                    ),
                    (
                        "badge-secondary",
                        "color-mix(in oklab, var(--primary) 9%, transparent)",
                    ),
                    (
                        "button-secondary",
                        "color-mix(in oklab, var(--primary) 9%, transparent)",
                    ),
                    (
                        "tabs-list",
                        "color-mix(in oklab, var(--primary) 9%, transparent)",
                    ),
                    (
                        "badge-secondary-foreground",
                        "color-mix(in oklab, var(--primary) 75%, var(--foreground))",
                    ),
                    (
                        "button-secondary-foreground",
                        "color-mix(in oklab, var(--primary) 75%, var(--foreground))",
                    ),
                    (
                        "tabs-trigger-selected-foreground",
                        "color-mix(in oklab, var(--primary) 75%, var(--foreground))",
                    ),
                    (
                        "toggle-pressed-foreground",
                        "color-mix(in oklab, var(--primary) 75%, var(--foreground))",
                    ),
                    ("button-outline", "var(--card)"),
                    (
                        "button-secondary-hover",
                        "color-mix(in oklab, var(--primary) 15%, transparent)",
                    ),
                    (
                        "slider-track",
                        "color-mix(in oklab, var(--primary) 15%, transparent)",
                    ),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 15%, transparent)",
                    ),
                    ("input-background", "var(--card)"),
                    ("tabs-trigger-selected", "var(--card)"),
                ],
            );
            put(
                dark_vars,
                &[
                    (
                        "card-border",
                        "color-mix(in oklab, var(--primary) 12%, transparent)",
                    ),
                    (
                        "badge-outline-foreground",
                        "color-mix(in oklab, var(--primary) 65%, var(--foreground))",
                    ),
                    (
                        "badge-secondary",
                        "color-mix(in oklab, var(--primary) 14%, transparent)",
                    ),
                    (
                        "button-secondary",
                        "color-mix(in oklab, var(--primary) 14%, transparent)",
                    ),
                    (
                        "tabs-list",
                        "color-mix(in oklab, var(--primary) 14%, transparent)",
                    ),
                    (
                        "badge-secondary-foreground",
                        "color-mix(in oklab, var(--primary) 65%, var(--foreground))",
                    ),
                    (
                        "button-secondary-foreground",
                        "color-mix(in oklab, var(--primary) 65%, var(--foreground))",
                    ),
                    (
                        "tabs-trigger-selected-foreground",
                        "color-mix(in oklab, var(--primary) 65%, var(--foreground))",
                    ),
                    (
                        "toggle-pressed-foreground",
                        "color-mix(in oklab, var(--primary) 65%, var(--foreground))",
                    ),
                    ("button-outline", "var(--secondary)"),
                    (
                        "button-secondary-hover",
                        "color-mix(in oklab, var(--primary) 22%, transparent)",
                    ),
                    (
                        "slider-track",
                        "color-mix(in oklab, var(--primary) 22%, transparent)",
                    ),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 22%, transparent)",
                    ),
                    ("input-background", "var(--background)"),
                    (
                        "tabs-trigger-selected",
                        "color-mix(in oklab, var(--primary) 30%, transparent)",
                    ),
                ],
            );
        }
        UiStyle::Sharp => {
            put(
                theme_vars,
                &[
                    ("alert-description-font-size", "13px"),
                    ("alert-title-font-size", "13px"),
                    ("card-description-font-size", "13px"),
                    ("card-padding", "20px"),
                    ("card-gap", "20px"),
                    ("card-shadow", "0"),
                    ("card-title-font-size", "14px"),
                    ("dialog-description-font-size", "13px"),
                    ("dialog-shadow", "0"),
                    ("dialog-title-font-size", "15px"),
                    ("duration", "90"),
                    ("field-description-font-size", "12px"),
                    ("field-error-font-size", "12px"),
                    ("icon-stroke-width", "2.5"),
                    ("popover-shadow", "0"),
                    ("scale-active", "1"),
                    ("sheet-description-font-size", "13px"),
                    ("tabs-list-padding", "0px"),
                    ("tabs-trigger-selected-shadow", "0"),
                    ("text-control", "13px"),
                    ("toast-shadow", "0"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("switch-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "0px"),
                        ("avatar-radius", "0px"),
                        ("badge-radius", "0px"),
                        ("card-radius", "0px"),
                        ("checkbox-radius", "0px"),
                        ("progress-radius", "0px"),
                        ("scrollbar-thumb-radius", "0px"),
                        ("switch-radius", "0px"),
                        ("tabs-outline-radius", "0px"),
                    ],
                );
            }
            let shared = [
                (
                    "alert-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "button-outline-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "card-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "dialog-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "filter-chip-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "input-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "popover-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "tabs-list-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "toggle-outline-border",
                    "color-mix(in oklab, var(--foreground) 22%, transparent)",
                ),
                (
                    "checkbox-border",
                    "color-mix(in oklab, var(--foreground) 45%, transparent)",
                ),
                (
                    "radio-group-item-border",
                    "color-mix(in oklab, var(--foreground) 45%, transparent)",
                ),
                (
                    "switch",
                    "color-mix(in oklab, var(--foreground) 35%, transparent)",
                ),
                ("input-background", "transparent"),
                ("tabs-list", "transparent"),
                ("menu-item-focus", "var(--foreground)"),
                ("menu-item-focus-foreground", "var(--background)"),
                (
                    "menu-item-description-focus-foreground",
                    "var(--background)",
                ),
                ("menu-shortcut-focus-foreground", "var(--background)"),
                ("tabs-trigger-selected", "var(--foreground)"),
                ("tabs-trigger-selected-foreground", "var(--background)"),
                ("toggle-pressed", "var(--foreground)"),
                ("toggle-pressed-foreground", "var(--background)"),
                ("dialog", "var(--popover)"),
                ("sheet", "var(--popover)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
        }
        UiStyle::Editorial => {
            put(
                theme_vars,
                &[
                    ("control-height", "36px"),
                    ("button-padding-x-md", "18px"),
                    ("card-padding", "28px"),
                    ("card-gap", "24px"),
                    ("card-header-gap", "8px"),
                    ("card-shadow", "0"),
                    ("card-title-font-size", "20px"),
                    ("dialog-padding", "32px"),
                    ("dialog-title-font-size", "24px"),
                    ("field-group-gap", "20px"),
                    ("font-weight-semibold", "500"),
                    ("icon-stroke-width", "1.5"),
                    ("menu-item-match-font-weight", "600"),
                    ("popover-shadow", "2"),
                    ("table-cell-padding-x", "4px"),
                    ("tabs-trigger-selected-shadow", "0"),
                    ("input-shadow", "0"),
                    ("button-outline-shadow", "0"),
                    ("toggle-outline-shadow", "0"),
                    ("checkbox-shadow", "0"),
                    ("switch-shadow", "0"),
                    ("radio-group-item-shadow", "0"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[
                        ("radius", "8px"),
                        ("badge-radius", "4px"),
                        ("button-radius", "6px"),
                        ("card-radius", "8px"),
                        ("checkbox-radius", "3px"),
                        ("dialog-radius", "12px"),
                        ("filter-chip-radius", "6px"),
                        ("input-radius", "6px"),
                        ("popover-radius", "8px"),
                        ("toggle-radius", "6px"),
                    ],
                );
            }
            let shared = [
                ("badge-secondary", "var(--muted)"),
                ("button-outline", "var(--card)"),
                (
                    "button-outline-border",
                    "color-mix(in oklab, var(--foreground) 20%, transparent)",
                ),
                ("card-border", "var(--border)"),
                (
                    "checkbox-border",
                    "color-mix(in oklab, var(--foreground) 35%, transparent)",
                ),
                (
                    "radio-group-item-border",
                    "color-mix(in oklab, var(--foreground) 35%, transparent)",
                ),
                (
                    "input-border",
                    "color-mix(in oklab, var(--foreground) 25%, transparent)",
                ),
                ("table-head-foreground", "var(--muted-foreground)"),
                ("tabs-list", "var(--muted)"),
                ("tabs-list-border", "transparent"),
                ("toggle-pressed-foreground", "var(--primary)"),
                ("dialog", "var(--popover)"),
                ("sheet", "var(--popover)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    ("input-background", "var(--card)"),
                    ("tabs-trigger-selected", "var(--card)"),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 12%, transparent)",
                    ),
                ],
            );
            put(
                dark_vars,
                &[
                    ("input-background", "var(--background)"),
                    (
                        "tabs-trigger-selected",
                        "color-mix(in oklab, var(--foreground) 14%, transparent)",
                    ),
                    (
                        "toggle-pressed",
                        "color-mix(in oklab, var(--primary) 20%, transparent)",
                    ),
                ],
            );
        }
        UiStyle::Shadcn => {
            apply_shadcn_geometry(include_style_radii, theme_vars);
            apply_shadcn_colors(light_vars, dark_vars);
        }
        UiStyle::Console => {
            apply_shadcn_geometry(include_style_radii, theme_vars);
            put(
                theme_vars,
                &[
                    ("dialog-padding", "20px"),
                    ("dialog-shadow", "3"),
                    ("popover-padding", "16px"),
                    ("progress-height", "8px"),
                    ("ring-opacity", "0.25"),
                    ("ring-width", "2px"),
                    ("slider-thumb-ring-width", "2px"),
                    ("tabs-line-gap", "24px"),
                    ("tabs-list-padding", "2px"),
                    ("tabs-trigger-padding-x", "12px"),
                    ("tabs-trigger-selected-font-weight", "500"),
                    ("text-control-sm", "12px"),
                ],
            );
            if include_style_radii {
                put(
                    theme_vars,
                    &[("badge-radius", "9999px"), ("dialog-radius", "22px")],
                );
            }
            apply_shadcn_colors(light_vars, dark_vars);
            let shared = [
                (
                    "progress",
                    "color-mix(in oklab, var(--primary) 20%, transparent)",
                ),
                ("table-head-foreground", "var(--muted-foreground)"),
                ("tabs-line-border", "var(--border)"),
                ("tabs-line-indicator", "var(--primary)"),
                ("tabs-trigger-foreground", "var(--muted-foreground)"),
            ];
            put(light_vars, &shared);
            put(dark_vars, &shared);
            put(
                light_vars,
                &[
                    (
                        "badge-info",
                        "color-mix(in oklab, var(--info) 12%, transparent)",
                    ),
                    ("badge-info-foreground", "var(--info)"),
                    (
                        "badge-success",
                        "color-mix(in oklab, var(--success) 12%, transparent)",
                    ),
                    ("badge-success-foreground", "var(--success)"),
                    (
                        "badge-warning",
                        "color-mix(in oklab, var(--warning) 14%, transparent)",
                    ),
                    ("badge-warning-foreground", "var(--warning)"),
                    (
                        "checkbox-border",
                        "color-mix(in oklab, var(--foreground) 18%, transparent)",
                    ),
                    (
                        "radio-group-item-border",
                        "color-mix(in oklab, var(--foreground) 18%, transparent)",
                    ),
                    (
                        "switch",
                        "color-mix(in oklab, var(--foreground) 18%, transparent)",
                    ),
                    ("dialog-overlay", "oklch(0 0 0 / 25%)"),
                    ("sheet-overlay", "oklch(0 0 0 / 25%)"),
                    ("filter-chip-value-foreground", "var(--primary)"),
                ],
            );
            put(
                dark_vars,
                &[
                    (
                        "badge-info",
                        "color-mix(in oklab, var(--info) 20%, transparent)",
                    ),
                    ("badge-info-foreground", "var(--info)"),
                    (
                        "badge-success",
                        "color-mix(in oklab, var(--success) 20%, transparent)",
                    ),
                    ("badge-success-foreground", "var(--success)"),
                    (
                        "badge-warning",
                        "color-mix(in oklab, var(--warning) 20%, transparent)",
                    ),
                    ("badge-warning-foreground", "var(--warning)"),
                    (
                        "checkbox-border",
                        "color-mix(in oklab, var(--foreground) 24%, transparent)",
                    ),
                    (
                        "radio-group-item-border",
                        "color-mix(in oklab, var(--foreground) 24%, transparent)",
                    ),
                    (
                        "switch",
                        "color-mix(in oklab, var(--foreground) 24%, transparent)",
                    ),
                    ("dialog-overlay", "oklch(0 0 0 / 50%)"),
                    ("sheet-overlay", "oklch(0 0 0 / 50%)"),
                    ("filter-chip-value-foreground", "var(--primary)"),
                ],
            );
        }
    }
}

fn apply_shadcn_geometry(include_style_radii: bool, theme_vars: &mut Map<String, Value>) {
    put(
        theme_vars,
        &[
            ("alert-gap", "8px"),
            ("alert-padding-x", "10px"),
            ("alert-padding-y", "8px"),
            ("button-padding-x-lg", "10px"),
            ("button-padding-x-md", "10px"),
            ("button-padding-x-sm", "10px"),
            ("button-padding-x-xs", "8px"),
            ("button-with-icon-padding-x-reduction-lg", "2px"),
            ("button-with-icon-padding-x-reduction-md", "2px"),
            ("button-with-icon-padding-x-reduction-sm", "4px"),
            ("button-with-icon-padding-x-reduction-xs", "2px"),
            ("card-gap", "16px"),
            ("card-header-gap", "4px"),
            ("card-padding", "16px"),
            ("card-shadow", "0"),
            ("card-title-font-size", "16px"),
            ("dialog-max-width", "384px"),
            ("dialog-padding", "16px"),
            ("dialog-shadow", "0"),
            ("dialog-title-font-size", "16px"),
            ("font-weight-semibold", "500"),
            ("input-font-size-sm", "14px"),
            ("input-padding-x-lg", "10px"),
            ("input-padding-x-md", "10px"),
            ("input-padding-x-sm", "10px"),
            ("input-padding-x-xs", "8px"),
            ("menu-item-font-size-sm", "14px"),
            ("menu-item-gap", "6px"),
            ("menu-item-match-font-weight", "600"),
            ("menu-item-padding-x", "6px"),
            ("popover-header-gap", "2px"),
            ("popover-padding", "10px"),
            ("progress-height", "4px"),
            ("scale-active", "1"),
            ("sheet-header-gap", "2px"),
            ("slider-thumb-ring-width", "3px"),
            ("slider-thumb-shadow", "0"),
            ("slider-thumb-size", "12px"),
            ("slider-track-thickness", "4px"),
            ("table-cell-padding-y", "8px"),
            ("table-head-height-md", "40px"),
            ("tabs-list-padding", "3px"),
            ("tabs-trigger-padding-x", "6px"),
            ("text-control-sm", "12.8px"),
            ("toggle-padding-x-lg", "10px"),
            ("toggle-padding-x-md", "10px"),
            ("toggle-padding-x-sm", "10px"),
            ("input-shadow", "0"),
            ("button-outline-shadow", "0"),
            ("toggle-outline-shadow", "0"),
            ("checkbox-shadow", "0"),
            ("switch-shadow", "0"),
            ("radio-group-item-shadow", "0"),
        ],
    );
    if include_style_radii {
        put(
            theme_vars,
            &[
                ("radius", "10px"),
                ("alert-radius", "10px"),
                ("button-radius", "10px"),
                ("card-radius", "14px"),
                ("dialog-radius", "14px"),
                ("field-choice-card-radius", "10px"),
                ("filter-chip-radius", "10px"),
                ("input-radius", "10px"),
                ("item-radius", "10px"),
                ("menu-item-radius", "8px"),
                ("popover-radius", "10px"),
                ("tabs-trigger-radius", "8px"),
                ("toggle-radius", "10px"),
                ("tooltip-radius", "8px"),
            ],
        );
    }
}

fn apply_shadcn_colors(light_vars: &mut Map<String, Value>, dark_vars: &mut Map<String, Value>) {
    let shared = [
        ("badge-destructive-foreground", "var(--destructive)"),
        (
            "button-default-hover",
            "color-mix(in oklab, var(--primary) 80%, transparent)",
        ),
        ("button-destructive-foreground", "var(--destructive)"),
        (
            "button-secondary-hover",
            "color-mix(in oklab, var(--secondary) 95%, var(--foreground))",
        ),
        (
            "card-border",
            "color-mix(in oklab, var(--foreground) 10%, transparent)",
        ),
        (
            "dialog-border",
            "color-mix(in oklab, var(--foreground) 10%, transparent)",
        ),
        (
            "popover-border",
            "color-mix(in oklab, var(--foreground) 10%, transparent)",
        ),
        ("dialog-overlay", "oklch(0 0 0 / 10%)"),
        ("sheet-overlay", "oklch(0 0 0 / 10%)"),
        ("dialog", "var(--popover)"),
        ("sheet", "var(--popover)"),
        ("progress", "var(--muted)"),
        ("select-icon-foreground", "var(--muted-foreground)"),
        ("slider-thumb", "#ffffff"),
        ("slider-thumb-border", "var(--ring)"),
        ("toggle-hover", "var(--muted)"),
        ("toggle-hover-foreground", "var(--foreground)"),
        ("toggle-outline-hover", "var(--muted)"),
        ("toggle-pressed", "var(--muted)"),
    ];
    put(light_vars, &shared);
    put(dark_vars, &shared);
    put(
        light_vars,
        &[
            (
                "badge-destructive",
                "color-mix(in oklab, var(--destructive) 10%, transparent)",
            ),
            (
                "button-destructive",
                "color-mix(in oklab, var(--destructive) 10%, transparent)",
            ),
            (
                "button-destructive-hover",
                "color-mix(in oklab, var(--destructive) 20%, transparent)",
            ),
            ("button-ghost-hover", "var(--muted)"),
            ("button-outline-hover", "var(--muted)"),
        ],
    );
    put(
        dark_vars,
        &[
            (
                "badge-destructive",
                "color-mix(in oklab, var(--destructive) 20%, transparent)",
            ),
            (
                "button-destructive",
                "color-mix(in oklab, var(--destructive) 20%, transparent)",
            ),
            (
                "button-destructive-hover",
                "color-mix(in oklab, var(--destructive) 30%, transparent)",
            ),
            (
                "button-ghost-hover",
                "color-mix(in oklab, var(--muted) 50%, transparent)",
            ),
            (
                "button-outline-hover",
                "color-mix(in oklab, var(--input) 50%, transparent)",
            ),
        ],
    );
}

fn apply_menu_style(
    menu_style: UiMenuStyle,
    light_vars: &mut Map<String, Value>,
    dark_vars: &mut Map<String, Value>,
) {
    match menu_style {
        UiMenuStyle::Solid => {}
        UiMenuStyle::Inverted => {
            for side in [&mut *light_vars, &mut *dark_vars] {
                put(
                    side,
                    &[
                        ("popover", "var(--foreground)"),
                        ("popover-foreground", "var(--background)"),
                        (
                            "popover-border",
                            "color-mix(in oklab, var(--background) 18%, transparent)",
                        ),
                        (
                            "menu-item-focus",
                            "color-mix(in oklab, var(--background) 16%, transparent)",
                        ),
                        ("menu-item-focus-foreground", "var(--background)"),
                    ],
                );
            }
        }
        UiMenuStyle::Translucent => {
            for side in [&mut *light_vars, &mut *dark_vars] {
                put(
                    side,
                    &[
                        (
                            "popover",
                            "color-mix(in oklab, var(--card) 86%, transparent)",
                        ),
                        (
                            "popover-border",
                            "color-mix(in oklab, var(--foreground) 14%, transparent)",
                        ),
                    ],
                );
            }
        }
        UiMenuStyle::InvertedTranslucent => {
            for side in [&mut *light_vars, &mut *dark_vars] {
                put(
                    side,
                    &[
                        (
                            "popover",
                            "color-mix(in oklab, var(--foreground) 88%, transparent)",
                        ),
                        ("popover-foreground", "var(--background)"),
                        (
                            "popover-border",
                            "color-mix(in oklab, var(--background) 18%, transparent)",
                        ),
                        (
                            "menu-item-focus",
                            "color-mix(in oklab, var(--background) 18%, transparent)",
                        ),
                        ("menu-item-focus-foreground", "var(--background)"),
                    ],
                );
            }
        }
    }
}

fn apply_menu_accent(
    menu_accent: UiMenuAccent,
    light_vars: &mut Map<String, Value>,
    dark_vars: &mut Map<String, Value>,
) {
    match menu_accent {
        UiMenuAccent::Subtle => {}
        UiMenuAccent::Bold => {
            for side in [&mut *light_vars, &mut *dark_vars] {
                put(
                    side,
                    &[
                        ("menu-item-focus", "var(--primary)"),
                        ("menu-item-focus-foreground", "var(--primary-foreground)"),
                        (
                            "menu-item-description-focus-foreground",
                            "var(--primary-foreground)",
                        ),
                        (
                            "menu-shortcut-focus-foreground",
                            "var(--primary-foreground)",
                        ),
                    ],
                );
            }
        }
    }
}
