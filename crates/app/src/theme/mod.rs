//! OKLCH studio theme engine, 17-palette matrix (`app/themes/*.toml`), all 10 official `nsh-ui`
//! visual style presets (`look`), semantic color helpers, typography families, and live runtime
//! switching.
//!
//! Presentation code consumes semantic tokens strictly via [`nsh_base::theme`] and the semantic
//! role accessors in this module, never raw hex or RGBA literals.

pub mod look;
pub mod palette;

use nsh_base::{ScrollbarLook, ScrollbarMode, ScrollbarTheme, Theme, set_scrollbar_theme, theme};
use nsh_core::element::{
    AdaptiveColor, SharedString, Style, StyleRefinement, Tokens, set_color_scheme, set_font_scale,
    set_tokens,
};
use nsh_core::geometry::px;
use nsh_core::platform::Appearance;
use nsh_core::prelude::Styled;

pub use look::LookConfig;
pub use palette::Contrast;

/// Metadata for a built-in EcclesiaMail OKLCH studio theme family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeFamily {
    /// Stable filename stem and persisted settings identifier.
    pub id: &'static str,
    /// Localization key in `app/locales/{en,ar}.json`.
    pub name_key: &'static str,
    /// Embedded TOML palette definition.
    source: &'static str,
    /// Preferred appearance when selected interactively (`None` follows system).
    pub preferred_appearance: Option<Appearance>,
}

/// Active theme configuration combining color family, WCAG contrast tier, appearance polarity,
/// and `nsh-ui` visual Look settings (style, radius, density, menu surface & accent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeChoice {
    /// Selected studio theme family.
    pub family: &'static ThemeFamily,
    /// Standard (AA) or High (AAA) contrast tier.
    pub contrast: Contrast,
    /// System, Light, or Dark appearance polarity.
    pub appearance: Appearance,
    /// Active `nsh-ui` visual Look preset and geometry/menu preferences.
    pub look: LookConfig,
}

impl Default for ThemeChoice {
    fn default() -> Self {
        Self {
            family: &FAMILIES[0],
            contrast: Contrast::Standard,
            appearance: Appearance::System,
            look: LookConfig::default(),
        }
    }
}

/// Editorial Reader selectable font families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadingFont {
    /// Editorial serif for newsletters and long-form essays.
    #[default]
    Newsreader,
    /// High-legibility slab-serif reading typeface.
    Merriweather,
    /// Clean geometric sans-serif typeface.
    Inter,
    /// Crisp tabular monospace for technical briefs and patches.
    JetBrainsMono,
}

impl ReadingFont {
    /// All selectable Editorial Reader font families.
    pub const ALL: [Self; 4] = [
        Self::Newsreader,
        Self::Merriweather,
        Self::Inter,
        Self::JetBrainsMono,
    ];

    /// Stable identifier used in settings and select controls.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Newsreader => "newsreader",
            Self::Merriweather => "merriweather",
            Self::Inter => "inter",
            Self::JetBrainsMono => "jetbrains_mono",
        }
    }

    /// Display font name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Newsreader => "Newsreader",
            Self::Merriweather => "Merriweather",
            Self::Inter => "Inter",
            Self::JetBrainsMono => "JetBrains Mono",
        }
    }

    /// CSS/platform font-family stack passed to NSH text elements.
    #[must_use]
    pub const fn family_stack(self) -> &'static str {
        match self {
            Self::Newsreader => "Newsreader, Georgia, serif",
            Self::Merriweather => "Merriweather, Georgia, serif",
            Self::Inter => "Inter, system-ui, sans-serif",
            Self::JetBrainsMono => "JetBrains Mono, Consolas, monospace",
        }
    }

    /// Parses a persisted font identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim() {
            "merriweather" => Self::Merriweather,
            "inter" => Self::Inter,
            "jetbrains_mono" => Self::JetBrainsMono,
            _ => Self::Newsreader,
        }
    }
}

/// All 17 built-in EcclesiaMail studio theme families (`Silver Blue` Showcase default + 16 OKLCH
/// palettes).
pub const FAMILIES: [ThemeFamily; 17] = [
    ThemeFamily {
        id: "silver_blue",
        name_key: "theme.silver_blue",
        source: include_str!("../../../../app/themes/silver_blue.toml"),
        preferred_appearance: None,
    },
    ThemeFamily {
        id: "obsidian_midnight",
        name_key: "theme.obsidian_midnight",
        source: include_str!("../../../../app/themes/obsidian_midnight.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "pitch_black",
        name_key: "theme.pitch_black",
        source: include_str!("../../../../app/themes/pitch_black.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "indigo_storm",
        name_key: "theme.indigo_storm",
        source: include_str!("../../../../app/themes/indigo_storm.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "velvet_dusk",
        name_key: "theme.velvet_dusk",
        source: include_str!("../../../../app/themes/velvet_dusk.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "warm_linen",
        name_key: "theme.warm_linen",
        source: include_str!("../../../../app/themes/warm_linen.toml"),
        preferred_appearance: Some(Appearance::Light),
    },
    ThemeFamily {
        id: "glacial_slate",
        name_key: "theme.glacial_slate",
        source: include_str!("../../../../app/themes/glacial_slate.toml"),
        preferred_appearance: None,
    },
    ThemeFamily {
        id: "dusk_rose",
        name_key: "theme.dusk_rose",
        source: include_str!("../../../../app/themes/dusk_rose.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "nocturne_orchid",
        name_key: "theme.nocturne_orchid",
        source: include_str!("../../../../app/themes/nocturne_orchid.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "deep_teal",
        name_key: "theme.deep_teal",
        source: include_str!("../../../../app/themes/deep_teal.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "daylight_ivory",
        name_key: "theme.daylight_ivory",
        source: include_str!("../../../../app/themes/daylight_ivory.toml"),
        preferred_appearance: Some(Appearance::Light),
    },
    ThemeFamily {
        id: "studio_charcoal",
        name_key: "theme.studio_charcoal",
        source: include_str!("../../../../app/themes/studio_charcoal.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "amber_hearth",
        name_key: "theme.amber_hearth",
        source: include_str!("../../../../app/themes/amber_hearth.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "electric_prism",
        name_key: "theme.electric_prism",
        source: include_str!("../../../../app/themes/electric_prism.toml"),
        preferred_appearance: Some(Appearance::Dark),
    },
    ThemeFamily {
        id: "paper_minimal",
        name_key: "theme.paper_minimal",
        source: include_str!("../../../../app/themes/paper_minimal.toml"),
        preferred_appearance: Some(Appearance::Light),
    },
    ThemeFamily {
        id: "forest_emerald",
        name_key: "theme.forest_emerald",
        source: include_str!("../../../../app/themes/forest_emerald.toml"),
        preferred_appearance: None,
    },
    ThemeFamily {
        id: "imperial_burgundy",
        name_key: "theme.imperial_burgundy",
        source: include_str!("../../../../app/themes/imperial_burgundy.toml"),
        preferred_appearance: None,
    },
];

/// Looks up a built-in theme family by its stable identifier.
#[must_use]
pub fn find_family(id: &str) -> Option<&'static ThemeFamily> {
    FAMILIES.iter().find(|family| family.id == id)
}

/// Builds a compiled [`Theme`] for `family`, `contrast`, and `look`.
#[must_use]
pub fn theme_of_with_look(family: &ThemeFamily, contrast: Contrast, look: LookConfig) -> Theme {
    match palette::build_with_look(family.source, contrast, look) {
        Ok((built, _)) => built,
        Err(err) => {
            log::error!("failed to build theme `{}`: {err}", family.id);
            Theme::default()
        }
    }
}

/// Builds a compiled [`Theme`] for `family` and `contrast` using the default [`LookConfig`].
#[must_use]
pub fn theme_of(family: &ThemeFamily, contrast: Contrast) -> Theme {
    theme_of_with_look(family, contrast, LookConfig::default())
}

/// Builds an NSH [`Tokens`] map for the requested family identifier and contrast mode using the
/// default [`LookConfig`].
#[must_use]
pub fn tokens_for(id: &str, contrast: Contrast) -> Tokens {
    let family = find_family(id).unwrap_or(&FAMILIES[0]);
    theme_of(family, contrast).into_tokens()
}

/// Builds an NSH [`Tokens`] map for a complete [`ThemeChoice`] including its `nsh-ui` Look.
#[must_use]
pub fn tokens_for_choice(choice: ThemeChoice) -> Tokens {
    theme_of_with_look(choice.family, choice.contrast, choice.look).into_tokens()
}

/// Exports the active [`ThemeChoice`] (including style preset, palette, and Advanced overrides)
/// as a formatted `nsh-ui` `theme.json` document.
#[must_use]
pub fn export_theme_json(choice: ThemeChoice) -> String {
    palette::build_theme_json(
        choice.family.id,
        choice.family.source,
        choice.contrast,
        choice.look,
    )
    .unwrap_or_else(|_| "{}".to_owned())
}

/// Applies `choice` immediately to the running NSH surface with zero restart.
pub fn apply_choice(choice: ThemeChoice) {
    set_tokens(tokens_for_choice(choice));
    set_color_scheme(choice.appearance);
}

/// Applies a user interface text zoom factor (`0.85..=1.50`).
pub fn apply_ui_zoom(scale: f32) {
    set_font_scale(Some(scale.clamp(0.85, 1.50)));
}

/// Applies the combined overall application font size (`11.0..=22.0`, baseline `14.0`) and
/// interface zoom (`0.85..=1.50`) cleanly across every text element in the running NSH surface.
pub fn apply_app_font_scale(app_font_size: f32, ui_zoom: f32) {
    let base_ratio = app_font_size.clamp(11.0, 22.0) / 14.0;
    let combined = (base_ratio * ui_zoom.clamp(0.85, 1.50)).clamp(0.75, 1.95);
    set_font_scale(Some(combined));
}

/// Installs a desktop-grade built-in scrollbar theme across every scroll view and virtual list,
/// keeping the thumb whisper-faint when idle and smoothly brightening on hover or active drag at
/// `width_px` (`6.0..=24.0`, default `12.0`).
pub fn apply_scrollbar_width(width_px: f32) {
    let w = width_px.clamp(6.0, 24.0);
    let pad = if w >= 12.0 { 2.0 } else { 1.0 };

    let mut vertical = ScrollbarLook::default();
    vertical.class = Some(SharedString::from(
        "absolute inset-y-0 end-0 bg-transparent hover:bg-muted-foreground/8 transition-colors duration-200",
    ));
    vertical.style = Style::from(StyleRefinement::default().w(px(w)).p(px(pad)));
    vertical.thumb_class = Some(SharedString::from(
        "w-full rounded-full bg-muted-foreground/15 group-hover:bg-muted-foreground/55 hover:bg-muted-foreground/70 active:bg-muted-foreground/85 transition-colors duration-200",
    ));

    let mut horizontal = ScrollbarLook::default();
    horizontal.class = Some(SharedString::from(
        "absolute inset-x-0 bottom-0 bg-transparent hover:bg-muted-foreground/8 transition-colors duration-200",
    ));
    horizontal.style = Style::from(StyleRefinement::default().h(px(w)).p(px(pad)));
    horizontal.thumb_class = Some(SharedString::from(
        "h-full rounded-full bg-muted-foreground/15 group-hover:bg-muted-foreground/55 hover:bg-muted-foreground/70 active:bg-muted-foreground/85 transition-colors duration-200",
    ));

    let mut sb = ScrollbarTheme::default();
    sb.mode = ScrollbarMode::Always;
    sb.min_thumb_length = px(48.0);
    sb.vertical = Some(vertical);
    sb.horizontal = Some(horizontal);
    set_scrollbar_theme(Some(sb));
}

/// Returns the default startup NSH token map (`silver_blue`, `Showcase` style, `Large` 16px
/// radius, standard contrast).
#[must_use]
pub fn default_tokens() -> Tokens {
    tokens_for_choice(ThemeChoice::default())
}

/// Returns the default startup appearance polarity (follows system preference).
#[must_use]
pub const fn default_appearance() -> Appearance {
    Appearance::System
}

/// Opaque email reading and composing canvas background token.
#[must_use]
pub fn canvas_bg() -> AdaptiveColor {
    theme().color("canvas").unwrap_or(theme().background)
}

/// Opaque email reading and composing canvas foreground token.
#[must_use]
pub fn canvas_fg() -> AdaptiveColor {
    theme()
        .color("canvas-foreground")
        .unwrap_or(theme().foreground)
}

/// Fixed light paper canvas token used when `d` toggles Light mode on a single message.
#[must_use]
pub fn paper_light_bg() -> AdaptiveColor {
    let c = canvas_bg();
    AdaptiveColor::from(c.light)
}

/// Fixed light paper ink token used when `d` toggles Light mode on a single message.
#[must_use]
pub fn paper_light_fg() -> AdaptiveColor {
    let c = canvas_fg();
    AdaptiveColor::from(c.light)
}

/// Fixed dark canvas token used when `d` toggles Dark mode on a single message.
#[must_use]
pub fn paper_dark_bg() -> AdaptiveColor {
    let c = canvas_bg();
    AdaptiveColor::from(c.dark)
}

/// Fixed dark ink token used when `d` toggles Dark mode on a single message.
#[must_use]
pub fn paper_dark_fg() -> AdaptiveColor {
    let c = canvas_fg();
    AdaptiveColor::from(c.dark)
}

/// Semantic success color token (hue 150).
#[must_use]
pub fn success() -> AdaptiveColor {
    theme().color("success").unwrap_or(theme().primary)
}

/// Semantic foreground drawn over [`success`].
#[must_use]
pub fn success_foreground() -> AdaptiveColor {
    theme()
        .color("success-foreground")
        .unwrap_or(theme().primary_foreground)
}

/// Semantic warning color token (hue 70).
#[must_use]
pub fn warning() -> AdaptiveColor {
    theme().color("warning").unwrap_or(theme().accent)
}

/// Semantic foreground drawn over [`warning`].
#[must_use]
pub fn warning_foreground() -> AdaptiveColor {
    theme()
        .color("warning-foreground")
        .unwrap_or(theme().foreground)
}

/// Semantic informational color token (hue 250), aligned with `nsh-ui` `Info` alerts and badges.
#[must_use]
pub fn info() -> AdaptiveColor {
    theme().color("info").unwrap_or(theme().primary)
}

/// Semantic foreground drawn over [`info`].
#[must_use]
pub fn info_foreground() -> AdaptiveColor {
    theme()
        .color("info-foreground")
        .unwrap_or(theme().primary_foreground)
}

/// Semantic encrypted-channel badge color token (hue 165).
#[must_use]
pub fn encrypted() -> AdaptiveColor {
    theme().color("encrypted").unwrap_or(theme().primary)
}

/// Semantic foreground drawn over [`encrypted`].
#[must_use]
pub fn encrypted_foreground() -> AdaptiveColor {
    theme()
        .color("encrypted-foreground")
        .unwrap_or(theme().primary_foreground)
}

/// Semantic VIP accent token (hue 80).
#[must_use]
pub fn vip() -> AdaptiveColor {
    theme().color("vip").unwrap_or(theme().primary)
}

/// Semantic foreground drawn over [`vip`].
#[must_use]
pub fn vip_foreground() -> AdaptiveColor {
    theme()
        .color("vip-foreground")
        .unwrap_or(theme().primary_foreground)
}

/// Semantic foreground drawn over `theme().destructive`.
#[must_use]
pub fn destructive_foreground() -> AdaptiveColor {
    theme()
        .color("destructive-foreground")
        .unwrap_or(theme().primary_foreground)
}

#[cfg(test)]
mod tests {
    use nsh_core::color::{Hsla, Rgba};

    use super::*;

    fn luminance(colour: Hsla) -> f32 {
        let Rgba { r, g, b, a } = colour.to_rgb();
        assert!(
            a > 0.999,
            "contrast checks require opaque colors: {colour:?}"
        );
        let linear = |c: f32| {
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }

    fn ratio(a: Hsla, b: Hsla) -> f32 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    const TEXT_PAIRS: &[(&str, &str)] = &[
        ("foreground", "background"),
        ("foreground", "sidebar"),
        ("foreground", "card"),
        ("foreground", "popover"),
        ("canvas-foreground", "canvas"),
        ("card-foreground", "card"),
        ("popover-foreground", "popover"),
        ("primary-foreground", "primary"),
        ("secondary-foreground", "secondary"),
        ("muted-foreground", "background"),
        ("muted-foreground", "muted"),
        ("muted-foreground", "sidebar"),
        ("muted-foreground", "card"),
        ("accent-foreground", "accent"),
        ("sidebar-foreground", "sidebar"),
        ("sidebar-accent-foreground", "sidebar-accent"),
        ("sidebar-primary-foreground", "sidebar-primary"),
        ("destructive", "background"),
        ("destructive", "card"),
        ("destructive-foreground", "destructive"),
        ("success-foreground", "success"),
        ("warning-foreground", "warning"),
        ("info-foreground", "info"),
        ("encrypted-foreground", "encrypted"),
        ("vip-foreground", "vip"),
    ];

    const CONTROL_PAIRS: &[(&str, &str)] = &[
        ("ring", "background"),
        ("ring", "sidebar"),
        ("primary", "background"),
        ("primary", "card"),
        ("primary", "sidebar"),
        ("input", "background"),
        ("input", "card"),
    ];

    #[test]
    fn every_theme_on_disk_is_registered_and_localized() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../app/themes");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .expect("app/themes readable")
            .filter_map(|e| {
                let name = e.ok()?.file_name().into_string().ok()?;
                name.strip_suffix(".toml").map(str::to_owned)
            })
            .collect();
        on_disk.sort();
        let mut built_in: Vec<String> = FAMILIES.iter().map(|f| f.id.to_owned()).collect();
        built_in.sort();
        assert_eq!(on_disk, built_in);
        assert_eq!(FAMILIES.len(), 17);

        let en = crate::i18n::LOCALES[0].1;
        for family in &FAMILIES {
            assert!(
                en.contains(&format!("\"{}\":", family.name_key)),
                "missing locale key {}",
                family.name_key
            );
        }
    }

    #[test]
    fn every_theme_passes_contrast() {
        let mut failures = Vec::new();
        for family in &FAMILIES {
            for contrast in [Contrast::Standard, Contrast::High] {
                let (theme, ignored) =
                    palette::build(family.source, contrast).expect("built-in family builds");
                assert!(ignored.is_empty(), "{}: ignored {ignored:?}", family.id);
                let (need_text, need_control) = match contrast {
                    Contrast::Standard => (4.5, 3.0),
                    Contrast::High => (7.0, 4.5),
                };
                let pairs = TEXT_PAIRS
                    .iter()
                    .map(|&(fg, bg)| (fg, bg, need_text))
                    .chain(CONTROL_PAIRS.iter().map(|&(fg, bg)| (fg, bg, need_control)));

                for (fg, bg, need) in pairs {
                    let fg_c = theme
                        .color(fg)
                        .unwrap_or_else(|| panic!("missing token {fg}"));
                    let bg_c = theme
                        .color(bg)
                        .unwrap_or_else(|| panic!("missing token {bg}"));
                    for (side, a, b) in [
                        ("light", fg_c.light, bg_c.light),
                        ("dark", fg_c.dark, bg_c.dark),
                    ] {
                        let got = ratio(a, b);
                        if got < need {
                            failures.push(format!(
                                "{} {contrast:?} {side}: {fg} on {bg} = {got:.2}:1 (needs {need}:1)",
                                family.id
                            ));
                        }
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn every_nsh_ui_look_combination_parses_without_ignored_tokens() {
        use ecclesiamail_core::{
            UiControlHeight, UiDensity, UiMenuAccent, UiMenuStyle, UiRadius, UiStyle,
        };

        let sample_family = &FAMILIES[0];
        for style in UiStyle::ALL {
            for radius in UiRadius::ALL {
                for density in UiDensity::ALL {
                    for contrast in [Contrast::Standard, Contrast::High] {
                        let look = LookConfig {
                            style,
                            radius,
                            density,
                            ..LookConfig::default()
                        };
                        let (_theme, ignored) =
                            palette::build_with_look(sample_family.source, contrast, look)
                                .expect("look builds");
                        assert!(
                            ignored.is_empty(),
                            "style={style:?} radius={radius:?} density={density:?} contrast={contrast:?}: ignored {ignored:?}"
                        );
                    }
                }
            }
        }
        for control_height in UiControlHeight::ALL {
            let look = LookConfig {
                control_height,
                ..LookConfig::default()
            };
            let (_theme, ignored) =
                palette::build_with_look(sample_family.source, Contrast::Standard, look)
                    .expect("control height look builds");
            assert!(
                ignored.is_empty(),
                "control_height={control_height:?}: ignored {ignored:?}"
            );
        }
        for menu_style in UiMenuStyle::ALL {
            for menu_accent in UiMenuAccent::ALL {
                let look = LookConfig {
                    menu_style,
                    menu_accent,
                    ..LookConfig::default()
                };
                let (_theme, ignored) =
                    palette::build_with_look(sample_family.source, Contrast::Standard, look)
                        .expect("menu look builds");
                assert!(
                    ignored.is_empty(),
                    "menu_style={menu_style:?} menu_accent={menu_accent:?}: ignored {ignored:?}"
                );
            }
        }
    }

    #[test]
    fn all_advanced_theme_overrides_parse_without_ignored_tokens() {
        use ecclesiamail_core::{AdvancedThemeOverrides, DecimalNumber};

        let advanced = AdvancedThemeOverrides {
            sidebar_width_px: Some(DecimalNumber::from_f64(260.5)),
            sidebar_item_gap_px: Some(DecimalNumber::from(6u16)),
            sidebar_section_gap_px: Some(DecimalNumber::from(16u16)),
            sidebar_row_pad_y_px: Some(DecimalNumber::from_f64(7.5)),
            sidebar_icon_gap_px: Some(DecimalNumber::from(12u16)),
            spacing_px: Some(DecimalNumber::from_f64(4.5)),
            card_padding_px: Some(DecimalNumber::from(16u16)),
            card_gap_px: Some(DecimalNumber::from_f64(8.5)),
            dialog_padding_px: Some(DecimalNumber::from(24u16)),
            menu_padding_px: Some(DecimalNumber::from(6u16)),
            button_padding_x_px: Some(DecimalNumber::from(14u16)),
            tabs_list_padding_px: Some(DecimalNumber::from(3u16)),
            border_width_tenths: Some(15),
            card_shadow: Some(2),
            popover_shadow: Some(3),
            input_shadow: Some(1),
            card_border_visible: Some(true),
            ring_width_px: Some(DecimalNumber::from_f64(2.5)),
            icon_stroke_hundredths: Some(175),
            text_control_px: Some(DecimalNumber::from_f64(13.5)),
            card_title_font_size_px: Some(DecimalNumber::from(18u16)),
            dialog_title_font_size_px: Some(DecimalNumber::from(20u16)),
            button_font_weight: Some(500),
            duration_ms: Some(DecimalNumber::from(120u16)),
            scale_active_hundredths: Some(98),
            tooltip_delay_ms: Some(DecimalNumber::from(200u16)),
            menu_item_icon_visible: Some(true),
            menu_group_separator_visible: Some(true),
            menu_shortcut_visible: Some(false),
            input_clear_button_visible: Some(true),
            link_hover_underline: Some(false),
            table_row_stripe_visible: Some(true),
            toast_placement: Some(2),
        };
        let look = LookConfig {
            advanced,
            ..LookConfig::default()
        };
        let (_theme, ignored) =
            palette::build_with_look(FAMILIES[0].source, Contrast::Standard, look)
                .expect("advanced overrides build");
        assert!(ignored.is_empty(), "ignored tokens: {ignored:?}");
        let exported = export_theme_json(ThemeChoice {
            look,
            ..ThemeChoice::default()
        });
        assert!(exported.contains("\"card-padding\": \"16px\""));
        assert!(exported.contains("\"card-gap\": \"8.5px\""));
        assert!(exported.contains("\"toast-placement\": \"2\""));
    }
}
