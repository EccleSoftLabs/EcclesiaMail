//! OKLCH lightness-ladder generator for all 16 EcclesiaMail studio themes.
//!
//! Produces standard (WCAG AA) and high-contrast (WCAG AAA) token sets for both light and dark
//! appearances while holding semantic status hues fixed across every family.

use nsh_base::Theme;
use serde_json::{Map, Value, json};

use crate::theme::look::{LookConfig, apply_look_tokens};

/// Contrast mode for theme generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Contrast {
    /// WCAG AA contrast (`>= 4.5:1` text, `>= 3.0:1` controls).
    #[default]
    Standard,
    /// WCAG AAA high contrast (`>= 7.0:1` text, `>= 4.5:1` controls).
    High,
}

/// Appearance polarity when expanding an OKLCH lightness ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Light,
    Dark,
}

/// OKLCH hue, chroma, and surface-tint parameters parsed from `app/themes/<id>.toml`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Hues {
    pub(crate) hue: f32,
    pub(crate) chroma: f32,
    pub(crate) tint: f32,
}

struct Levels {
    background: f32,
    foreground: f32,
    card: f32,
    popover: f32,
    canvas: f32,
    primary: f32,
    primary_chroma: f32,
    on_primary: f32,
    secondary: f32,
    on_secondary: f32,
    muted: f32,
    muted_foreground: f32,
    accent: f32,
    on_accent: f32,
    border: f32,
    input: f32,
    sidebar: f32,
    sidebar_accent: f32,
    sidebar_foreground: f32,
    destructive: f32,
    success: f32,
    warning: f32,
    info: f32,
    encrypted: f32,
    vip: f32,
}

const LIGHT: Levels = Levels {
    background: 0.985,
    foreground: 0.21,
    card: 0.998,
    popover: 0.998,
    canvas: 0.996,
    primary: 0.49,
    primary_chroma: 1.0,
    on_primary: 0.988,
    secondary: 0.955,
    on_secondary: 0.25,
    muted: 0.955,
    muted_foreground: 0.47,
    accent: 0.93,
    on_accent: 0.24,
    border: 0.89,
    input: 0.61,
    sidebar: 0.962,
    sidebar_accent: 0.915,
    sidebar_foreground: 0.21,
    destructive: 0.53,
    success: 0.50,
    warning: 0.50,
    info: 0.50,
    encrypted: 0.49,
    vip: 0.50,
};

const DARK: Levels = Levels {
    background: 0.17,
    foreground: 0.955,
    card: 0.205,
    popover: 0.225,
    canvas: 0.16,
    primary: 0.74,
    primary_chroma: 0.85,
    on_primary: 0.17,
    secondary: 0.265,
    on_secondary: 0.955,
    muted: 0.25,
    muted_foreground: 0.74,
    accent: 0.295,
    on_accent: 0.965,
    border: 0.30,
    input: 0.53,
    sidebar: 0.20,
    sidebar_accent: 0.29,
    sidebar_foreground: 0.95,
    destructive: 0.70,
    success: 0.74,
    warning: 0.80,
    info: 0.74,
    encrypted: 0.75,
    vip: 0.80,
};

const CONTRAST_LIGHT: Levels = Levels {
    background: 1.0,
    foreground: 0.0,
    card: 1.0,
    popover: 1.0,
    canvas: 1.0,
    primary: 0.38,
    primary_chroma: 0.85,
    on_primary: 1.0,
    secondary: 0.94,
    on_secondary: 0.0,
    muted: 0.94,
    muted_foreground: 0.32,
    accent: 0.90,
    on_accent: 0.0,
    border: 0.55,
    input: 0.40,
    sidebar: 0.965,
    sidebar_accent: 0.88,
    sidebar_foreground: 0.0,
    destructive: 0.42,
    success: 0.38,
    warning: 0.40,
    info: 0.38,
    encrypted: 0.38,
    vip: 0.40,
};

const CONTRAST_DARK: Levels = Levels {
    background: 0.0,
    foreground: 1.0,
    card: 0.10,
    popover: 0.13,
    canvas: 0.04,
    primary: 0.86,
    primary_chroma: 0.85,
    on_primary: 0.0,
    secondary: 0.20,
    on_secondary: 1.0,
    muted: 0.17,
    muted_foreground: 0.86,
    accent: 0.27,
    on_accent: 1.0,
    border: 0.60,
    input: 0.70,
    sidebar: 0.09,
    sidebar_accent: 0.25,
    sidebar_foreground: 1.0,
    destructive: 0.80,
    success: 0.85,
    warning: 0.88,
    info: 0.85,
    encrypted: 0.85,
    vip: 0.88,
};

struct FamilyFile {
    hues: Hues,
    overrides: Vec<(Contrast, Side, Map<String, Value>)>,
}

fn parse(source: &str) -> Result<FamilyFile, String> {
    let table: toml::Table = source.parse().map_err(|err| format!("{err}"))?;
    let number = |key: &str| -> Result<f32, String> {
        match table.get(key) {
            Some(toml::Value::Float(n)) => Ok(*n as f32),
            Some(toml::Value::Integer(n)) => Ok(*n as f32),
            _ => Err(format!("`{key}` must be a number")),
        }
    };
    let hues = Hues {
        hue: number("hue")?,
        chroma: number("chroma")?,
        tint: number("tint")?.clamp(0.0, 1.0),
    };
    let colours = |value: &toml::Value, at: &str| -> Result<Map<String, Value>, String> {
        let toml::Value::Table(tbl) = value else {
            return Err(format!("`{at}` must be a table"));
        };
        tbl.iter()
            .map(|(token, colour)| match colour {
                toml::Value::String(css) => Ok((token.clone(), Value::String(css.clone()))),
                _ => Err(format!("`{at}.{token}` must be a CSS colour string")),
            })
            .collect()
    };

    let mut overrides = Vec::new();
    for (key, value) in &table {
        match key.as_str() {
            "hue" | "chroma" | "tint" => {}
            "light" => overrides.push((Contrast::Standard, Side::Light, colours(value, key)?)),
            "dark" => overrides.push((Contrast::Standard, Side::Dark, colours(value, key)?)),
            "contrast" => {
                let toml::Value::Table(sides) = value else {
                    return Err("`contrast` must hold [contrast.light] and [contrast.dark]".into());
                };
                for (side, val) in sides {
                    let side_of = match side.as_str() {
                        "light" => Side::Light,
                        "dark" => Side::Dark,
                        _ => return Err(format!("unknown table `contrast.{side}`")),
                    };
                    overrides.push((
                        Contrast::High,
                        side_of,
                        colours(val, &format!("contrast.{side}"))?,
                    ));
                }
            }
            _ => return Err(format!("unknown key `{key}`")),
        }
    }
    Ok(FamilyFile { hues, overrides })
}

fn palette_tokens(hues: Hues, contrast: Contrast, side: Side) -> Vec<(&'static str, String)> {
    let lv = match (contrast, side) {
        (Contrast::Standard, Side::Light) => &LIGHT,
        (Contrast::Standard, Side::Dark) => &DARK,
        (Contrast::High, Side::Light) => &CONTRAST_LIGHT,
        (Contrast::High, Side::Dark) => &CONTRAST_DARK,
    };
    let surface = |l: f32, c: f32| oklch(l, c * hues.tint, hues.hue);
    let accent = |l: f32, share: f32| oklch(l, hues.chroma * share, hues.hue);
    let fixed = |l: f32, c: f32, h: f32| oklch(l, c, h);

    let primary = accent(lv.primary, lv.primary_chroma);
    let on_primary = surface(lv.on_primary, 0.005);
    let ring = accent(lv.primary, 0.9);
    let border = surface(lv.border, 0.01);

    vec![
        ("background", surface(lv.background, 0.005)),
        ("foreground", surface(lv.foreground, 0.015)),
        ("card", surface(lv.card, 0.003)),
        ("card-foreground", surface(lv.foreground, 0.015)),
        ("popover", surface(lv.popover, 0.003)),
        ("popover-foreground", surface(lv.foreground, 0.015)),
        ("canvas", surface(lv.canvas, 0.003)),
        ("canvas-foreground", surface(lv.foreground, 0.015)),
        ("primary", primary),
        ("primary-foreground", on_primary.clone()),
        ("secondary", surface(lv.secondary, 0.012)),
        ("secondary-foreground", surface(lv.on_secondary, 0.02)),
        ("muted", surface(lv.muted, 0.01)),
        ("muted-foreground", surface(lv.muted_foreground, 0.02)),
        ("accent", surface(lv.accent, 0.03)),
        ("accent-foreground", surface(lv.on_accent, 0.05)),
        ("destructive", fixed(lv.destructive, 0.20, 27.0)),
        ("destructive-foreground", fixed(lv.on_primary, 0.01, 27.0)),
        ("border", border.clone()),
        ("input", surface(lv.input, 0.015)),
        ("ring", ring.clone()),
        ("sidebar", surface(lv.sidebar, 0.01)),
        ("sidebar-foreground", surface(lv.sidebar_foreground, 0.015)),
        ("sidebar-primary", accent(lv.primary, 1.0)),
        ("sidebar-primary-foreground", on_primary),
        ("sidebar-accent", surface(lv.sidebar_accent, 0.025)),
        (
            "sidebar-accent-foreground",
            surface(lv.sidebar_foreground, 0.03),
        ),
        ("sidebar-border", border),
        ("sidebar-ring", ring),
        ("success", fixed(lv.success, 0.13, 150.0)),
        ("success-foreground", fixed(lv.on_primary, 0.01, 150.0)),
        ("warning", fixed(lv.warning, 0.14, 70.0)),
        ("warning-foreground", fixed(lv.on_primary, 0.01, 70.0)),
        ("info", fixed(lv.info, 0.14, 250.0)),
        ("info-foreground", fixed(lv.on_primary, 0.01, 250.0)),
        ("encrypted", fixed(lv.encrypted, 0.13, 165.0)),
        ("encrypted-foreground", fixed(lv.on_primary, 0.01, 165.0)),
        ("vip", fixed(lv.vip, 0.14, 80.0)),
        ("vip-foreground", fixed(lv.on_primary, 0.01, 80.0)),
    ]
}

fn oklch(l: f32, c: f32, h: f32) -> String {
    format!("oklch({l:.3} {c:.4} {h:.1})")
}

/// Builds a compiled NSH [`Theme`] and any ignored keys from a TOML palette source using
/// baseline library geometry.
#[cfg(test)]
pub(crate) fn build(source: &str, contrast: Contrast) -> Result<(Theme, Vec<String>), String> {
    let file = parse(source)?;
    let side = |side: Side| {
        let mut tokens: Map<String, Value> = palette_tokens(file.hues, contrast, side)
            .into_iter()
            .map(|(name, css)| (name.to_owned(), Value::String(css)))
            .collect();
        for (c, s, overrides) in &file.overrides {
            if (*c, *s) == (contrast, side) {
                tokens.extend(overrides.clone());
            }
        }
        tokens
    };
    let css_vars = json!({
        "cssVars": {
            "light": Value::Object(side(Side::Light)),
            "dark": Value::Object(side(Side::Dark)),
        }
    });
    Theme::from_json_lenient(&css_vars.to_string()).map_err(|err| err.to_string())
}

/// Builds a pretty-printed `theme.json` document combining a TOML color palette with an `nsh-ui`
/// [`LookConfig`] (style preset, corner radius, control density, menu surface, accent, and
/// advanced token overrides).
pub(crate) fn build_theme_json(
    name: &str,
    source: &str,
    contrast: Contrast,
    look: LookConfig,
) -> Result<String, String> {
    let file = parse(source)?;
    let side = |side: Side| {
        let mut tokens: Map<String, Value> = palette_tokens(file.hues, contrast, side)
            .into_iter()
            .map(|(token_name, css)| (token_name.to_owned(), Value::String(css)))
            .collect();
        for (c, s, overrides) in &file.overrides {
            if (*c, *s) == (contrast, side) {
                tokens.extend(overrides.clone());
            }
        }
        tokens
    };
    let mut theme_vars = Map::new();
    let mut light_vars = side(Side::Light);
    let mut dark_vars = side(Side::Dark);
    apply_look_tokens(
        look,
        contrast,
        &mut theme_vars,
        &mut light_vars,
        &mut dark_vars,
    );
    let css_vars = json!({
        "name": name,
        "cssVars": {
            "theme": Value::Object(theme_vars),
            "light": Value::Object(light_vars),
            "dark": Value::Object(dark_vars),
        }
    });
    serde_json::to_string_pretty(&css_vars).map_err(|err| err.to_string())
}

/// Builds a compiled NSH [`Theme`] combining a TOML color palette with an `nsh-ui` [`LookConfig`]
/// (style preset, corner radius, control density, menu surface, and menu accent).
pub(crate) fn build_with_look(
    source: &str,
    contrast: Contrast,
    look: LookConfig,
) -> Result<(Theme, Vec<String>), String> {
    let json_text = build_theme_json("ecclesiamail", source, contrast, look)?;
    Theme::from_json_lenient(&json_text).map_err(|err| err.to_string())
}
