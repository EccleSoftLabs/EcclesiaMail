//! Perceptual OKLab dark-mode contrast engine and surface preservation heuristics.
//!
//! Converts CSS colors through Björn Ottosson's OKLab / OKLCh perceptual color space to adapt
//! light email layouts onto comfortable dark surfaces while maintaining WCAG AA (`>= 4.5:1`)
//! contrast, preserving saturated call-to-action button fills (`C >= 0.10`), protecting dark-ink
//! transparent images and QR codes with light padding, and auto-preserving light surfaces for
//! tickets, boarding passes, and receipts.

use serde::{Deserialize, Serialize};

use crate::transcode::ImageHints;

/// Minimum OKLCh chroma considered a saturated brand or CTA accent fill.
pub const CTA_CHROMA_THRESHOLD: f32 = 0.10;

/// Minimum WCAG 2.1 AA contrast ratio for normal body text.
pub const WCAG_AA_TEXT_CONTRAST: f64 = 4.5;

/// An 8-bit sRGB color with alpha channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Srgb {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
    /// Alpha channel (`0..=255`, where `255` is fully opaque).
    pub a: u8,
}

impl Srgb {
    /// Constructs an opaque sRGB color.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Constructs an sRGB color with explicit alpha.
    #[must_use]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Returns `true` when the color is completely transparent (`a == 0`).
    #[must_use]
    pub const fn is_transparent(self) -> bool {
        self.a == 0
    }

    /// Formats the color as `#rrggbb` (when opaque) or `#rrggbbaa`.
    #[must_use]
    pub fn to_css_hex(self) -> String {
        if self.a == 255 {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    /// Composites `self` over an opaque `backdrop` using standard source-over alpha blending.
    #[must_use]
    pub fn composite_over(self, backdrop: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return backdrop;
        }
        let alpha = f32::from(self.a) / 255.0;
        let inv = 1.0 - alpha;
        let r = (f32::from(self.r) * alpha + f32::from(backdrop.r) * inv)
            .round()
            .clamp(0.0, 255.0) as u8;
        let g = (f32::from(self.g) * alpha + f32::from(backdrop.g) * inv)
            .round()
            .clamp(0.0, 255.0) as u8;
        let b = (f32::from(self.b) * alpha + f32::from(backdrop.b) * inv)
            .round()
            .clamp(0.0, 255.0) as u8;
        Self::rgb(r, g, b)
    }
}

/// Perceptual OKLab coordinates (`l` in `0.0..=1.0`, `a` and `b` roughly `-0.4..=0.4`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Oklab {
    /// Perceptual lightness (`0.0` black to `1.0` white).
    pub l: f32,
    /// Green-red axis.
    pub a: f32,
    /// Blue-yellow axis.
    pub b: f32,
}

/// Cylindrical OKLCh coordinates derived from [`Oklab`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Oklch {
    /// Perceptual lightness (`0.0..=1.0`).
    pub l: f32,
    /// Chroma (saturation magnitude, `>= 0.0`).
    pub c: f32,
    /// Hue angle in radians (`-PI..=PI`).
    pub h: f32,
}

/// Semantic role of a color being adapted for dark mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColorRole {
    /// Page, table, card, or container background surface.
    Surface,
    /// Foreground body, heading, or link text.
    Text,
    /// Saturated button or call-to-action background fill.
    AccentCta,
    /// Hairline border or rule divider.
    Border,
}

/// Reason a message defaults to preserving its original light canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LightSurfaceReason {
    /// Flight, rail, or transit boarding pass detected.
    BoardingPass,
    /// Event, venue, or admission ticket detected.
    Ticket,
    /// Commercial receipt, invoice, or order payment statement detected.
    Receipt,
    /// Embedded QR code or scannable barcode detected.
    QrPass,
}

/// Recommended initial presentation surface for an email document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SurfaceHint {
    /// Safe to adapt to the user's dark surface theme.
    AdaptDark,
    /// Preserve the message's original light surface unless toggled with `d`.
    PreserveLight {
        /// Category that triggered light-surface preservation.
        reason: LightSurfaceReason,
    },
}

/// Protective dark-mode presentation hint for a rendered email image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ImageTreatment {
    /// Render directly onto the message canvas without added backing.
    Normal,
    /// Surround with a crisp white quiet-zone pad so scanners can read QR/barcodes reliably.
    QrSafePad,
    /// Place on a subtle light backing card so dark-ink transparent artwork stays legible.
    DarkInkLightPad,
}

/// Dark-surface palette parameters used during OKLab adaptation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DarkSurfaceTheme {
    /// Primary dark message canvas background.
    pub canvas_bg: Srgb,
    /// Elevated container/card background.
    pub elevated_bg: Srgb,
    /// Default high-legibility foreground text color.
    pub primary_text: Srgb,
    /// Secondary muted text color.
    pub muted_text: Srgb,
    /// Minimum WCAG 2.1 contrast ratio enforced for text (`>= 4.5` by default).
    pub min_text_contrast: f64,
}

impl Default for DarkSurfaceTheme {
    fn default() -> Self {
        Self {
            canvas_bg: Srgb::rgb(22, 24, 29),
            elevated_bg: Srgb::rgb(30, 33, 40),
            primary_text: Srgb::rgb(236, 239, 244),
            muted_text: Srgb::rgb(176, 184, 198),
            min_text_contrast: WCAG_AA_TEXT_CONTRAST,
        }
    }
}

fn srgb_channel_to_linear(channel: u8) -> f64 {
    let v = f64::from(channel) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_to_srgb_channel(linear: f64) -> u8 {
    let clamped = linear.clamp(0.0, 1.0);
    let encoded = if clamped <= 0.003_130_8 {
        12.92 * clamped
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    };
    (encoded * 255.0).round().clamp(0.0, 255.0) as u8
}

/// Converts an 8-bit [`Srgb`] color to perceptual [`Oklab`].
#[must_use]
pub fn srgb_to_oklab(color: Srgb) -> Oklab {
    let r = srgb_channel_to_linear(color.r);
    let g = srgb_channel_to_linear(color.g);
    let b = srgb_channel_to_linear(color.b);

    let l = 0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b;
    let m = 0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b;
    let s = 0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b;

    let l_ = l.cbrt();
    let m_ = m.cbrt();
    let s_ = s.cbrt();

    let lab_l = 0.210_454_255_3 * l_ + 0.793_617_785_0 * m_ - 0.004_072_046_8 * s_;
    let lab_a = 1.977_998_495_1 * l_ - 2.428_592_205_0 * m_ + 0.450_593_709_9 * s_;
    let lab_b = 0.025_904_037_1 * l_ + 0.782_771_766_2 * m_ - 0.808_675_766_0 * s_;

    Oklab {
        l: lab_l as f32,
        a: lab_a as f32,
        b: lab_b as f32,
    }
}

/// Converts [`Oklab`] coordinates back to 8-bit [`Srgb`] with gamut-safe clamping.
#[must_use]
pub fn oklab_to_srgb(lab: Oklab, alpha: u8) -> Srgb {
    let l_ =
        f64::from(lab.l) + 0.396_337_777_4 * f64::from(lab.a) + 0.215_803_757_3 * f64::from(lab.b);
    let m_ =
        f64::from(lab.l) - 0.105_561_345_8 * f64::from(lab.a) - 0.063_854_172_8 * f64::from(lab.b);
    let s_ =
        f64::from(lab.l) - 0.089_484_177_5 * f64::from(lab.a) - 1.291_485_548_0 * f64::from(lab.b);

    let l = l_ * l_ * l_;
    let m = m_ * m_ * m_;
    let s = s_ * s_ * s_;

    let r = 4.076_741_662_1 * l - 3.307_711_591_3 * m + 0.230_969_929_2 * s;
    let g = -1.268_438_004_6 * l + 2.609_757_401_1 * m - 0.341_319_396_5 * s;
    let b = -0.004_196_086_3 * l - 0.703_418_614_7 * m + 1.707_614_701_0 * s;

    Srgb {
        r: linear_to_srgb_channel(r),
        g: linear_to_srgb_channel(g),
        b: linear_to_srgb_channel(b),
        a: alpha,
    }
}

/// Converts [`Oklab`] to cylindrical [`Oklch`].
#[must_use]
pub fn oklab_to_oklch(lab: Oklab) -> Oklch {
    let c = lab.a.hypot(lab.b);
    let h = lab.b.atan2(lab.a);
    Oklch { l: lab.l, c, h }
}

/// Converts cylindrical [`Oklch`] to [`Oklab`].
#[must_use]
pub fn oklch_to_oklab(lch: Oklch) -> Oklab {
    Oklab {
        l: lch.l,
        a: lch.c * lch.h.cos(),
        b: lch.c * lch.h.sin(),
    }
}

/// Computes WCAG 2.1 relative luminance (`0.0` to `1.0`).
#[must_use]
pub fn relative_luminance(color: Srgb) -> f64 {
    let r = srgb_channel_to_linear(color.r);
    let g = srgb_channel_to_linear(color.g);
    let b = srgb_channel_to_linear(color.b);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Computes the WCAG 2.1 contrast ratio (`1.0` to `21.0`) between two opaque sRGB colors.
#[must_use]
pub fn contrast_ratio(a: Srgb, b: Srgb) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (bright, dark) = if la >= lb { (la, lb) } else { (lb, la) };
    (bright + 0.05) / (dark + 0.05)
}

/// Returns `true` when `color` has sufficient OKLCh chroma (`>= 0.10`) to represent a saturated
/// brand accent or call-to-action button fill.
#[must_use]
pub fn is_saturated_cta_color(color: Srgb) -> bool {
    if color.a < 180 {
        return false;
    }
    let lch = oklab_to_oklch(srgb_to_oklab(color));
    lch.c >= CTA_CHROMA_THRESHOLD && lch.l >= 0.25 && lch.l <= 0.88
}

/// Adapts a single color for comfortable dark-mode presentation while enforcing WCAG AA contrast.
///
/// - [`ColorRole::AccentCta`] preserves saturated fills (`C >= 0.10`) in OKLCh space.
/// - [`ColorRole::Surface`] smoothly maps light/neutral page backgrounds onto dark surfaces while
///   leaving already-dark surfaces dark and preserving saturated accents if `C >= 0.10`.
/// - [`ColorRole::Text`] guarantees `contrast_ratio(result, parent_bg) >= theme.min_text_contrast`.
/// - [`ColorRole::Border`] softens bright hairlines for dark surfaces without disappearing.
#[must_use]
pub fn adapt_color_for_dark_mode(
    color: Srgb,
    role: ColorRole,
    parent_bg: Srgb,
    theme: &DarkSurfaceTheme,
) -> Srgb {
    if color.is_transparent() {
        return color;
    }

    let lab = srgb_to_oklab(color);
    let lch = oklab_to_oklch(lab);

    match role {
        ColorRole::AccentCta => {
            if lch.c >= CTA_CHROMA_THRESHOLD {
                // Preserve saturated CTA hue and chroma, only taming extreme highlight glare.
                let clamped_l = lch.l.clamp(0.36, 0.72);
                let preserved = oklch_to_oklab(Oklch {
                    l: clamped_l,
                    c: lch.c.max(CTA_CHROMA_THRESHOLD),
                    h: lch.h,
                });
                oklab_to_srgb(preserved, color.a)
            } else {
                // Neutral button fill: map onto a distinct elevated dark surface.
                let mapped_l = if lch.l > 0.55 {
                    0.34
                } else {
                    lch.l.clamp(0.24, 0.42)
                };
                oklab_to_srgb(
                    oklch_to_oklab(Oklch {
                        l: mapped_l,
                        c: lch.c * 0.85,
                        h: lch.h,
                    }),
                    color.a,
                )
            }
        }
        ColorRole::Surface => {
            if lch.c >= CTA_CHROMA_THRESHOLD && lch.l <= 0.76 {
                // Preserve saturated brand banners/cards without jarring desaturation.
                let clamped_l = lch.l.clamp(0.30, 0.66);
                return oklab_to_srgb(
                    oklch_to_oklab(Oklch {
                        l: clamped_l,
                        c: lch.c,
                        h: lch.h,
                    }),
                    color.a,
                );
            }
            let base_l = srgb_to_oklab(theme.canvas_bg).l;
            let mapped_l = if lch.l >= 0.50 {
                // Smooth perceptual inversion: pure white (1.0) -> canvas_bg lightness (~0.21),
                // light grey (0.85) -> elevated (~0.26), mid-light (0.50) -> (~0.33).
                let t = ((1.0 - lch.l) / 0.50).clamp(0.0, 1.0);
                base_l + t * 0.13
            } else {
                // Already dark surface: clamp gently inside comfortable dark bounds.
                lch.l.clamp(base_l * 0.85, 0.36)
            };
            let damped_c = (lch.c * 0.65).min(0.08);
            oklab_to_srgb(
                oklch_to_oklab(Oklch {
                    l: mapped_l,
                    c: damped_c,
                    h: lch.h,
                }),
                color.a,
            )
        }
        ColorRole::Border => {
            let mapped_l = if lch.l > 0.55 {
                0.34 + (1.0 - lch.l) * 0.18
            } else {
                lch.l.clamp(0.28, 0.52)
            };
            oklab_to_srgb(
                oklch_to_oklab(Oklch {
                    l: mapped_l,
                    c: lch.c * 0.7,
                    h: lch.h,
                }),
                color.a,
            )
        }
        ColorRole::Text => ensure_text_contrast(color, parent_bg, theme.min_text_contrast),
    }
}

/// Ensures foreground text achieves at least `min_contrast` against `parent_bg` in OKLab space.
///
/// Preserves the text hue when possible (e.g. colored links remain recognizable on dark surfaces)
/// and falls back to crisp off-white or deep ink if the target ratio requires high contrast.
#[must_use]
pub fn ensure_text_contrast(fg: Srgb, parent_bg: Srgb, min_contrast: f64) -> Srgb {
    let target = min_contrast.max(1.0);
    let bg_opaque = Srgb::rgb(parent_bg.r, parent_bg.g, parent_bg.b);
    let fg_composited = fg.composite_over(bg_opaque);
    let bg_lab = srgb_to_oklab(bg_opaque);
    let fg_lch = oklab_to_oklch(srgb_to_oklab(fg_composited));

    // If background is dark and text already passes contrast with comfortable lightness, keep it.
    if bg_lab.l < 0.55 && fg_lch.l >= 0.62 && contrast_ratio(fg_composited, bg_opaque) >= target {
        return fg;
    }
    // If background is bright (such as a bright yellow/cyan CTA button) and text already passes, keep it.
    if bg_lab.l >= 0.55 && contrast_ratio(fg_composited, bg_opaque) >= target {
        return fg;
    }

    // Decide whether to push lightness upward (towards white) or downward (towards black) based on
    // which extreme offers stronger contrast against `bg_opaque`.
    let white = Srgb::rgb(250, 251, 253);
    let black = Srgb::rgb(16, 18, 22);
    let go_light = contrast_ratio(white, bg_opaque) >= contrast_ratio(black, bg_opaque);

    // Binary search lightness along the original hue (slightly damping extreme chroma near endpoints
    // so sRGB gamut clipping never prevents reaching the target luminance).
    let (mut lo, mut hi) = if go_light {
        (bg_lab.l.max(0.50), 0.99_f32)
    } else {
        (0.08_f32, bg_lab.l.min(0.45))
    };

    let mut best: Option<Srgb> = None;
    for _ in 0..18 {
        let mid = (lo + hi) * 0.5;
        // Taper chroma softly near white/black so hue stays clean without clipping.
        let chroma_scale = if mid > 0.85 {
            ((1.0 - mid) / 0.15).clamp(0.0, 1.0)
        } else if mid < 0.25 {
            (mid / 0.25).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let candidate = oklab_to_srgb(
            oklch_to_oklab(Oklch {
                l: mid,
                c: (fg_lch.c * chroma_scale).min(0.18),
                h: fg_lch.h,
            }),
            fg.a,
        );
        let ratio = contrast_ratio(candidate.composite_over(bg_opaque), bg_opaque);
        if ratio >= target {
            best = Some(candidate);
            if go_light {
                hi = mid;
            } else {
                lo = mid;
            }
        } else if go_light {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    if let Some(found) = best {
        return found;
    }

    let fallback = if go_light { white } else { black };
    Srgb::rgba(fallback.r, fallback.g, fallback.b, fg.a)
}

/// Classifies an analyzed image into its protective dark-mode treatment.
#[must_use]
pub const fn classify_image_treatment(hints: &ImageHints) -> ImageTreatment {
    if hints.is_qr_or_barcode_like {
        ImageTreatment::QrSafePad
    } else if hints.has_dark_ink_on_transparency {
        ImageTreatment::DarkInkLightPad
    } else {
        ImageTreatment::Normal
    }
}

/// Detects whether a message represents a boarding pass, ticket, receipt, or QR pass that should
/// default to preserving its original light surface (toggleable via `d`).
#[must_use]
pub fn detect_surface_hint(subject: &str, plain_text: &str, has_qr_image: bool) -> SurfaceHint {
    let combined = format!(
        "{}\n{}",
        subject.to_ascii_lowercase(),
        plain_text
            .chars()
            .take(4096)
            .collect::<String>()
            .to_ascii_lowercase()
    );

    const BOARDING_KEYWORDS: &[&str] = &[
        "boarding pass",
        "boarding group",
        "departure gate",
        "check-in confirmation",
        "e-ticket itinerary",
        "flight confirmation",
        "record locator",
    ];
    if BOARDING_KEYWORDS.iter().any(|kw| combined.contains(kw))
        || (combined.contains("flight")
            && (combined.contains("seat") || combined.contains("gate") || combined.contains("pnr")))
    {
        return SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::BoardingPass,
        };
    }

    const TICKET_KEYWORDS: &[&str] = &[
        "event ticket",
        "mobile ticket",
        "your tickets",
        "admit one",
        "entry pass",
        "concert ticket",
        "venue entry",
        "scan at entry",
        "check-in pass",
    ];
    if TICKET_KEYWORDS.iter().any(|kw| combined.contains(kw)) {
        return SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::Ticket,
        };
    }

    if has_qr_image {
        return SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::QrPass,
        };
    }

    const RECEIPT_KEYWORDS: &[&str] = &[
        "your receipt",
        "payment receipt",
        "order receipt",
        "tax invoice",
        "invoice #",
        "invoice number",
        "amount paid",
        "total paid",
        "order confirmation",
        "billing statement",
        "receipt from",
    ];
    if RECEIPT_KEYWORDS.iter().any(|kw| combined.contains(kw))
        || ((combined.contains("receipt") || combined.contains("invoice"))
            && (combined.contains("subtotal")
                || combined.contains("total:")
                || combined.contains("charged")
                || combined.contains("payment method")))
    {
        return SurfaceHint::PreserveLight {
            reason: LightSurfaceReason::Receipt,
        };
    }

    SurfaceHint::AdaptDark
}

/// Parses common CSS color literals (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()`,
/// and standard CSS named colors).
#[must_use]
pub fn parse_css_color(input: &str) -> Option<Srgb> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(hex) = trimmed.strip_prefix('#') {
        return parse_hex_color(hex);
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
        return parse_rgb_fn(inner);
    }
    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_rgb_fn(inner);
    }

    parse_named_color(&lower)
}

fn parse_hex_color(hex: &str) -> Option<Srgb> {
    if !hex.is_ascii() {
        return None;
    }
    let bytes = hex.as_bytes();
    match bytes.len() {
        3 => {
            let r = parse_hex_nibble(bytes[0])?;
            let g = parse_hex_nibble(bytes[1])?;
            let b = parse_hex_nibble(bytes[2])?;
            Some(Srgb::rgb(r * 17, g * 17, b * 17))
        }
        4 => {
            let r = parse_hex_nibble(bytes[0])?;
            let g = parse_hex_nibble(bytes[1])?;
            let b = parse_hex_nibble(bytes[2])?;
            let a = parse_hex_nibble(bytes[3])?;
            Some(Srgb::rgba(r * 17, g * 17, b * 17, a * 17))
        }
        6 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            Some(Srgb::rgb(r, g, b))
        }
        8 => {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            let a = u8::from_str_radix(&hex[6..8], 16).ok()?;
            Some(Srgb::rgba(r, g, b, a))
        }
        _ => None,
    }
}

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_rgb_fn(inner: &str) -> Option<Srgb> {
    let normalized = inner.replace('/', " ");
    let parts: Vec<&str> = if normalized.contains(',') {
        normalized
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        normalized.split_whitespace().collect()
    };

    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let r = parse_rgb_component(parts[0])?;
    let g = parse_rgb_component(parts[1])?;
    let b = parse_rgb_component(parts[2])?;
    let a = if let Some(raw_a) = parts.get(3) {
        parse_alpha_component(raw_a)?
    } else {
        255
    };
    Some(Srgb::rgba(r, g, b, a))
}

fn parse_rgb_component(token: &str) -> Option<u8> {
    if let Some(pct) = token.strip_suffix('%') {
        let val: f32 = pct.trim().parse().ok()?;
        Some(((val / 100.0) * 255.0).round().clamp(0.0, 255.0) as u8)
    } else {
        let val: f32 = token.trim().parse().ok()?;
        Some(val.round().clamp(0.0, 255.0) as u8)
    }
}

fn parse_alpha_component(token: &str) -> Option<u8> {
    if let Some(pct) = token.strip_suffix('%') {
        let val: f32 = pct.trim().parse().ok()?;
        Some(((val / 100.0) * 255.0).round().clamp(0.0, 255.0) as u8)
    } else {
        let val: f32 = token.trim().parse().ok()?;
        let normalized = if val <= 1.0 { val * 255.0 } else { val };
        Some(normalized.round().clamp(0.0, 255.0) as u8)
    }
}

fn parse_named_color(name: &str) -> Option<Srgb> {
    match name {
        "transparent" => Some(Srgb::rgba(0, 0, 0, 0)),
        "black" => Some(Srgb::rgb(0, 0, 0)),
        "white" => Some(Srgb::rgb(255, 255, 255)),
        "red" => Some(Srgb::rgb(255, 0, 0)),
        "green" => Some(Srgb::rgb(0, 128, 0)),
        "blue" => Some(Srgb::rgb(0, 0, 255)),
        "yellow" => Some(Srgb::rgb(255, 255, 0)),
        "cyan" | "aqua" => Some(Srgb::rgb(0, 255, 255)),
        "magenta" | "fuchsia" => Some(Srgb::rgb(255, 0, 255)),
        "gray" | "grey" => Some(Srgb::rgb(128, 128, 128)),
        "lightgray" | "lightgrey" => Some(Srgb::rgb(211, 211, 211)),
        "darkgray" | "darkgrey" => Some(Srgb::rgb(169, 169, 169)),
        "dimgray" | "dimgrey" => Some(Srgb::rgb(105, 105, 105)),
        "silver" => Some(Srgb::rgb(192, 192, 192)),
        "whitesmoke" => Some(Srgb::rgb(245, 245, 245)),
        "ivory" => Some(Srgb::rgb(255, 255, 240)),
        "linen" => Some(Srgb::rgb(250, 240, 230)),
        "navy" => Some(Srgb::rgb(0, 0, 128)),
        "royalblue" => Some(Srgb::rgb(65, 105, 225)),
        "steelblue" => Some(Srgb::rgb(70, 130, 180)),
        "dodgerblue" => Some(Srgb::rgb(30, 144, 255)),
        "indigo" => Some(Srgb::rgb(75, 0, 130)),
        "purple" => Some(Srgb::rgb(128, 0, 128)),
        "crimson" => Some(Srgb::rgb(220, 20, 60)),
        "firebrick" => Some(Srgb::rgb(178, 34, 34)),
        "darkred" => Some(Srgb::rgb(139, 0, 0)),
        "orange" => Some(Srgb::rgb(255, 165, 0)),
        "darkorange" => Some(Srgb::rgb(255, 140, 0)),
        "gold" => Some(Srgb::rgb(255, 215, 0)),
        "teal" => Some(Srgb::rgb(0, 128, 128)),
        "forestgreen" => Some(Srgb::rgb(34, 139, 34)),
        "seagreen" => Some(Srgb::rgb(46, 139, 87)),
        "darkgreen" => Some(Srgb::rgb(0, 100, 0)),
        "maroon" => Some(Srgb::rgb(128, 0, 0)),
        "olive" => Some(Srgb::rgb(128, 128, 0)),
        "coral" => Some(Srgb::rgb(255, 127, 80)),
        "tomato" => Some(Srgb::rgb(255, 99, 71)),
        "slategray" | "slategrey" => Some(Srgb::rgb(112, 128, 144)),
        "midnightblue" => Some(Srgb::rgb(25, 25, 112)),
        _ => None,
    }
}
