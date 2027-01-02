//! Option A Inline Header Trust & Action Dock for the reading pane.
//!
//! Replaces full-width warning banners and multi-row pill strips with a single compact header
//! icon cluster (`26 px` baseline-locked vector icons inside `31 x 31 px` boxes with `1.5 px`
//! inset and `1 px` border per side):
//! - Privacy Shield (toggles collapsible SPF/DKIM/DMARC/BIMI & tracker details card)
//! - Lookalike Domain Warning (`icon-only` red triangle + `!` micro-badge)
//! - Unified Remote Images Icon (same photo glyph for pending load and private-loaded states)
//! - View in Browser (`window-launch` icon extracted from boilerplate newsletter header links)
//! - One-Click Unsubscribe (`64-degree` right-to-left red `1.5 px` slashed envelope)
//! - Light / Dark Canvas Toggle (Sun / Moon)
//!
//! Hovering any icon displays a `6 px`-inset Ecclesia popover (`272 px` wide) with a `32 x 32 px`
//! tinted icon badge, 2-row header beside the icon (heading + Line 2 of body), and continuous
//! flush-left body + `| action` text directly underneath the icon.

use std::sync::OnceLock;

use ecclesiamail_core::ThreadId;
use ecclesiamail_renderer::{
    AuthVerdict, AuthenticationBadges, ShieldReport, SurfaceHint, SurfaceMode,
};
use nsh_base::{theme, tooltip as base_tooltip};
use nsh_core::element::{ImageSrc, svg};
use nsh_core::prelude::*;
use nsh_ui::{ButtonVariant as NshButtonVariant, button as nsh_ui_button};

use crate::state::AppStore;
use crate::theme::{destructive_foreground, success, warning};
use crate::ui::{BadgeTone, UiIcon, ui_badge};
use crate::updater::open_browser_url;

use super::url_hover::homograph_plain_explanation;

const DOCK_BOX_PX: f32 = 31.0;
const DOCK_ICON_PX: f32 = 26.0;
const DOCK_INSET_PX: f32 = 1.5;

const POPOVER_WIDTH_PX: f32 = 272.0;
const POPOVER_PAD_PX: f32 = 6.0;
const POPOVER_BORDER_PX: f32 = 1.0;
const POPOVER_ICON_PX: f32 = 32.0;
const POPOVER_ICON_GAP_PX: f32 = 7.0;
const POPOVER_RIGHT_COL_PX: f32 = POPOVER_WIDTH_PX
    - 2.0 * (POPOVER_PAD_PX + POPOVER_BORDER_PX)
    - POPOVER_ICON_PX
    - POPOVER_ICON_GAP_PX;

#[derive(Clone, Copy)]
enum DockTone {
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
}

#[derive(Clone, Copy)]
enum DockIconKind {
    ShieldCheck,
    ShieldAlert,
    Lookalike,
    Image,
    BrowserWindowLaunch,
    UnsubscribeSlash64Red,
    Sun,
    Moon,
}

fn dock_svg_source(kind: DockIconKind, dark_red: bool) -> ImageSrc {
    match kind {
        DockIconKind::ShieldCheck => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 2.4L3.8 5.6V11.3C3.8 16.4 7.3 20.5 12 21.6C16.7 20.5 20.2 16.4 20.2 11.3V5.6L12 2.4Z" fill="currentColor" fill-opacity="0.18" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M8.6 12.1L10.9 14.4L15.6 9.6" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::ShieldAlert => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 2.4L3.8 5.6V11.3C3.8 16.4 7.3 20.5 12 21.6C16.7 20.5 20.2 16.4 20.2 11.3V5.6L12 2.4Z" fill="currentColor" fill-opacity="0.20" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 8.2V12.6" stroke="currentColor" stroke-width="1.85" stroke-linecap="round"/><circle cx="12" cy="15.8" r="1.15" fill="currentColor"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::Lookalike => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M10.4 3.5L2.3 18.4C1.65 19.6 2.5 21.0 3.85 21.0H20.15C21.5 21.0 22.35 19.6 21.7 18.4L13.6 3.5C12.95 2.3 11.05 2.3 10.4 3.5Z" fill="currentColor" fill-opacity="0.20" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M12 9.4V13.8" stroke="currentColor" stroke-width="1.85" stroke-linecap="round"/><circle cx="12" cy="17.1" r="1.15" fill="currentColor"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::Image => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><rect x="2.0" y="3.0" width="20.0" height="18.0" rx="3.4" fill="currentColor" fill-opacity="0.16" stroke="currentColor" stroke-width="1.7"/><circle cx="7.8" cy="8.7" r="1.7" fill="currentColor"/><path d="M3.6 18.8L9.2 13.0L13.1 16.8L16.3 13.6L20.5 18.2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::BrowserWindowLaunch => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M13.2 3.0H5.4C3.52 3.0 2.0 4.52 2.0 6.4V17.6C2.0 19.48 3.52 21.0 5.4 21.0H18.6C20.48 21.0 22.0 19.48 22.0 17.6V11.0" fill="currentColor" fill-opacity="0.14" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M2.2 7.9H12.5" stroke="currentColor" stroke-width="1.55" stroke-linecap="round"/><circle cx="5.4" cy="5.5" r="0.95" fill="currentColor"/><circle cx="8.3" cy="5.5" r="0.95" fill="currentColor"/><path d="M14.2 9.6L21.4 2.4M21.4 2.4H16.4M21.4 2.4V7.4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::UnsubscribeSlash64Red => {
            if dark_red {
                static DARK_SRC: OnceLock<ImageSrc> = OnceLock::new();
                DARK_SRC
                    .get_or_init(|| {
                        ImageSrc::svg_markup(
                            r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M13.4 4.0H5.3C3.48 4.0 2.0 5.48 2.0 7.3V17.7C2.0 19.52 3.48 21.0 5.3 21.0H5.8L13.4 4.0Z" fill="currentColor" fill-opacity="0.15"/><path d="M17.8 4.0H18.7C20.52 4.0 22.0 5.48 22.0 7.3V17.7C22.0 19.52 20.52 21.0 18.7 21.0H10.2L17.8 4.0Z" fill="currentColor" fill-opacity="0.15"/><path d="M13.6 4.0H5.3C3.48 4.0 2.0 5.48 2.0 7.3V17.7C2.0 19.52 3.48 21.0 5.3 21.0H6.0" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M10.0 21.0H18.7C20.52 21.0 22.0 19.52 22.0 17.7V7.3C22.0 5.48 20.52 4.0 18.7 4.0H17.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M3.2 6.4L9.7 11.0M14.3 11.0L20.8 6.4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><line x1="16.4" y1="2.2" x2="7.6" y2="21.8" stroke="#ff6467" stroke-width="1.5" stroke-linecap="round"/></svg>"##,
                        )
                    })
                    .clone()
            } else {
                static LIGHT_SRC: OnceLock<ImageSrc> = OnceLock::new();
                LIGHT_SRC
                    .get_or_init(|| {
                        ImageSrc::svg_markup(
                            r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M13.4 4.0H5.3C3.48 4.0 2.0 5.48 2.0 7.3V17.7C2.0 19.52 3.48 21.0 5.3 21.0H5.8L13.4 4.0Z" fill="currentColor" fill-opacity="0.15"/><path d="M17.8 4.0H18.7C20.52 4.0 22.0 5.48 22.0 7.3V17.7C22.0 19.52 20.52 21.0 18.7 21.0H10.2L17.8 4.0Z" fill="currentColor" fill-opacity="0.15"/><path d="M13.6 4.0H5.3C3.48 4.0 2.0 5.48 2.0 7.3V17.7C2.0 19.52 3.48 21.0 5.3 21.0H6.0" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M10.0 21.0H18.7C20.52 21.0 22.0 19.52 22.0 17.7V7.3C22.0 5.48 20.52 4.0 18.7 4.0H17.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M3.2 6.4L9.7 11.0M14.3 11.0L20.8 6.4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><line x1="16.4" y1="2.2" x2="7.6" y2="21.8" stroke="#d70015" stroke-width="1.5" stroke-linecap="round"/></svg>"##,
                        )
                    })
                    .clone()
            }
        }
        DockIconKind::Sun => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="4.5" fill="currentColor" fill-opacity="0.22" stroke="currentColor" stroke-width="1.7"/><path d="M12 2.8V5.0M12 19.0V21.2M2.8 12H5.0M19.0 12H21.2M5.5 5.5L7.1 7.1M16.9 16.9L18.5 18.5M18.5 5.5L16.9 7.1M7.1 16.9L5.5 18.5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>"#,
                )
            })
            .clone()
        }
        DockIconKind::Moon => {
            static SRC: OnceLock<ImageSrc> = OnceLock::new();
            SRC.get_or_init(|| {
                ImageSrc::svg_markup(
                    r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M20.4 14.9A8.4 8.4 0 0 1 9.1 3.6a8.6 8.6 0 1 0 11.3 11.3Z" fill="currentColor" fill-opacity="0.22" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>"#,
                )
            })
            .clone()
        }
    }
}

fn mini_tick_svg_source() -> ImageSrc {
    static SRC: OnceLock<ImageSrc> = OnceLock::new();
    SRC.get_or_init(|| {
        ImageSrc::svg_markup(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 12 12" fill="none"><path d="M2.2 6.4L4.8 9L9.8 3.2" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>"#,
        )
    })
    .clone()
}

fn tone_icon_color(tone: DockTone) -> AdaptiveColor {
    match tone {
        DockTone::Neutral => theme().primary,
        DockTone::Accent => theme().primary,
        DockTone::Success => success(),
        DockTone::Warning => warning(),
        DockTone::Danger => theme().destructive,
    }
}

fn tone_soft_bg(tone: DockTone) -> AdaptiveColor {
    match tone {
        DockTone::Neutral => theme().primary.opacity(0.0),
        DockTone::Accent => theme().primary.opacity(0.11),
        DockTone::Success => success().opacity(0.12),
        DockTone::Warning => warning().opacity(0.14),
        DockTone::Danger => theme().destructive.opacity(0.12),
    }
}

fn tone_popover_icon_bg(tone: DockTone) -> AdaptiveColor {
    match tone {
        DockTone::Neutral => theme().primary.opacity(0.11),
        other => tone_soft_bg(other),
    }
}

fn tone_border(tone: DockTone) -> AdaptiveColor {
    match tone {
        DockTone::Danger => theme().destructive.opacity(0.35),
        DockTone::Warning => warning().opacity(0.35),
        _ => theme().border.opacity(0.0),
    }
}

enum MicroBadge {
    None,
    Text(String, DockTone),
    Checkmark,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PopoverFlowLayout {
    body_line_two: String,
    separator_on_line_two: bool,
    action_on_line_two: String,
    body_rest: String,
    action_bottom: String,
}

/// Estimates rendered horizontal advance width in logical pixels for 12 pt Segoe UI / system
/// sans-serif copy so [`split_popover_lines`] wraps Line 2 beside the `32 x 32 px` popover icon
/// without overflowing onto a third indented line.
fn estimate_text_width_px(s: &str, semibold: bool) -> f32 {
    let mut width = 0.0_f32;
    for ch in s.chars() {
        let base = match ch {
            ' ' => 3.33,
            'i' | 'l' | 'j' | '!' | '|' | '.' | ',' | ':' | ';' | '\'' => 2.95,
            'I' => 3.25,
            'f' | 'r' | 't' | '(' | ')' | '[' | ']' | '-' | '/' | '\\' => 4.10,
            '"' | 'J' => 4.45,
            's' | 'z' | 'c' | 'x' | 'v' | 'y' | 'k' | 'L' => 5.60,
            'a' | 'e' => 6.15,
            '0'..='9' | 'u' | 'n' | 'h' | 'E' | 'F' | 'P' | 'S' | 'T' | 'Z' => 6.60,
            'b' | 'd' | 'g' | 'o' | 'p' | 'q' | '+' | '=' | '?' => 7.10,
            'A' | 'B' | 'C' | 'D' | 'G' | 'H' | 'K' | 'N' | 'O' | 'Q' | 'R' | 'U' | 'V' | 'X'
            | 'Y' => 7.65,
            'w' => 8.75,
            'm' => 10.30,
            'M' => 10.80,
            'W' => 11.50,
            '@' | '%' => 10.20,
            c if c.is_ascii() => 6.50,
            '\u{2E80}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7AF}' | '\u{F900}'..='\u{FAFF}' => 12.0,
            _ => 6.40,
        };
        width += base;
    }
    if semibold { width * 1.04 } else { width }
}

/// Splits popover copy into a 2-row right-of-icon header (`title` + optional `body_line_two`)
/// and a flush-left continuation block directly beneath the `32 x 32 px` icon.
fn split_popover_lines(
    title: &str,
    body: &str,
    action_hint: &str,
    right_col_px: f32,
) -> PopoverFlowLayout {
    let title_trimmed = title.trim();
    let body_trimmed = body.trim();
    let action_trimmed = action_hint.trim();

    // Conservative safety margins inside `right_col_px` (219 px -> 202 px title / 200 px Line 2)
    // so platform font metrics never wrap Line 2 onto a third indented line beside the icon.
    let title_budget = (right_col_px - 17.0).max(0.0);
    let line_two_budget = (right_col_px - 19.0).max(0.0);

    // If a long dynamic title (such as a lookalike warning) wraps to 2+ lines beside the icon,
    // the title itself occupies both beside-icon rows; start the body cleanly on Line 3.
    if estimate_text_width_px(title_trimmed, true) > title_budget {
        return PopoverFlowLayout {
            body_line_two: String::new(),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: body_trimmed.to_owned(),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    if body_trimmed.is_empty() {
        if !action_trimmed.is_empty()
            && estimate_text_width_px(action_trimmed, false) * 1.02 <= line_two_budget
        {
            return PopoverFlowLayout {
                body_line_two: String::new(),
                separator_on_line_two: false,
                action_on_line_two: action_trimmed.to_owned(),
                body_rest: String::new(),
                action_bottom: String::new(),
            };
        }
        return PopoverFlowLayout {
            body_line_two: String::new(),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: String::new(),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    let words: Vec<&str> = body_trimmed.split_whitespace().collect();
    let mut line_two_words: Vec<&str> = Vec::new();
    let mut used_px = 0.0_f32;
    let space_px = estimate_text_width_px(" ", false);

    for &word in &words {
        let word_px = estimate_text_width_px(word, false);
        let candidate_px = if line_two_words.is_empty() {
            word_px
        } else {
            used_px + space_px + word_px
        };
        if candidate_px <= line_two_budget {
            line_two_words.push(word);
            used_px = candidate_px;
        } else {
            break;
        }
    }

    if line_two_words.is_empty() {
        return PopoverFlowLayout {
            body_line_two: String::new(),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: body_trimmed.to_owned(),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    let split_idx = line_two_words.len();
    if split_idx < words.len() {
        return PopoverFlowLayout {
            body_line_two: line_two_words.join(" "),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: words[split_idx..].join(" "),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    // The entire body fit on Line 2 beside the icon.
    if action_trimmed.is_empty() {
        return PopoverFlowLayout {
            body_line_two: line_two_words.join(" "),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: String::new(),
            action_bottom: String::new(),
        };
    }

    let sep_with_space_px = estimate_text_width_px(" | ", false);
    let action_px = estimate_text_width_px(action_trimmed, false) * 1.02;
    if used_px + sep_with_space_px + action_px <= line_two_budget {
        return PopoverFlowLayout {
            body_line_two: line_two_words.join(" "),
            separator_on_line_two: true,
            action_on_line_two: action_trimmed.to_owned(),
            body_rest: String::new(),
            action_bottom: String::new(),
        };
    }

    let trailing_sep_px = estimate_text_width_px(" |", false);
    if used_px + trailing_sep_px <= line_two_budget {
        return PopoverFlowLayout {
            body_line_two: line_two_words.join(" "),
            separator_on_line_two: true,
            action_on_line_two: String::new(),
            body_rest: String::new(),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    // Body filled Line 2 so tightly that even `" |"` would overflow: pull the last word onto
    // Line 3 when possible so Line 3 reads `<last_word> | <action>` without a dangling `|`.
    if line_two_words.len() >= 2
        && let Some(last_word) = line_two_words.pop()
    {
        return PopoverFlowLayout {
            body_line_two: line_two_words.join(" "),
            separator_on_line_two: false,
            action_on_line_two: String::new(),
            body_rest: last_word.to_owned(),
            action_bottom: action_trimmed.to_owned(),
        };
    }

    // Single wide word filled Line 2 without room for `" |"`: render action cleanly on Line 3
    // with no dangling leading `"| "`.
    PopoverFlowLayout {
        body_line_two: line_two_words.join(" "),
        separator_on_line_two: false,
        action_on_line_two: String::new(),
        body_rest: String::new(),
        action_bottom: action_trimmed.to_owned(),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "dock icon button configures icon geometry, micro-badge, tooltip alignment, rich hover popover copy, and click action"
)]
fn dock_icon_button(
    test_id: &'static str,
    icon_kind: DockIconKind,
    icon_tone: DockTone,
    box_tone: DockTone,
    badge: MicroBadge,
    tooltip_align: Align,
    title: String,
    body: String,
    action_hint: String,
    dark_mode: bool,
    on_press: Option<Box<dyn Fn() + 'static>>,
) -> View {
    let svg_src = dock_svg_source(icon_kind, dark_mode);
    let pop_svg_src = dock_svg_source(icon_kind, dark_mode);
    let aria_label = title.clone();
    let flow = split_popover_lines(&title, &body, &action_hint, POPOVER_RIGHT_COL_PX);

    let mut right_col = view().flex_1().min_w(px(0.0)).gap(px(0.0)).child(
        text(title)
            .text_size(px(12.0))
            .font_weight(FontWeight::SEMIBOLD)
            .line_height(px(17.0))
            .whitespace_normal()
            .text_color(move || theme().popover_foreground),
    );

    if !flow.body_line_two.is_empty() || !flow.action_on_line_two.is_empty() {
        let mut line_two = text("")
            .text_size(px(12.0))
            .line_height(px(17.0))
            .whitespace_normal();
        if !flow.body_line_two.is_empty() {
            line_two = line_two.child(
                text(flow.body_line_two)
                    .text_size(px(12.0))
                    .text_color(move || theme().muted_foreground),
            );
        }
        if flow.separator_on_line_two {
            let sep = if flow.action_on_line_two.is_empty() {
                " |"
            } else {
                " | "
            };
            line_two = line_two.child(
                text(sep)
                    .text_size(px(12.0))
                    .text_color(move || theme().border),
            );
        }
        if !flow.action_on_line_two.is_empty() {
            line_two = line_two.child(
                text(flow.action_on_line_two)
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || theme().primary),
            );
        }
        right_col = right_col.child(line_two);
    }

    let mut popover_content = view().w_full().min_w(px(0.0)).gap(px(0.0)).child(
        view()
            .w_full()
            .min_w(px(0.0))
            .flex_row()
            .items_start()
            .gap(px(POPOVER_ICON_GAP_PX))
            .child(
                view()
                    .w(px(POPOVER_ICON_PX))
                    .h(px(POPOVER_ICON_PX))
                    .mt(px(1.0))
                    .p(px(2.0))
                    .rounded(px(7.0))
                    .flex_shrink(0.0)
                    .items_center()
                    .justify_center()
                    .bg(move || tone_popover_icon_bg(icon_tone))
                    .child(
                        svg(pop_svg_src)
                            .w(px(28.0))
                            .h(px(28.0))
                            .text_color(move || tone_icon_color(icon_tone))
                            .accessibility_elements_hidden(true),
                    ),
            )
            .child(right_col),
    );

    if !flow.body_rest.is_empty() || !flow.action_bottom.is_empty() {
        let mut bottom_text = text("")
            .w_full()
            .min_w(px(0.0))
            .text_size(px(12.0))
            .line_height(px(17.0))
            .whitespace_normal();
        if !flow.body_rest.is_empty() {
            bottom_text = bottom_text.child(
                text(flow.body_rest)
                    .text_size(px(12.0))
                    .text_color(move || theme().muted_foreground),
            );
            if !flow.action_bottom.is_empty() {
                bottom_text = bottom_text.child(
                    text(" | ")
                        .text_size(px(12.0))
                        .text_color(move || theme().border),
                );
            }
        }
        if !flow.action_bottom.is_empty() {
            bottom_text = bottom_text.child(
                text(flow.action_bottom)
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || theme().primary),
            );
        }
        popover_content = popover_content.child(bottom_text);
    }

    let rich_tooltip = base_tooltip()
        .placement(Placement::Bottom)
        .align(tooltip_align)
        .delay(120.0)
        .offset(px(8.0))
        .p(px(POPOVER_PAD_PX))
        .rounded(px(12.0))
        .w(px(POPOVER_WIDTH_PX))
        .bg(move || theme().popover)
        .border_1()
        .border_color(move || theme().border.opacity(0.65))
        .shadow_lg()
        .child(popover_content);

    let mut btn = nsh_ui_button()
        .variant(NshButtonVariant::Ghost)
        .icon_only(true)
        .test_id(test_id)
        .accessibility_label(Some(SharedString::from(aria_label)))
        .w(px(DOCK_BOX_PX))
        .h(px(DOCK_BOX_PX))
        .min_w(px(DOCK_BOX_PX))
        .min_h(px(DOCK_BOX_PX))
        .p(px(DOCK_INSET_PX))
        .rounded(px(10.0))
        .items_center()
        .justify_center()
        .bg(move || tone_soft_bg(box_tone))
        .border_1()
        .border_color(move || tone_border(box_tone))
        .tooltip(rich_tooltip)
        .child(
            svg(svg_src)
                .w(px(DOCK_ICON_PX))
                .h(px(DOCK_ICON_PX))
                .flex_shrink(0.0)
                .text_color(move || tone_icon_color(icon_tone))
                .accessibility_elements_hidden(true),
        );

    if let Some(handler) = on_press {
        btn = btn.on_press(move |_: &nsh_ui::PressEvent| handler());
    }

    let mut wrapper = view()
        .relative()
        .w(px(DOCK_BOX_PX))
        .h(px(DOCK_BOX_PX))
        .flex_shrink(0.0)
        .child(btn);

    match badge {
        MicroBadge::None => {}
        MicroBadge::Text(label, btone) => {
            wrapper = wrapper.child(
                view()
                    .absolute()
                    .top(px(-2.0))
                    .right(px(-2.0))
                    .min_w(px(14.0))
                    .h(px(14.0))
                    .px(px(3.0))
                    .rounded(px(999.0))
                    .items_center()
                    .justify_center()
                    .bg(move || tone_icon_color(btone))
                    .border_1()
                    .border_color(move || theme().card)
                    .child(
                        text(label)
                            .text_size(px(9.5))
                            .font_weight(FontWeight::BOLD)
                            .line_height(px(12.0))
                            .text_color(destructive_foreground),
                    ),
            );
        }
        MicroBadge::Checkmark => {
            wrapper = wrapper.child(
                view()
                    .absolute()
                    .top(px(-2.0))
                    .right(px(-2.0))
                    .w(px(12.0))
                    .h(px(12.0))
                    .rounded(px(999.0))
                    .items_center()
                    .justify_center()
                    .bg(success)
                    .border_1()
                    .border_color(move || theme().card)
                    .child(
                        svg(mini_tick_svg_source())
                            .w(px(7.5))
                            .h(px(7.5))
                            .text_color(destructive_foreground)
                            .accessibility_elements_hidden(true),
                    ),
            );
        }
    }

    wrapper
}

/// Renders the compact Option A Inline Header Dock containing all reading-pane privacy,
/// security, image loading, view-in-browser, one-click unsubscribe, and canvas toggle icons.
#[expect(
    clippy::too_many_arguments,
    reason = "inline header dock needs shield report, auth verdicts, surface state, image load state, browser URL, and unsubscribe target"
)]
pub fn trust_header_dock_view(
    store: AppStore,
    thread_id: ThreadId,
    shield: &ShieldReport,
    auth: &AuthenticationBadges,
    surface_mode: SurfaceMode,
    blind_loaded: bool,
    view_in_browser_url: Option<String>,
    unsubscribe_target: Option<String>,
) -> View {
    let blocked_trackers = shield.blocked_trackers.len();
    let media_beacons = shield.css_stats.stripped_media_urls;
    let total_blocked = blocked_trackers + media_beacons;
    let pending_images = shield.safe_remote_images.len();
    let homograph_alert = shield.phishing_alerts.first().cloned();
    let has_auth_failure =
        is_auth_failure(auth.spf) || is_auth_failure(auth.dkim) || is_auth_failure(auth.dmarc);
    let has_homograph = homograph_alert.is_some();
    let has_alert = has_auth_failure || has_homograph;
    let dark_mode = store.is_dark_mode();

    let tracker_summary = match total_blocked {
        0 => t!("shield.trackers_blocked_zero"),
        1 => t!("shield.trackers_blocked_one"),
        n => t!("shield.trackers_blocked", count = n.to_string()),
    };

    let shield_title = if total_blocked > 0 || has_alert {
        t!(
            "shield.dock_shield_blocked_title",
            summary = tracker_summary.as_str()
        )
    } else {
        t!("shield.dock_shield_clean_title")
    };
    let shield_tone = if has_homograph {
        DockTone::Danger
    } else if has_auth_failure {
        DockTone::Warning
    } else {
        DockTone::Accent
    };
    let shield_badge = if total_blocked > 0 {
        let count_str = if total_blocked > 99 {
            "99+".to_owned()
        } else {
            total_blocked.to_string()
        };
        MicroBadge::Text(count_str, shield_tone)
    } else {
        MicroBadge::None
    };

    let mut dock = view()
        .test_id("privacy-shield-banner")
        .flex_row()
        .items_center()
        .gap_1()
        .p_1()
        .rounded(px(12.0))
        .bg(move || theme().muted.opacity(0.75))
        .border_1()
        .border_color(move || theme().border.opacity(0.55))
        .flex_shrink(0.0);

    // 1. Privacy Shield icon (clicks toggle the full Privacy Details card below)
    dock = dock.child(dock_icon_button(
        "privacy-shield-toggle-btn",
        if has_alert {
            DockIconKind::ShieldAlert
        } else {
            DockIconKind::ShieldCheck
        },
        shield_tone,
        shield_tone,
        shield_badge,
        Align::Center,
        shield_title,
        t!("shield.dock_shield_body"),
        t!("shield.dock_shield_action"),
        dark_mode,
        Some(Box::new(move || {
            store.shield_details_open.update(|v| *v = !*v);
        })),
    ));

    // 2. Lookalike Domain Warning icon (icon-only mode: full domain + explanation on hover)
    if let Some(alert) = homograph_alert {
        let headline = t!("shield.homograph_warning", domain = alert.raw_host.as_str());
        let explanation = homograph_plain_explanation(&alert);
        dock = dock.child(dock_icon_button(
            "homograph-warning-banner",
            DockIconKind::Lookalike,
            DockTone::Danger,
            DockTone::Danger,
            MicroBadge::Text("!".to_owned(), DockTone::Danger),
            Align::Center,
            headline,
            explanation,
            t!("shield.dock_lookalike_action"),
            dark_mode,
            Some(Box::new(move || {
                store.shield_details_open.update(|v| *v = !*v);
            })),
        ));
    }

    // 3. Unified Remote Images icon (same photo glyph for pending load and private-loaded states)
    if pending_images > 0 {
        if !blind_loaded {
            let img_title = if pending_images == 1 {
                t!("shield.dock_images_blocked_one")
            } else {
                t!(
                    "shield.dock_images_blocked_title",
                    count = pending_images.to_string()
                )
            };
            let count_str = if pending_images > 99 {
                "99+".to_owned()
            } else {
                pending_images.to_string()
            };
            let tid_load = thread_id;
            dock = dock.child(dock_icon_button(
                "ohttp-load-images-btn",
                DockIconKind::Image,
                DockTone::Warning,
                DockTone::Warning,
                MicroBadge::Text(count_str, DockTone::Warning),
                Align::Center,
                img_title,
                t!("shield.dock_images_blocked_body"),
                t!("shield.dock_images_load_action"),
                dark_mode,
                Some(Box::new(move || {
                    store.load_blind_images_for_thread(tid_load.clone());
                })),
            ));
        } else {
            dock = dock.child(dock_icon_button(
                "ohttp-images-loaded-btn",
                DockIconKind::Image,
                DockTone::Success,
                DockTone::Success,
                MicroBadge::Checkmark,
                Align::Center,
                t!("shield.images_loaded_blind"),
                t!("shield.dock_images_loaded_body"),
                t!("shield.dock_images_loaded_action"),
                dark_mode,
                None,
            ));
        }
    }

    // 4. View in Browser icon (extracted from boilerplate "View this email in your browser" link)
    if let Some(browser_url) = view_in_browser_url {
        dock = dock.child(dock_icon_button(
            "view-in-browser-btn",
            DockIconKind::BrowserWindowLaunch,
            DockTone::Accent,
            DockTone::Neutral,
            MicroBadge::None,
            Align::End,
            t!("shield.dock_browser_title"),
            t!("shield.dock_browser_body"),
            t!("shield.dock_browser_action"),
            dark_mode,
            Some(Box::new(move || {
                open_browser_url(browser_url.clone());
            })),
        ));
    }

    // 5. One-Click Unsubscribe icon (64-degree right-to-left red 1.5px slashed envelope)
    if let Some(target) = unsubscribe_target {
        dock = dock.child(dock_icon_button(
            "one-click-unsubscribe-btn",
            DockIconKind::UnsubscribeSlash64Red,
            DockTone::Accent,
            DockTone::Neutral,
            MicroBadge::None,
            Align::End,
            t!("shield.dock_unsubscribe_title"),
            t!("shield.dock_unsubscribe_body"),
            t!("shield.dock_unsubscribe_action"),
            dark_mode,
            Some(Box::new(move || {
                store.trigger_one_click_unsubscribe(&target);
            })),
        ));
    }

    // 6. Light / Dark Canvas toggle icon
    let (canvas_icon, canvas_tone, canvas_title, canvas_body, canvas_action) = match surface_mode {
        SurfaceMode::Light => (
            DockIconKind::Sun,
            DockTone::Warning,
            t!("shield.dock_canvas_light_title"),
            t!("shield.dock_canvas_light_body"),
            t!("shield.dock_canvas_to_dark"),
        ),
        SurfaceMode::Dark => (
            DockIconKind::Moon,
            DockTone::Accent,
            t!("shield.dock_canvas_dark_title"),
            t!("shield.dock_canvas_dark_body"),
            t!("shield.dock_canvas_to_light"),
        ),
    };
    dock = dock.child(dock_icon_button(
        "surface-toggle-btn",
        canvas_icon,
        canvas_tone,
        DockTone::Neutral,
        MicroBadge::None,
        Align::End,
        canvas_title,
        canvas_body,
        canvas_action,
        dark_mode,
        Some(Box::new(move || {
            store.toggle_message_surface();
        })),
    ));

    dock
}

/// Renders the collapsible Privacy Shield Details drawer shown only when the user clicks the
/// Privacy Shield icon in [`trust_header_dock_view`].
pub fn shield_details_drawer_view(
    store: AppStore,
    shield: &ShieldReport,
    auth: &AuthenticationBadges,
    surface_hint: &SurfaceHint,
    blind_loaded: bool,
) -> impl IntoElement {
    let blocked_trackers = shield.blocked_trackers.len();
    let media_beacons = shield.css_stats.stripped_media_urls;
    let stripped_params = shield.stripped_query_params;
    let total_blocked = blocked_trackers + media_beacons;
    let pending_images = shield.safe_remote_images.len();
    let homograph_alert = shield.phishing_alerts.first().cloned();
    let auto_light = matches!(surface_hint, SurfaceHint::PreserveLight { .. });
    let has_auth_failure =
        is_auth_failure(auth.spf) || is_auth_failure(auth.dkim) || is_auth_failure(auth.dmarc);
    let has_homograph = homograph_alert.is_some();

    let tracker_label = match total_blocked {
        0 => t!("shield.trackers_blocked_zero"),
        1 => t!("shield.trackers_blocked_one"),
        n => t!("shield.trackers_blocked", count = n.to_string()),
    };
    let auth_snapshot = auth.clone();

    when(
        move || store.shield_details_open.get(),
        move || {
            let auth_inner = auth_snapshot.clone();
            let tracker_inner = tracker_label.clone();
            let alert_inner = homograph_alert.clone();
            view()
                .test_id("privacy-shield-details")
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .py_2p5()
                .gap_2()
                .rounded(px(12.0))
                .bg(move || theme().card)
                .border_1()
                .border_color(move || {
                    if has_homograph {
                        theme().destructive
                    } else if has_auth_failure {
                        warning()
                    } else {
                        theme().border
                    }
                })
                .child(
                    text(move || t!("shield.details_title"))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().card_foreground),
                )
                .children(alert_inner.map(|alert| {
                    let headline = t!("shield.homograph_warning", domain = alert.raw_host.as_str());
                    let explanation = homograph_plain_explanation(&alert);
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .px_2p5()
                        .py_2()
                        .gap_0p5()
                        .rounded(px(8.0))
                        .bg(move || theme().destructive.opacity(0.10))
                        .border_1()
                        .border_color(move || theme().destructive.opacity(0.40))
                        .child(
                            text(headline)
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().destructive),
                        )
                        .child(
                            text(explanation)
                                .text_xs()
                                .text_color(move || theme().card_foreground),
                        )
                }))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_1p5()
                        .child(auth_badge("shield.auth_spf", auth_inner.spf))
                        .child(auth_badge("shield.auth_dkim", auth_inner.dkim))
                        .child(auth_badge("shield.auth_dmarc", auth_inner.dmarc))
                        .child(auth_badge("shield.auth_bimi", auth_inner.bimi)),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_1p5()
                        .child(ui_badge(
                            tracker_inner,
                            if total_blocked > 0 {
                                BadgeTone::Encrypted
                            } else {
                                BadgeTone::Neutral
                            },
                            Some(UiIcon::ShieldCheck),
                        ))
                        .children((media_beacons > 0).then(|| {
                            let label = if media_beacons == 1 {
                                t!("shield.media_beacons_stripped_one")
                            } else {
                                t!(
                                    "shield.media_beacons_stripped",
                                    count = media_beacons.to_string()
                                )
                            };
                            ui_badge(label, BadgeTone::Neutral, Some(UiIcon::Shield))
                        }))
                        .children((stripped_params > 0).then(|| {
                            let label = if stripped_params == 1 {
                                t!("shield.params_stripped_one")
                            } else {
                                t!(
                                    "shield.params_stripped",
                                    count = stripped_params.to_string()
                                )
                            };
                            ui_badge(label, BadgeTone::Neutral, Some(UiIcon::Link))
                        }))
                        .children((pending_images > 0 && !blind_loaded).then(|| {
                            let label = if pending_images == 1 {
                                t!("shield.images_pending_one")
                            } else {
                                t!("shield.images_pending", count = pending_images.to_string())
                            };
                            ui_badge(label, BadgeTone::Neutral, Some(UiIcon::Lock))
                        }))
                        .children(auto_light.then(|| {
                            ui_badge(
                                t!("viewport.surface_auto_light"),
                                BadgeTone::Neutral,
                                Some(UiIcon::Sun),
                            )
                        })),
                )
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .gap_0p5()
                        .child(
                            text(move || t!("shield.how_it_works"))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || theme().card_foreground),
                        )
                        .child(
                            text(move || t!("shield.how_it_works_body"))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
        },
    )
}

const fn is_auth_failure(verdict: AuthVerdict) -> bool {
    matches!(
        verdict,
        AuthVerdict::Fail | AuthVerdict::SoftFail | AuthVerdict::PermError
    )
}

fn auth_badge(key: &'static str, verdict: AuthVerdict) -> impl IntoElement {
    let (tone, verdict_key) = match verdict {
        AuthVerdict::Pass => (BadgeTone::Success, "shield.verdict_pass"),
        AuthVerdict::Fail | AuthVerdict::SoftFail | AuthVerdict::PermError => {
            (BadgeTone::Danger, "shield.verdict_fail")
        }
        AuthVerdict::Neutral | AuthVerdict::TempError | AuthVerdict::None => {
            (BadgeTone::Neutral, "shield.verdict_none")
        }
    };
    let verdict_text = t!(verdict_key);
    ui_badge(t!(key, verdict = verdict_text), tone, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_preserves_body_and_fits_line_two(body: &str, flow: &PopoverFlowLayout) {
        let line_two_budget = POPOVER_RIGHT_COL_PX - 19.0;
        let mut combined_line_two = flow.body_line_two.clone();
        if flow.separator_on_line_two {
            if flow.action_on_line_two.is_empty() {
                combined_line_two.push_str(" |");
            } else {
                combined_line_two.push_str(" | ");
                combined_line_two.push_str(&flow.action_on_line_two);
            }
        } else if !flow.action_on_line_two.is_empty() {
            combined_line_two.push_str(&flow.action_on_line_two);
        }
        assert!(
            estimate_text_width_px(&combined_line_two, false) <= line_two_budget + 0.5,
            "Line 2 must never overflow right column budget ({line_two_budget} px): {combined_line_two:?}"
        );

        let orig_words: Vec<&str> = body.split_whitespace().collect();
        let mut flow_words: Vec<&str> = flow.body_line_two.split_whitespace().collect();
        flow_words.extend(flow.body_rest.split_whitespace());
        assert_eq!(
            flow_words, orig_words,
            "all body words must be preserved in order"
        );
        assert!(
            !(flow.separator_on_line_two && flow.body_line_two.is_empty()),
            "separator must never dangle without preceding body text"
        );
    }

    #[test]
    fn dock_box_and_popover_column_geometry_leave_true_inset_inside_border() {
        assert!((DOCK_BOX_PX - (DOCK_ICON_PX + DOCK_INSET_PX * 2.0 + 2.0)).abs() < f32::EPSILON);
        assert!((POPOVER_RIGHT_COL_PX - 219.0).abs() < f32::EPSILON);
    }

    #[test]
    fn split_popover_lines_covers_all_six_trust_dock_popovers() {
        // 1. Privacy Shield (blocked and clean)
        let shield_body = "Tracking pixels and query parameters are stripped automatically. SPF/DKIM/DMARC inspected.";
        let shield_action = "Click to toggle Privacy Details";
        for title in [
            "Privacy Shield: Blocked 1 tracker",
            "Privacy Shield: Verified and Clean",
        ] {
            let flow = split_popover_lines(title, shield_body, shield_action, POPOVER_RIGHT_COL_PX);
            assert!(
                !flow.body_line_two.is_empty(),
                "1-line shield title should place Line 2 beside icon: {title}"
            );
            assert!(!flow.body_rest.is_empty());
            assert_eq!(flow.action_bottom, shield_action);
            assert!(!flow.separator_on_line_two);
            assert_preserves_body_and_fits_line_two(shield_body, &flow);
        }

        // 2. Long Lookalike domain warning wraps title beside icon; body starts on Line 3
        let lookalike_title = "Potential lookalike domain detected: us.list-manage.com";
        let lookalike_body = "The visible link text names a different site than its real destination \"us.list-manage.com\".";
        let lookalike_action = "Hover any link in the email to inspect its destination";
        let lookalike = split_popover_lines(
            lookalike_title,
            lookalike_body,
            lookalike_action,
            POPOVER_RIGHT_COL_PX,
        );
        assert!(lookalike.body_line_two.is_empty());
        assert_eq!(lookalike.body_rest, lookalike_body);
        assert_eq!(lookalike.action_bottom, lookalike_action);
        assert!(!lookalike.separator_on_line_two);
        assert_preserves_body_and_fits_line_two(lookalike_body, &lookalike);

        // 3. Images blocked (singular & plural)
        let img_blocked_body =
            "Remote images are paused so senders cannot track when or where you open this message.";
        let img_blocked_action = "Click this icon to load images privately now";
        for title in [
            "1 remote image blocked for privacy",
            "3 remote images blocked for privacy",
        ] {
            let flow = split_popover_lines(
                title,
                img_blocked_body,
                img_blocked_action,
                POPOVER_RIGHT_COL_PX,
            );
            assert!(!flow.body_line_two.is_empty());
            assert!(!flow.body_rest.is_empty());
            assert_eq!(flow.action_bottom, img_blocked_action);
            assert_preserves_body_and_fits_line_two(img_blocked_body, &flow);
        }

        // 4. Images loaded (reference screenshot copy + locale copy)
        let loaded_ref_body = "Remote images for this message were fetched cleanly without exposing your local IP or referrer headers.";
        let loaded_ref = split_popover_lines(
            "Images loaded privately",
            loaded_ref_body,
            "Loaded privately",
            POPOVER_RIGHT_COL_PX,
        );
        assert_eq!(loaded_ref.body_line_two, "Remote images for this message");
        assert_eq!(
            loaded_ref.body_rest,
            "were fetched cleanly without exposing your local IP or referrer headers."
        );
        assert_eq!(loaded_ref.action_bottom, "Loaded privately");
        assert_preserves_body_and_fits_line_two(loaded_ref_body, &loaded_ref);

        let loaded_locale_body =
            "Remote images were fetched cleanly without exposing tracking headers.";
        let loaded_locale = split_popover_lines(
            "Images loaded privately",
            loaded_locale_body,
            "Loaded privately",
            POPOVER_RIGHT_COL_PX,
        );
        assert!(!loaded_locale.body_line_two.is_empty());
        assert!(!loaded_locale.body_rest.is_empty());
        assert_eq!(loaded_locale.action_bottom, "Loaded privately");
        assert_preserves_body_and_fits_line_two(loaded_locale_body, &loaded_locale);

        // 5. View in Browser
        let browser_body =
            "Extracted from the top of this newsletter so the email body stays clean.";
        let browser_action = "Click to open web version externally";
        let browser = split_popover_lines(
            "View this email in your browser",
            browser_body,
            browser_action,
            POPOVER_RIGHT_COL_PX,
        );
        assert!(!browser.body_line_two.is_empty());
        assert!(!browser.body_rest.is_empty());
        assert_eq!(browser.action_bottom, browser_action);
        assert_preserves_body_and_fits_line_two(browser_body, &browser);

        // 6. One-Click Unsubscribe
        let unsub_body = "This sender supports instant RFC 8058 one-click unsubscribe without visiting a web page.";
        let unsub_action = "Click to unsubscribe immediately";
        let unsub = split_popover_lines(
            "One-Click Unsubscribe (RFC 8058)",
            unsub_body,
            unsub_action,
            POPOVER_RIGHT_COL_PX,
        );
        assert!(!unsub.body_line_two.is_empty());
        assert!(!unsub.body_rest.is_empty());
        assert_eq!(unsub.action_bottom, unsub_action);
        assert_preserves_body_and_fits_line_two(unsub_body, &unsub);

        // 7. Light and Dark canvas toggle
        for (title, body, action) in [
            (
                "Light email canvas active",
                "Email body uses a crisp light paper canvas to preserve original newsletter artwork.",
                "Click to switch to Dark canvas",
            ),
            (
                "Dark email canvas active",
                "Email body is adapted to a dark surface for comfortable low-light reading.",
                "Click to switch to Light canvas",
            ),
        ] {
            let flow = split_popover_lines(title, body, action, POPOVER_RIGHT_COL_PX);
            assert!(!flow.body_line_two.is_empty());
            assert!(!flow.body_rest.is_empty());
            assert_eq!(flow.action_bottom, action);
            assert_preserves_body_and_fits_line_two(body, &flow);
        }
    }

    #[test]
    fn split_popover_lines_handles_short_body_edge_cases_without_dangling_separator() {
        // Both short body and short action fit together on Line 2 beside the icon.
        let inline_both =
            split_popover_lines("Short title", "All good.", "Undo", POPOVER_RIGHT_COL_PX);
        assert_eq!(inline_both.body_line_two, "All good.");
        assert!(inline_both.separator_on_line_two);
        assert_eq!(inline_both.action_on_line_two, "Undo");
        assert!(inline_both.body_rest.is_empty());
        assert!(inline_both.action_bottom.is_empty());
        assert_preserves_body_and_fits_line_two("All good.", &inline_both);

        // Entire body + trailing `" |"` fit on Line 2; longer action wraps cleanly to Line 3.
        let action_below = split_popover_lines(
            "Short title",
            "Remote images loaded.",
            "Click to inspect full details in Privacy Shield",
            POPOVER_RIGHT_COL_PX,
        );
        assert_eq!(action_below.body_line_two, "Remote images loaded.");
        assert!(action_below.separator_on_line_two);
        assert!(action_below.action_on_line_two.is_empty());
        assert!(action_below.body_rest.is_empty());
        assert_eq!(
            action_below.action_bottom,
            "Click to inspect full details in Privacy Shield"
        );
        assert_preserves_body_and_fits_line_two("Remote images loaded.", &action_below);

        // Body fills Line 2 tightly without space for `" |"`: pulls last word onto Line 3 so
        // Line 3 reads `<last_word> | <action>` with zero dangling leading separator.
        let tight_body = "Remote images were fetched cleanly.";
        let tight = split_popover_lines(
            "Short title",
            tight_body,
            "Loaded privately",
            POPOVER_RIGHT_COL_PX,
        );
        assert_eq!(tight.body_line_two, "Remote images were fetched");
        assert!(!tight.separator_on_line_two);
        assert_eq!(tight.body_rest, "cleanly.");
        assert_eq!(tight.action_bottom, "Loaded privately");
        assert_preserves_body_and_fits_line_two(tight_body, &tight);
    }
}
