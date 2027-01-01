//! Option A Inline Header Trust & Action Dock for the reading pane.
//!
//! Replaces full-width warning banners and multi-row pill strips with a single compact header
//! icon cluster (`26 px` baseline-locked vector icons inside `29 x 29 px` boxes with `1.5 pt`
//! inset):
//! - Privacy Shield (toggles collapsible SPF/DKIM/DMARC/BIMI & tracker details card)
//! - Lookalike Domain Warning (`icon-only` red triangle + `!` micro-badge)
//! - Unified Remote Images Icon (same photo glyph for pending load and private-loaded states)
//! - View in Browser (`window-launch` icon extracted from boilerplate newsletter header links)
//! - One-Click Unsubscribe (`64-degree` right-to-left red `1.5 px` slashed envelope)
//! - Light / Dark Canvas Toggle (Sun / Moon)
//!
//! Hovering any icon displays a `6 px`-inset Ecclesia popover (`max-width: 266 px`) with a
//! `32 x 32 px` tinted icon badge, aligned heading, and continuous body + `| action` text.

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

const DOCK_BOX_PX: f32 = 29.0;
const DOCK_ICON_PX: f32 = 26.0;
const DOCK_INSET_PX: f32 = 1.5;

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

#[expect(
    clippy::too_many_arguments,
    reason = "dock icon button configures icon geometry, micro-badge, rich hover popover copy, and click action"
)]
fn dock_icon_button(
    test_id: &'static str,
    icon_kind: DockIconKind,
    icon_tone: DockTone,
    box_tone: DockTone,
    badge: MicroBadge,
    title: String,
    body: String,
    action_hint: String,
    dark_mode: bool,
    on_press: Option<Box<dyn Fn() + 'static>>,
) -> View {
    let svg_src = dock_svg_source(icon_kind, dark_mode);
    let pop_svg_src = dock_svg_source(icon_kind, dark_mode);
    let aria_label = title.clone();

    let popover_content = view()
        .w_full()
        .min_w(px(0.0))
        .gap_1()
        .child(
            view()
                .flex_row()
                .items_start()
                .gap(px(7.0))
                .child(
                    view()
                        .w(px(32.0))
                        .h(px(32.0))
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
                .child(
                    view().flex_1().min_w(px(0.0)).child(
                        text(title)
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(17.0))
                            .text_color(move || theme().popover_foreground),
                    ),
                ),
        )
        .child(
            text("")
                .text_xs()
                .line_height(px(17.0))
                .whitespace_normal()
                .child(
                    text(body)
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .child(text(" | ").text_xs().text_color(move || theme().border))
                .child(
                    text(action_hint)
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || theme().primary),
                ),
        );

    let rich_tooltip = base_tooltip()
        .placement(Placement::Bottom)
        .align(Align::End)
        .delay(120.0)
        .offset(px(8.0))
        .p(px(6.0))
        .rounded(px(12.0))
        .min_w(px(224.0))
        .max_w(px(266.0))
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
