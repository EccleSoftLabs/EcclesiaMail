//! Quiet Privacy Shield strip showing combined pluralized tracker protection by default,
//! escalating to amber/danger only on authentication failures or lookalike domain alerts, with
//! collapsible Privacy Details (SPF/DKIM/DMARC/BIMI, probe telemetry, and plain-language
//! `"How this works"` note), one-click private image loading, RFC 8058 One-Click Unsubscribe,
//! and per-message light/dark surface toggle controls.

use ecclesiamail_core::ThreadId;
use ecclesiamail_renderer::{
    AuthVerdict, AuthenticationBadges, ShieldReport, SurfaceHint, SurfaceMode,
};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::theme::{destructive_foreground, warning};
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, icon, ui_badge, ui_button, ui_tooltip,
};

use super::url_hover::homograph_plain_explanation;

/// Renders the quiet Privacy Shield strip, any UTS #39 lookalike domain warning banner, and
/// the collapsible Privacy Details card.
#[expect(
    clippy::too_many_arguments,
    reason = "shield banner receives immutable render report, auth verdicts, surface state, and unsubscribe metadata"
)]
pub fn shield_banner_view(
    store: AppStore,
    thread_id: ThreadId,
    shield: &ShieldReport,
    auth: &AuthenticationBadges,
    surface_hint: &SurfaceHint,
    surface_mode: SurfaceMode,
    blind_loaded: bool,
    unsubscribe_target: Option<String>,
) -> View {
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
    let has_alert = has_auth_failure || has_homograph;

    let tracker_label = match total_blocked {
        0 => t!("shield.trackers_blocked_zero"),
        1 => t!("shield.trackers_blocked_one"),
        n => t!("shield.trackers_blocked", count = n.to_string()),
    };
    let toggle_label = if has_alert {
        format!("{} - {}", t!("shield.title"), tracker_label)
    } else {
        format!("{} - {}", t!("shield.quiet_summary"), tracker_label)
    };
    let tracker_label_details = tracker_label;
    let auth_snapshot = auth.clone();
    let tid_images = thread_id;

    view()
        .w_full()
        .min_w(px(0.0))
        .gap_2()
        .children(homograph_alert.map(|alert| {
            let headline = t!("shield.homograph_warning", domain = alert.raw_host.as_str());
            let explanation = homograph_plain_explanation(&alert);
            view()
                .test_id("homograph-warning-banner")
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .py_2p5()
                .flex_row()
                .items_start()
                .gap_2p5()
                .rounded(px(8.0))
                .bg(move || theme().destructive)
                .child(icon(UiIcon::AlertTriangle, 19.0, destructive_foreground))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_0p5()
                        .child(
                            text(headline)
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(destructive_foreground),
                        )
                        .child(
                            text(explanation)
                                .text_xs()
                                .text_color(destructive_foreground),
                        ),
                )
        }))
        .child(
            view()
                .test_id("privacy-shield-banner")
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .py_1p5()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .rounded(px(8.0))
                .bg(move || {
                    if has_homograph {
                        theme().destructive.opacity(0.10)
                    } else if has_auth_failure {
                        warning().opacity(0.14)
                    } else {
                        theme().muted.opacity(0.45)
                    }
                })
                .border_1()
                .border_color(move || {
                    if has_homograph {
                        theme().destructive
                    } else if has_auth_failure {
                        warning()
                    } else {
                        theme().border.opacity(0.70)
                    }
                })
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_1p5()
                        .child(
                            ui_button(
                                move || SharedString::from(toggle_label.clone()),
                                if has_alert {
                                    ButtonVariant::Outline
                                } else {
                                    ButtonVariant::Ghost
                                },
                                ControlSize::Md,
                                Some(if has_alert {
                                    UiIcon::ShieldAlert
                                } else {
                                    UiIcon::ShieldCheck
                                }),
                                move || store.shield_details_open.update(|v| *v = !*v),
                            )
                            .test_id("privacy-shield-toggle-btn"),
                        )
                        .children(has_alert.then(|| {
                            ui_badge(
                                if has_homograph {
                                    t!("url_hover.punycode_alert")
                                } else {
                                    t!("shield.verdict_fail")
                                },
                                if has_homograph {
                                    BadgeTone::Danger
                                } else {
                                    BadgeTone::Warning
                                },
                                Some(UiIcon::AlertTriangle),
                            )
                        })),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .min_w(px(0.0))
                        .gap_1p5()
                        .children((pending_images > 0 && !blind_loaded).then(move || {
                            let use_ohttp = store.has_ohttp_relay();
                            let btn = ui_button(
                                move || {
                                    SharedString::from(if store.has_ohttp_relay() {
                                        t!("shield.load_images_blind")
                                    } else {
                                        t!("shield.load_images_direct")
                                    })
                                },
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(if use_ohttp { UiIcon::Lock } else { UiIcon::Eye }),
                                move || store.load_blind_images_for_thread(tid_images.clone()),
                            )
                            .test_id("ohttp-load-images-btn");
                            if use_ohttp {
                                btn
                            } else {
                                btn.tooltip(ui_tooltip(move || {
                                    SharedString::from(t!("shield.load_images_direct_warning"))
                                }))
                            }
                        }))
                        .children((pending_images > 0 && blind_loaded).then(|| {
                            ui_badge(
                                t!("shield.images_loaded_blind"),
                                BadgeTone::Neutral,
                                Some(UiIcon::Check),
                            )
                        }))
                        .children(unsubscribe_target.map(|target| {
                            ui_button(
                                move || SharedString::from(t!("shield.unsubscribe_one_click")),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::MailOpen),
                                move || store.trigger_one_click_unsubscribe(&target),
                            )
                            .test_id("one-click-unsubscribe-btn")
                        }))
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(match surface_mode {
                                        SurfaceMode::Light => t!("viewport.surface_light"),
                                        SurfaceMode::Dark => t!("viewport.surface_dark"),
                                    })
                                },
                                ButtonVariant::Ghost,
                                ControlSize::Md,
                                Some(match surface_mode {
                                    SurfaceMode::Light => UiIcon::Sun,
                                    SurfaceMode::Dark => UiIcon::Moon,
                                }),
                                move || store.toggle_message_surface(),
                            )
                            .test_id("surface-toggle-btn"),
                        ),
                ),
        )
        .child(when(
            move || store.shield_details_open.get() || has_auth_failure,
            move || {
                let auth_inner = auth_snapshot.clone();
                let tracker_inner = tracker_label_details.clone();
                view()
                    .test_id("privacy-shield-details")
                    .w_full()
                    .min_w(px(0.0))
                    .px_3()
                    .py_2p5()
                    .gap_2()
                    .rounded(px(8.0))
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
        ))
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
