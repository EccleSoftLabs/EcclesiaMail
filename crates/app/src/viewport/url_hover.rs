//! Anchored full-URL safety hover pill with strict scheme allowlist enforcement (`https`, `http`,
//! `mailto`, `#` ONLY, blocking `file://`, `javascript:`, `ms-msdt:`, `data:`) and a
//! high-friction Phishing Confirmation Interstitial whenever opening links with active UTS #39
//! Punycode homograph alerts.

use std::time::Duration;

use ecclesiamail_renderer::{PhishingAlert, PhishingReason};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::theme::success;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_badge, ui_button,
    ui_icon_button, ui_separator,
};

/// Plain-language explanation showing both the visible domain and real Punycode destination so
/// readers understand why a link triggered a lookalike domain warning.
#[must_use]
pub(crate) fn homograph_plain_explanation(alert: &PhishingAlert) -> String {
    match alert.reason {
        PhishingReason::PunycodeHomograph => t!(
            "url_hover.explain_homograph",
            visible = alert.unicode_host.as_str(),
            real = alert.raw_host.as_str()
        ),
        PhishingReason::MixedScriptSpoof => t!(
            "url_hover.explain_mixed_script",
            visible = alert.unicode_host.as_str(),
            real = alert.raw_host.as_str()
        ),
        PhishingReason::AuthoritySpoof => {
            t!(
                "url_hover.explain_authority",
                real = alert.raw_host.as_str()
            )
        }
        PhishingReason::DisplayDomainMismatch => {
            t!("url_hover.explain_mismatch", real = alert.raw_host.as_str())
        }
    }
}

/// Returns `true` strictly for allowed external launch schemes (`https://`, `http://`, `mailto:`, `#`).
///
/// Rejects `file://`, `smb://`, `javascript:`, `vbscript:`, `ms-msdt:`, `search-ms:`, and `data:`.
#[must_use]
pub fn is_safe_launch_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.starts_with('#') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")
}

/// Renders the anchored URL safety hover pill whenever `store.hovered_link` holds an inspected URL.
pub fn url_hover_pill(store: AppStore) -> impl IntoElement {
    let copied = signal(false);

    when(
        move || store.hovered_link.with(Option::is_some),
        move || {
            let is_https = move || {
                store.hovered_link.with(|opt| {
                    opt.as_ref().is_some_and(|u| {
                        u.alert.is_none()
                            && u.url.as_ref().to_ascii_lowercase().starts_with("https://")
                    })
                })
            };
            let is_punycode = move || {
                store
                    .hovered_link
                    .with(|opt| opt.as_ref().is_some_and(|u| u.alert.is_some()))
            };
            let is_blocked_scheme = move || {
                store
                    .hovered_link
                    .with(|opt| opt.as_ref().is_some_and(|u| !is_safe_launch_url(&u.url)))
            };
            let is_insecure_http = move || {
                store.hovered_link.with(|opt| {
                    opt.as_ref()
                        .is_some_and(|u| u.url.as_ref().to_ascii_lowercase().starts_with("http://"))
                })
            };

            view()
                .test_id("url-hover-pill")
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .py_2()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_3()
                .rounded(px(10.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || {
                    if is_punycode() || is_insecure_http() || is_blocked_scheme() {
                        theme().destructive
                    } else if is_https() {
                        success()
                    } else {
                        theme().border
                    }
                })
                .shadow_md()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(when(is_blocked_scheme, move || {
                                    ui_badge(
                                        move || SharedString::from(t!("url_hover.scheme_blocked")),
                                        BadgeTone::Danger,
                                        Some(UiIcon::ShieldAlert),
                                    )
                                }))
                                .child(when(
                                    move || !is_blocked_scheme() && is_punycode(),
                                    move || {
                                        ui_badge(
                                            move || {
                                                SharedString::from(t!("url_hover.punycode_alert"))
                                            },
                                            BadgeTone::Danger,
                                            Some(UiIcon::ShieldAlert),
                                        )
                                    },
                                ))
                                .child(when(
                                    move || !is_blocked_scheme() && !is_punycode() && is_https(),
                                    move || {
                                        ui_badge(
                                            move || SharedString::from(t!("url_hover.https_safe")),
                                            BadgeTone::Success,
                                            Some(UiIcon::Lock),
                                        )
                                    },
                                ))
                                .child(when(
                                    move || {
                                        !is_blocked_scheme() && !is_punycode() && is_insecure_http()
                                    },
                                    move || {
                                        ui_badge(
                                            move || {
                                                SharedString::from(t!("url_hover.http_insecure"))
                                            },
                                            BadgeTone::Danger,
                                            Some(UiIcon::AlertTriangle),
                                        )
                                    },
                                )),
                        )
                        .child(
                            text(move || {
                                store.hovered_link.get().map(|u| u.url).unwrap_or_default()
                            })
                            .selectable(true)
                            .text_xs()
                            .text_color(move || {
                                if is_punycode() || is_insecure_http() || is_blocked_scheme() {
                                    theme().destructive
                                } else if is_https() {
                                    success()
                                } else {
                                    theme().popover_foreground
                                }
                            }),
                        )
                        .child(when(is_punycode, move || {
                            text(move || {
                                store
                                    .hovered_link
                                    .get()
                                    .and_then(|u| u.alert)
                                    .map(|a| {
                                        format!(
                                            "{} {}",
                                            t!(
                                                "shield.homograph_warning",
                                                domain = a.raw_host.as_str()
                                            ),
                                            homograph_plain_explanation(&a)
                                        )
                                    })
                                    .unwrap_or_default()
                            })
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                        })),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1()
                        .child(ui_button(
                            move || {
                                SharedString::from(if copied.get() {
                                    t!("url_hover.copied")
                                } else {
                                    t!("url_hover.copy")
                                })
                            },
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Copy),
                            move || {
                                if let Some(u) = store.hovered_link.get_untracked() {
                                    let url = u.url.to_string();
                                    spawn(async move {
                                        let _ = set_clipboard_text(url).await;
                                    });
                                    copied.set(true);
                                }
                            },
                        ))
                        .child(
                            ui_button(
                                move || SharedString::from(t!("url_hover.open")),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::ExternalLink),
                                move || {
                                    let Some(u) = store.hovered_link.get_untracked() else {
                                        return;
                                    };
                                    if !is_safe_launch_url(&u.url) {
                                        store.toasts.push(
                                            t!("url_hover.scheme_blocked"),
                                            Duration::from_secs(4),
                                        );
                                        return;
                                    }
                                    if u.alert.is_some() {
                                        // Require explicit high-friction confirmation on phishing alerts.
                                        store.pending_phish_confirm.set(Some(u));
                                        return;
                                    }
                                    let url = u.url.to_string();
                                    spawn(async move {
                                        let _ = open_url(url).await;
                                    });
                                },
                            )
                            .test_id("url-hover-open-btn"),
                        )
                        .child(ui_icon_button(
                            UiIcon::Close,
                            move || Some(SharedString::from(t!("viewport.close"))),
                            ControlSize::Md,
                            || false,
                            move || {
                                copied.set(false);
                                store.hovered_link.set(None);
                            },
                        )),
                )
                .child(icon(UiIcon::Link, 12.0, move || theme().muted_foreground))
        },
    )
}

/// High-friction confirmation interstitial displayed when opening a URL flagged by UTS #39
/// Punycode homograph detection.
pub fn phishing_confirm_modal(store: AppStore) -> impl IntoElement {
    when(
        move || store.pending_phish_confirm.with(Option::is_some),
        move || {
            let close = move || store.pending_phish_confirm.set(None);
            dismissible_dialog(
                t!("url_hover.phish_confirm_title"),
                DialogPlacement::Centered { top: px(72.0) },
                close,
                dialog_card(
                    view()
                        .test_id("phishing-confirm-modal")
                        .w(px(500.0))
                        .child(dialog_close_button(close))
                        .child(dialog_header(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::ShieldAlert, 18.0, move || theme().destructive))
                                .child(
                                    text(move || t!("url_hover.phish_confirm_title"))
                                        .role(AccessibilityRole::Header)
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().destructive),
                                ),
                        ))
                        .child(ui_separator())
                        .child(
                            dialog_body()
                                .gap_3()
                                .child(
                                    text(move || {
                                        store
                                            .pending_phish_confirm
                                            .get()
                                            .map(|u| {
                                                let host = u
                                                    .alert
                                                    .as_ref()
                                                    .map(|a| a.raw_host.as_str())
                                                    .unwrap_or(u.url.as_ref());
                                                t!(
                                                    "url_hover.phish_confirm_body",
                                                    url = u.url.as_ref(),
                                                    host = host
                                                )
                                            })
                                            .unwrap_or_default()
                                    })
                                    .text_sm()
                                    .text_color(move || theme().popover_foreground),
                                )
                                .child(when(
                                    move || {
                                        store.pending_phish_confirm.with(|opt| {
                                            opt.as_ref().and_then(|u| u.alert.as_ref()).is_some()
                                        })
                                    },
                                    move || {
                                        view()
                                            .p_3()
                                            .gap_1()
                                            .rounded(px(8.0))
                                            .bg(move || theme().muted)
                                            .border_1()
                                            .border_color(move || theme().border)
                                            .child(
                                                text(move || {
                                                    store
                                                        .pending_phish_confirm
                                                        .get()
                                                        .and_then(|u| u.alert)
                                                        .map(|a| {
                                                            t!(
                                                                "shield.homograph_warning",
                                                                domain = a.raw_host.as_str()
                                                            )
                                                        })
                                                        .unwrap_or_default()
                                                })
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().destructive),
                                            )
                                            .child(
                                                text(move || {
                                                    store
                                                        .pending_phish_confirm
                                                        .get()
                                                        .and_then(|u| u.alert)
                                                        .map(|a| homograph_plain_explanation(&a))
                                                        .unwrap_or_default()
                                                })
                                                .text_xs()
                                                .text_color(move || theme().foreground),
                                            )
                                    },
                                ))
                                .child(ui_separator())
                                .child(
                                    view()
                                        .flex_row()
                                        .justify_end()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("viewport.close")),
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            None,
                                            close,
                                        ))
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!("url_hover.phish_proceed"))
                                            },
                                            ButtonVariant::Danger,
                                            ControlSize::Md,
                                            Some(UiIcon::ExternalLink),
                                            move || {
                                                if let Some(u) =
                                                    store.pending_phish_confirm.get_untracked()
                                                    && is_safe_launch_url(&u.url)
                                                {
                                                    let url = u.url.to_string();
                                                    spawn(async move {
                                                        let _ = open_url(url).await;
                                                    });
                                                }
                                                close();
                                            },
                                        )),
                                ),
                        ),
                ),
            )
        },
    )
}
