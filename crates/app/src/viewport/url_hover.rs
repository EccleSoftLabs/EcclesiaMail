//! Anchored full-URL safety hover pill with strict scheme allowlist enforcement (`https`, `http`,
//! `mailto`, `#` ONLY, blocking `file://`, `javascript:`, `ms-msdt:`, `data:`) and a
//! high-friction Phishing Confirmation Interstitial whenever opening links with active UTS #39
//! Punycode homograph alerts.

use std::sync::Arc;
use std::time::Duration;

use ecclesiamail_core::{LinkInspectorPosition, LinkInspectorStyle};
use ecclesiamail_renderer::{PhishingAlert, PhishingReason};
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::{AppStore, InspectedUrl};
use crate::theme::{success, warning};
use crate::ui::{
    ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_button, ui_separator,
    ui_tooltip,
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

fn inspector_icon_btn(
    kind: UiIcon,
    size_box: f32,
    size_ic: f32,
    tooltip_text: impl Fn() -> SharedString + 'static,
    tint: impl Fn() -> AdaptiveColor + Copy + 'static,
    hover_bg: impl Fn() -> AdaptiveColor + Copy + 'static,
    on_press: impl Fn() + 'static,
) -> View {
    let label_for_a11y = Arc::new(tooltip_text);
    let label_for_tip = Arc::clone(&label_for_a11y);
    view()
        .focusable(true)
        .role(AccessibilityRole::Button)
        .label(move || label_for_a11y())
        .tooltip(ui_tooltip(move || label_for_tip()))
        .on_press(on_press)
        .w(px(size_box))
        .h(px(size_box))
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .rounded(px(7.0))
        .bg(move || theme().background.opacity(0.0))
        .hover(move |s| s.bg(hover_bg))
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .child(icon(kind, size_ic, tint))
}

fn build_inspector_actions(
    store: AppStore,
    copied: Signal<bool>,
    btn_box: f32,
    ic_pt: f32,
    is_danger: bool,
    can_open: bool,
) -> impl IntoElement {
    let mut row = view()
        .flex_row()
        .items_center()
        .justify_end()
        .gap(px(2.0))
        .pl(px(7.0))
        .border_l(px(1.0))
        .border_l_color(move || theme().border)
        .flex_shrink(0.0)
        .child(inspector_icon_btn(
            if copied.get() {
                UiIcon::Check
            } else {
                UiIcon::Copy
            },
            btn_box,
            ic_pt,
            move || {
                SharedString::from(if copied.get() {
                    t!("url_hover.copied")
                } else {
                    t!("url_hover.copy")
                })
            },
            move || {
                if copied.get() {
                    success()
                } else {
                    theme().muted_foreground
                }
            },
            move || theme().accent.opacity(0.85),
            move || {
                if let Some(u) = store.hovered_link.get_untracked() {
                    let url = u.url.to_string();
                    spawn(async move {
                        let _ = set_clipboard_text(url).await;
                    });
                    copied.set(true);
                }
            },
        ));

    if can_open {
        row = row.child(
            inspector_icon_btn(
                UiIcon::ExternalLink,
                btn_box,
                ic_pt,
                move || SharedString::from(t!("url_hover.open")),
                move || {
                    if is_danger {
                        theme().destructive
                    } else {
                        theme().primary
                    }
                },
                move || {
                    if is_danger {
                        theme().destructive.opacity(0.14)
                    } else {
                        theme().primary.opacity(0.14)
                    }
                },
                move || {
                    let Some(u) = store.hovered_link.get_untracked() else {
                        return;
                    };
                    if !is_safe_launch_url(&u.url) {
                        store
                            .toasts
                            .push(t!("url_hover.scheme_blocked"), Duration::from_secs(4));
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
        );
    }

    row.child(inspector_icon_btn(
        UiIcon::Close,
        btn_box,
        ic_pt,
        move || SharedString::from(t!("viewport.close")),
        move || theme().muted_foreground,
        move || theme().accent.opacity(0.85),
        move || {
            copied.set(false);
            store.set_hovered_link(None, None);
        },
    ))
}

fn build_inspector_card(
    store: AppStore,
    inspected: &InspectedUrl,
    copied: Signal<bool>,
    style: LinkInspectorStyle,
    anchored: bool,
) -> AnyElement {
    let url_str = inspected.url.as_ref();
    let lower = url_str.to_ascii_lowercase();
    let is_blocked = !is_safe_launch_url(url_str);
    let is_punycode = inspected.alert.is_some();
    let is_http = !is_blocked && !is_punycode && lower.starts_with("http://");
    let is_https = !is_blocked && !is_punycode && lower.starts_with("https://");
    let is_danger = is_blocked || is_punycode;
    let can_open = !is_blocked;

    let status_icon = if is_danger {
        UiIcon::ShieldAlert
    } else if is_http {
        UiIcon::AlertTriangle
    } else {
        UiIcon::Lock
    };

    let status_label: SharedString = if is_blocked {
        SharedString::from(t!("url_hover.scheme_blocked"))
    } else if is_punycode {
        SharedString::from(t!("url_hover.punycode_alert"))
    } else if is_http {
        SharedString::from(t!("url_hover.http_insecure"))
    } else if is_https {
        SharedString::from(t!("url_hover.https_safe"))
    } else {
        SharedString::from(t!("url_hover.open"))
    };

    let warning_detail: Option<String> = if is_blocked {
        Some(t!("url_hover.scheme_blocked"))
    } else if let Some(alert) = &inspected.alert {
        Some(format!(
            "{}: {} {}",
            t!("url_hover.punycode_alert"),
            t!("shield.homograph_warning", domain = alert.raw_host.as_str()),
            homograph_plain_explanation(alert)
        ))
    } else if is_http {
        Some(t!("url_hover.http_insecure"))
    } else {
        None
    };

    let tone_color = move || {
        if is_danger {
            theme().destructive
        } else if is_http {
            warning()
        } else if is_https {
            success()
        } else {
            theme().muted_foreground
        }
    };

    let max_w_pt = if anchored { 560.0 } else { 720.0 };
    let full_url = inspected.url.clone();

    match style {
        // Default: Ultra-compact 26pt minimal glass micro chip (2pt top/bottom inset) + right-aligned icon-only micro buttons.
        LinkInspectorStyle::MinimalMicroChip => {
            let mut chip = view()
                .test_id("url-hover-pill")
                .w(px(if anchored { 490.0 } else { 580.0 }))
                .max_w(relative(1.0))
                .rounded(px(9.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || {
                    if is_danger {
                        theme().destructive.opacity(0.65)
                    } else {
                        theme().border
                    }
                })
                .shadow_md()
                .child(
                    view()
                        .min_h(px(26.0))
                        .pl(px(9.0))
                        .pr(px(4.0))
                        .py(px(2.0))
                        .flex_row()
                        .items_center()
                        .gap(px(7.0))
                        .child(
                            view()
                                .w(px(7.0))
                                .h(px(7.0))
                                .flex_shrink(0.0)
                                .rounded_full()
                                .bg(tone_color)
                                .tooltip(ui_tooltip({
                                    let lbl = status_label.clone();
                                    move || lbl.clone()
                                })),
                        )
                        .child(
                            text(full_url)
                                .flex_1()
                                .min_w(px(0.0))
                                .selectable(true)
                                .font_family("JetBrains Mono, Consolas, monospace")
                                .text_xs()
                                .text_color(move || {
                                    if is_danger {
                                        theme().destructive
                                    } else {
                                        theme().popover_foreground
                                    }
                                }),
                        )
                        .child(build_inspector_actions(
                            store, copied, 22.0, 12.5, is_danger, can_open,
                        )),
                );

            if let Some(detail) = warning_detail {
                chip = chip.child(
                    view()
                        .px(px(10.0))
                        .pt(px(2.0))
                        .pb(px(2.5))
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .rounded_b(px(8.0))
                        .bg(move || tone_color().opacity(0.12))
                        .border_t(px(1.0))
                        .border_t_color(move || tone_color().opacity(0.32))
                        .child(icon(status_icon, 12.5, tone_color))
                        .child(
                            text(detail)
                                .flex_1()
                                .min_w(px(0.0))
                                .text_xs()
                                .text_color(tone_color),
                        ),
                );
            }
            chip.into_element()
        }

        // Optional in Settings: Compact 31pt single-line frosted capsule (2.5pt top/bottom inset) + right-aligned icon-only actions.
        LinkInspectorStyle::CompactCapsule => {
            let mut card = view()
                .test_id("url-hover-pill")
                .w(px(max_w_pt))
                .max_w(relative(1.0))
                .rounded(px(11.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().popover)
                .border_1()
                .border_color(move || {
                    if is_danger {
                        theme().destructive.opacity(0.65)
                    } else if is_http {
                        warning().opacity(0.55)
                    } else {
                        theme().border
                    }
                })
                .shadow_md()
                .child(
                    view()
                        .min_h(px(31.0))
                        .pl(px(9.0))
                        .pr(px(6.0))
                        .py(px(2.5))
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            view()
                                .w(px(22.0))
                                .h(px(22.0))
                                .flex_shrink(0.0)
                                .items_center()
                                .justify_center()
                                .rounded(px(7.0))
                                .bg(move || tone_color().opacity(0.14))
                                .tooltip(ui_tooltip({
                                    let lbl = status_label.clone();
                                    move || lbl.clone()
                                }))
                                .child(icon(status_icon, 13.5, tone_color)),
                        )
                        .child(
                            text(full_url)
                                .flex_1()
                                .min_w(px(0.0))
                                .selectable(true)
                                .font_family("JetBrains Mono, Consolas, monospace")
                                .text_xs()
                                .text_color(move || {
                                    if is_danger {
                                        theme().destructive
                                    } else if is_http {
                                        warning()
                                    } else {
                                        theme().popover_foreground
                                    }
                                }),
                        )
                        .child(build_inspector_actions(
                            store, copied, 26.0, 13.5, is_danger, can_open,
                        )),
                );

            if let Some(detail) = warning_detail {
                card = card.child(
                    view()
                        .px(px(11.0))
                        .pt(px(2.5))
                        .pb(px(3.0))
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .rounded_b(px(10.0))
                        .bg(move || tone_color().opacity(0.12))
                        .border_t(px(1.0))
                        .border_t_color(move || tone_color().opacity(0.32))
                        .child(icon(status_icon, 13.0, tone_color))
                        .child(
                            text(detail)
                                .flex_1()
                                .min_w(px(0.0))
                                .text_xs()
                                .text_color(tone_color),
                        ),
                );
            }
            card.into_element()
        }
    }
}

/// Renders the redesigned Link Inspector whenever `store.hovered_link` holds an inspected URL.
///
/// Honors both `store.link_inspector_position` (`NearLink` default anchored directly to the
/// hovered link via native NSH `overlay().anchor_content(...)`, or `Bottom` docked along the
/// bottom of the reading pane) and `store.link_inspector_style` (`MinimalMicroChip` default,
/// `CompactCapsule` optional) with strictly right-aligned icon-only actions.
pub fn url_hover_pill(store: AppStore) -> impl IntoElement {
    let copied = signal(false);

    dynamic(move || {
        let Some(inspected) = store.hovered_link.get() else {
            return view().into_element();
        };
        let style = store.link_inspector_style.get();
        let pos = store.link_inspector_position.get();
        let anchor_opt = store.hovered_link_anchor.with(|slot| *slot);

        if pos == LinkInspectorPosition::NearLink
            && let Some(anchor_ref) = anchor_opt
        {
            let card = build_inspector_card(store, &inspected, copied, style, true);
            return overlay()
                .anchor_content(&anchor_ref)
                .placement(Placement::Top)
                .align(Align::Center)
                .offset(px(8.0))
                .on_press_outside(move |_: &Point<Points>| {
                    copied.set(false);
                    store.set_hovered_link(None, None);
                })
                .child(card)
                .into_element();
        }

        // Bottom-of-reading-pane dock (when configured as Bottom, or fallback for Editorial Reader
        // markdown links without per-link ElementRef).
        let card = build_inspector_card(store, &inspected, copied, style, false);
        let dock = view().w_full().min_w(px(0.0)).px_4().pb_3().flex_row();
        let dock = match style {
            LinkInspectorStyle::MinimalMicroChip => dock.justify_start(),
            LinkInspectorStyle::CompactCapsule => dock.justify_center(),
        };
        dock.child(card).into_element()
    })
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
                                .child(icon(UiIcon::ShieldAlert, 20.0, move || theme().destructive))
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
