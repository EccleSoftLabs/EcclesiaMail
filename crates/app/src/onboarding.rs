//! Three-step plain-language account onboarding and zero-configuration 5-tier provider discovery.
//!
//! Guides users through (1) entering an email address with automatic provider detection,
//! (2) signing in safely (preserving PKCE verifiers across OAuth state without logging them,
//! storing app passwords or tokens sealed into [`ecclesiamail_store::VaultPool`], and opening
//! Proton's official browser verification flow when required), and (3) optionally importing
//! `.mbox` or `.eml` mail archives locally.

use ecclesiamail_core::ProviderKind;
use ecclesiamail_protocols::discovery::{
    DiscoveryOptions, OAuthClientOverride, PkceChallenge, SystemDnsLookup, discover_account,
    extract_domain, lookup_ispdb,
};
use nsh_base::theme;
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::theme::success;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_card,
    dismissible_dialog, icon, ui_badge, ui_button, ui_card, ui_icon_button, ui_input, ui_separator,
};

#[derive(Clone, PartialEq, Eq)]
struct DiscoveryPreview {
    provider_name: SharedString,
    tier_label: SharedString,
    provider_kind: ProviderKind,
    is_proton: bool,
    is_expack: bool,
    pkce_badge: Option<SharedString>,
}

/// Renders the lazy-mounted Onboarding / Add Account wizard modal.
pub fn onboarding_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.onboarding_open.set(false);
    dismissible_dialog(
        t!("onboarding.add_account"),
        DialogPlacement::Centered { top: px(40.0) },
        close,
        dialog_card(onboarding_body(store, close)),
    )
}

fn step_pill(
    label_key: &'static str,
    is_active: impl Fn() -> bool + Copy + 'static,
    is_done: impl Fn() -> bool + Copy + 'static,
) -> impl IntoElement {
    view()
        .flex_1()
        .min_w(px(0.0))
        .px_2p5()
        .py_1p5()
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(px(6.0))
        .border_1()
        .border_color(move || {
            if is_active() {
                theme().primary
            } else {
                theme().border
            }
        })
        .bg(move || {
            if is_active() {
                theme().accent.opacity(0.45)
            } else {
                theme().muted.opacity(0.35)
            }
        })
        .child(when(is_done, move || icon(UiIcon::Check, 12.0, success)))
        .child(
            text(move || t!(label_key))
                .flex_1()
                .min_w(px(0.0))
                .number_of_lines(1)
                .text_xs()
                .style_when(is_active, |s| s.font_weight(FontWeight::SEMIBOLD))
                .text_color(move || {
                    if is_active() {
                        theme().foreground
                    } else {
                        theme().muted_foreground
                    }
                }),
        )
}

fn onboarding_body(store: AppStore, close: impl Fn() + Copy + 'static) -> View {
    let email_input = signal(String::new());
    let credential_input = signal(String::new());
    let byo_client_id = signal(String::new());
    let preview = signal(None::<DiscoveryPreview>);
    let pkce_state: Stored<Option<PkceChallenge>> = stored(None);
    let proton_handoff_shown = signal(false);
    let import_completed = signal(false);

    let run_discover = move || {
        let raw = email_input.get_untracked();
        let trimmed = raw.trim().to_ascii_lowercase();
        let domain = extract_domain(&trimmed).unwrap_or("example.com");

        let is_proton = matches!(
            domain,
            "proton.me" | "protonmail.com" | "protonmail.ch" | "pm.me"
        );
        let is_expack = matches!(
            domain,
            "astermail.org" | "tuta.com" | "tutanota.com" | "tuta.io"
        );

        let (provider_name, tier_label, provider_kind) = if is_proton {
            (
                "Proton Mail".to_owned(),
                "Direct sign-in".to_owned(),
                ProviderKind::ProtonDirect,
            )
        } else if domain == "astermail.org" {
            (
                "Aster Mail".to_owned(),
                "Verified add-on".to_owned(),
                ProviderKind::AsterPack,
            )
        } else if is_expack {
            (
                "Tuta".to_owned(),
                "Verified add-on".to_owned(),
                ProviderKind::TutaPack,
            )
        } else if let Some(entry) = lookup_ispdb(domain) {
            let kind = if domain.contains("gmail") || domain.contains("googlemail") {
                ProviderKind::Gmail
            } else if domain.contains("outlook")
                || domain.contains("hotmail")
                || domain.contains("live.com")
            {
                ProviderKind::MicrosoftGraph
            } else if domain.contains("fastmail") {
                ProviderKind::Jmap
            } else {
                ProviderKind::Imap
            };
            (
                entry.provider_name.to_owned(),
                "Auto-detected".to_owned(),
                kind,
            )
        } else {
            // Invoke real async 5-tier `discover_account` on desktop when online, falling back
            // gracefully when offline or in air-gapped tests.
            let discovered = if data_dir().is_some() {
                store.backend.with(|opt| {
                    let rt = opt.as_ref()?.sync_supervisor.runtime()?;
                    rt.block_on(async {
                        let dns = SystemDnsLookup::from_system_conf().ok()?;
                        discover_account(&trimmed, &dns, &DiscoveryOptions::default())
                            .await
                            .ok()
                    })
                })
            } else {
                None
            };
            if let Some(cfg) = discovered {
                (
                    cfg.provider_name,
                    "Auto-detected".to_owned(),
                    ProviderKind::Imap,
                )
            } else {
                (
                    format!("IMAP + TLS ({domain})"),
                    "Auto-detected".to_owned(),
                    ProviderKind::Imap,
                )
            }
        };

        let custom_client = byo_client_id.get_untracked();
        let pkce_badge = if !custom_client.trim().is_empty()
            || matches!(
                provider_kind,
                ProviderKind::Gmail | ProviderKind::MicrosoftGraph
            ) {
            let pkce = OAuthClientOverride::generate_pkce_s256();
            let badge = SharedString::from(format!(
                "PKCE S256: {}...",
                &pkce.challenge[..pkce.challenge.len().min(12)]
            ));
            // Keep verifier securely in Stored memory for OAuth token exchange (zeroized on drop).
            pkce_state.with(|slot| *slot = Some(pkce));
            Some(badge)
        } else {
            pkce_state.with(|slot| *slot = None);
            None
        };

        proton_handoff_shown.set(false);
        preview.set(Some(DiscoveryPreview {
            provider_name: provider_name.into(),
            tier_label: tier_label.into(),
            provider_kind,
            is_proton,
            is_expack,
            pkce_badge,
        }));
    };

    view()
        .test_id("onboarding-modal")
        .w(px(580.0))
        .max_h(px(640.0))
        .min_h(px(0.0))
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::ShieldCheck, 18.0, move || theme().primary))
                        .child(
                            text(move || t!("onboarding.welcome"))
                                .role(AccessibilityRole::Header)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        ),
                )
                .child(ui_icon_button(
                    UiIcon::Close,
                    move || Some(t!("viewport.close").into()),
                    ControlSize::Sm,
                    || false,
                    close,
                )),
        )
        .child(
            text(move || t!("onboarding.subtitle"))
                .text_sm()
                .text_color(move || theme().muted_foreground),
        )
        .child(
            view()
                .test_id("onboarding-steps")
                .flex_row()
                .items_center()
                .gap_2()
                .child(step_pill(
                    "onboarding.step_1",
                    move || preview.with(Option::is_none),
                    move || preview.with(Option::is_some),
                ))
                .child(step_pill(
                    "onboarding.step_2",
                    move || preview.with(Option::is_some) && !import_completed.get(),
                    move || store.has_connected_external_account(),
                ))
                .child(step_pill(
                    "onboarding.step_3",
                    move || import_completed.get(),
                    move || import_completed.get(),
                )),
        )
        .child(
            scroll().flex_1().min_h(px(0.0)).child(
                view()
                    .gap_4()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                ui_input(
                                    email_input,
                                    move || SharedString::from(t!("onboarding.email_placeholder")),
                                    ControlSize::Md,
                                )
                                .test_id("onboarding-email-input")
                                .flex_1(),
                            )
                            .child(ui_button(
                                move || SharedString::from(t!("onboarding.discover")),
                                ButtonVariant::Primary,
                                ControlSize::Md,
                                Some(UiIcon::Search),
                                run_discover,
                            )),
                    )
                    .child(
                        view()
                            .gap_1()
                            .child(
                                text(move || t!("onboarding.credential_label"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(
                                ui_input(
                                    credential_input,
                                    move || {
                                        SharedString::from(t!("onboarding.credential_placeholder"))
                                    },
                                    ControlSize::Sm,
                                )
                                .test_id("onboarding-credential-input"),
                            ),
                    )
                    .child(
                        view()
                            .gap_1()
                            .child(
                                text(move || t!("onboarding.byo_oauth_title"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(
                                ui_input(
                                    byo_client_id,
                                    move || {
                                        SharedString::from(t!("onboarding.byo_oauth_placeholder"))
                                    },
                                    ControlSize::Sm,
                                )
                                .test_id("onboarding-byo-oauth-input"),
                            ),
                    )
                    .child(when(
                        move || preview.with(Option::is_some),
                        move || {
                            let p_for_proton = preview;
                            ui_card()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            text(move || {
                                                preview
                                                    .get()
                                                    .map(|p| {
                                                        t!(
                                                            "onboarding.tier_result",
                                                            provider = p.provider_name.as_ref(),
                                                            tier = p.tier_label.as_ref()
                                                        )
                                                    })
                                                    .unwrap_or_default()
                                            })
                                            .text_sm()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(move || theme().card_foreground),
                                        )
                                        .child(when(
                                            move || {
                                                preview.with(|p| {
                                                    p.as_ref()
                                                        .and_then(|x| x.pkce_badge.as_ref())
                                                        .is_some()
                                                })
                                            },
                                            move || {
                                                ui_badge(
                                                    move || {
                                                        preview
                                                            .get()
                                                            .and_then(|x| x.pkce_badge)
                                                            .unwrap_or_default()
                                                    },
                                                    BadgeTone::Encrypted,
                                                    Some(UiIcon::Lock),
                                                )
                                            },
                                        )),
                                )
                                .child(when(
                                    move || {
                                        p_for_proton
                                            .with(|p| p.as_ref().is_some_and(|x| x.is_proton))
                                    },
                                    move || {
                                        view()
                                            .gap_2()
                                            .child(
                                                text(move || t!("onboarding.proton_notice"))
                                                    .text_xs()
                                                    .text_color(move || theme().muted_foreground),
                                            )
                                            .child(ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "onboarding.proton_verify_button"
                                                    ))
                                                },
                                                ButtonVariant::Outline,
                                                ControlSize::Sm,
                                                Some(UiIcon::ExternalLink),
                                                move || {
                                                    proton_handoff_shown.set(true);
                                                    if data_dir().is_some() {
                                                        spawn(async move {
                                                            let _ = open_url(
                                                                "https://verify.proton.me/"
                                                                    .to_owned(),
                                                            )
                                                            .await;
                                                        });
                                                    }
                                                },
                                            ))
                                            .child(when(proton_handoff_shown, move || {
                                                ui_badge(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "onboarding.proton_handoff_active"
                                                        ))
                                                    },
                                                    BadgeTone::Warning,
                                                    Some(UiIcon::ShieldAlert),
                                                )
                                            }))
                                    },
                                ))
                                .child(when(
                                    move || {
                                        preview.with(|p| p.as_ref().is_some_and(|x| x.is_expack))
                                    },
                                    move || {
                                        text(move || t!("onboarding.expack_notice"))
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground)
                                    },
                                ))
                                .child(view().flex_row().justify_end().child(ui_button(
                                    move || SharedString::from(t!("onboarding.add_account")),
                                    ButtonVariant::Primary,
                                    ControlSize::Sm,
                                    Some(UiIcon::Check),
                                    move || {
                                        if let Some(info) = preview.get_untracked() {
                                            let email = email_input.get_untracked();
                                            let cred = credential_input.get_untracked();
                                            let clean = if email.trim().is_empty() {
                                                "account@example.org".to_owned()
                                            } else {
                                                email.trim().to_owned()
                                            };
                                            store.add_account(
                                                &clean,
                                                info.provider_name.as_ref(),
                                                info.provider_kind,
                                                Some(&cred),
                                            );
                                            close();
                                        }
                                    },
                                )))
                        },
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap_2()
                            .pt_1()
                            .child(
                                text(move || t!("onboarding.step_3"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        ui_button(
                                            move || SharedString::from(t!("settings.import_mbox")),
                                            ButtonVariant::Outline,
                                            ControlSize::Sm,
                                            Some(UiIcon::Download),
                                            move || {
                                                spawn(async move {
                                                    if let Ok(paths) = file_dialog()
                                                        .filter(FileFilter::new(
                                                            "Email Archives",
                                                            ["mbox", "eml"],
                                                        ))
                                                        .open_files()
                                                        .await
                                                    {
                                                        let mut imported = 0usize;
                                                        for path in paths {
                                                            let ext = path
                                                                .extension()
                                                                .and_then(|e| e.to_str())
                                                                .map(str::to_ascii_lowercase);
                                                            if ext.as_deref() == Some("eml") {
                                                                imported +=
                                                                    store.import_eml_file(&path);
                                                            } else {
                                                                imported +=
                                                                    store.import_mbox_file(&path);
                                                            }
                                                        }
                                                        if imported > 0 {
                                                            import_completed.set(true);
                                                        }
                                                    }
                                                });
                                            },
                                        )
                                        .test_id("onboarding-import-btn"),
                                    )
                                    .child(when(
                                        move || store.last_export_summary.with(Option::is_some),
                                        move || {
                                            ui_badge(
                                                move || {
                                                    store
                                                        .last_export_summary
                                                        .get()
                                                        .unwrap_or_default()
                                                },
                                                BadgeTone::Success,
                                                Some(UiIcon::Check),
                                            )
                                        },
                                    )),
                            ),
                    ),
            ),
        )
        .child(ui_separator())
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .child(ui_badge(
                    move || SharedString::from(t!("onboarding.status_ready")),
                    BadgeTone::Neutral,
                    Some(UiIcon::ShieldCheck),
                ))
                .child(ui_button(
                    move || SharedString::from(t!("onboarding.create_local_vault")),
                    ButtonVariant::Secondary,
                    ControlSize::Sm,
                    Some(UiIcon::Lock),
                    close,
                )),
        )
}
