//! Three-step plain-language account onboarding and zero-configuration 5-tier provider discovery.
//!
//! Guides users through (1) entering an email address with non-blocking 5-tier server discovery,
//! (2) entering a masked password / app-password / OAuth token (sealed AEAD-encrypted into
//! `VaultPool`) with optional manual IMAP/JMAP/SMTP server overrides and Proton's official
//! visible verification handoff, and (3) optionally importing `.mbox` or `.eml` mail archives.

use ecclesiamail_core::ProviderKind;
use ecclesiamail_protocols::discovery::{
    DiscoveredAccountConfig, DiscoveredTransport, DiscoveryOptions, IspdbKind, OAuthClientOverride,
    PkceChallenge, SystemDnsLookup, discover_account, extract_domain, lookup_ispdb,
};
use nsh_base::{SelectItem, theme};
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;

use crate::mail_sync::{AccountConnectionProfile, ManualServerOverrides};
use crate::state::AppStore;
use crate::theme::success;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_badge, ui_button, ui_card,
    ui_input, ui_select, ui_separator, ui_spinner,
};

#[derive(Clone, PartialEq, Eq)]
struct DiscoveryPreview {
    provider_name: SharedString,
    tier_label: SharedString,
    provider_kind: ProviderKind,
    is_proton: bool,
    is_expack: bool,
    pkce_badge: Option<SharedString>,
    discovered_config: Option<DiscoveredAccountConfig>,
}

/// Renders the lazy-mounted Onboarding / Add Account wizard modal.
pub fn onboarding_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.onboarding_open.set(false);
    dismissible_dialog(
        t!("onboarding.add_account"),
        DialogPlacement::Centered { top: px(32.0) },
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

fn is_valid_email_addr(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !trimmed.chars().any(char::is_whitespace)
        && domain.contains('.')
}

fn provider_kind_from_str(value: &str) -> ProviderKind {
    match value {
        "jmap" => ProviderKind::Jmap,
        "gmail" => ProviderKind::Gmail,
        "microsoft_graph" => ProviderKind::MicrosoftGraph,
        "pop3" => ProviderKind::Pop3,
        "proton_direct" => ProviderKind::ProtonDirect,
        _ => ProviderKind::Imap,
    }
}

fn onboarding_body(store: AppStore, close: impl Fn() + Copy + 'static) -> View {
    let email_input = signal(String::new());
    let email_error = signal(None::<String>);
    let credential_input = signal(String::new());
    let byo_client_id = signal(String::new());
    let selected_protocol = signal("imap".to_owned());
    let inbound_host_input = signal(String::new());
    let inbound_port_input = signal("993".to_owned());
    let smtp_host_input = signal(String::new());
    let smtp_port_input = signal("465".to_owned());
    let discovering = signal(false);
    let preview = signal(None::<DiscoveryPreview>);
    let pkce_state: Stored<Option<PkceChallenge>> = stored(None);
    let proton_handoff_shown = signal(false);
    let import_completed = signal(false);

    let protocol_items = vec![
        SelectItem::new("imap", "IMAP + SMTP"),
        SelectItem::new("jmap", "JMAP"),
        SelectItem::new("gmail", "Gmail (OAuth2)"),
        SelectItem::new("microsoft_graph", "Microsoft 365 (Graph)"),
        SelectItem::new("pop3", "POP3 + SMTP"),
        SelectItem::new("proton_direct", "Proton Mail (Direct)"),
    ];

    let apply_preview =
        move |trimmed: String,
              provider_name: String,
              tier_label: String,
              provider_kind: ProviderKind,
              is_proton: bool,
              is_expack: bool,
              discovered_config: Option<DiscoveredAccountConfig>| {
            let domain = extract_domain(&trimmed).unwrap_or("example.com");
            selected_protocol.set(provider_kind.as_str().to_owned());

            // Populate editable server fields from discovery / ISPDB so users can verify or adjust.
            if let Some(cfg) = &discovered_config {
                match &cfg.transport {
                    DiscoveredTransport::ImapSmtp {
                        imap_host,
                        imap_port,
                        smtp_host,
                        smtp_port,
                        ..
                    } => {
                        inbound_host_input.set(imap_host.clone());
                        inbound_port_input.set(imap_port.to_string());
                        smtp_host_input.set(smtp_host.clone());
                        smtp_port_input.set(smtp_port.to_string());
                    }
                    DiscoveredTransport::Pop3Smtp {
                        pop3_host,
                        pop3_port,
                        smtp_host,
                        smtp_port,
                        ..
                    } => {
                        inbound_host_input.set(pop3_host.clone());
                        inbound_port_input.set(pop3_port.to_string());
                        smtp_host_input.set(smtp_host.clone());
                        smtp_port_input.set(smtp_port.to_string());
                    }
                    DiscoveredTransport::Jmap { session_url } => {
                        inbound_host_input.set(session_url.clone());
                        inbound_port_input.set("443".to_owned());
                        smtp_host_input.set(String::new());
                        smtp_port_input.set(String::new());
                    }
                    _ => {}
                }
            } else if let Some(entry) = lookup_ispdb(domain) {
                inbound_host_input.set(entry.inbound_host.to_owned());
                if entry.inbound_port > 0 {
                    inbound_port_input.set(entry.inbound_port.to_string());
                }
                if !entry.smtp_host.is_empty() {
                    smtp_host_input.set(entry.smtp_host.to_owned());
                    smtp_port_input.set(entry.smtp_port.to_string());
                }
            } else if provider_kind == ProviderKind::Imap {
                inbound_host_input.set(format!("imap.{domain}"));
                inbound_port_input.set("993".to_owned());
                smtp_host_input.set(format!("smtp.{domain}"));
                smtp_port_input.set("465".to_owned());
            }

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
                discovered_config,
            }));
        };

    let run_discover = move || {
        let raw = email_input.get_untracked();
        let trimmed = raw.trim().to_ascii_lowercase();
        if !is_valid_email_addr(&trimmed) {
            email_error.set(Some(t!("onboarding.email_invalid")));
            return;
        }
        email_error.set(None);
        let domain = extract_domain(&trimmed).unwrap_or("example.com").to_owned();

        let is_proton = matches!(
            domain.as_str(),
            "proton.me" | "protonmail.com" | "protonmail.ch" | "pm.me"
        );
        let is_expack = matches!(
            domain.as_str(),
            "astermail.org" | "tuta.com" | "tutanota.com" | "tuta.io"
        );

        if is_proton {
            apply_preview(
                trimmed,
                "Proton Mail".to_owned(),
                "Direct sign-in".to_owned(),
                ProviderKind::ProtonDirect,
                true,
                false,
                None,
            );
            return;
        }
        if domain == "astermail.org" {
            apply_preview(
                trimmed,
                "Aster Mail".to_owned(),
                "Verified add-on".to_owned(),
                ProviderKind::AsterPack,
                false,
                true,
                None,
            );
            return;
        }
        if is_expack {
            apply_preview(
                trimmed,
                "Tuta".to_owned(),
                "Verified add-on".to_owned(),
                ProviderKind::TutaPack,
                false,
                true,
                None,
            );
            return;
        }
        if let Some(entry) = lookup_ispdb(&domain) {
            let kind = match entry.kind {
                IspdbKind::Jmap => ProviderKind::Jmap,
                IspdbKind::GmailRest => ProviderKind::Gmail,
                IspdbKind::MicrosoftGraph => ProviderKind::MicrosoftGraph,
                IspdbKind::ProtonDirect => ProviderKind::ProtonDirect,
                IspdbKind::ImapSmtp => ProviderKind::Imap,
                _ => ProviderKind::Imap,
            };
            apply_preview(
                trimmed,
                entry.provider_name.to_owned(),
                "Auto-detected".to_owned(),
                kind,
                false,
                false,
                None,
            );
            return;
        }

        // Run live 5-tier DNS SRV / MX / Autodiscover / TLS probe asynchronously off the UI thread.
        if data_dir().is_some() {
            discovering.set(true);
            let email_owned = trimmed.clone();
            let domain_owned = domain.to_owned();
            let (tx, rx) = tokio::sync::oneshot::channel::<Option<DiscoveredAccountConfig>>();
            let spawned = store.backend.with(|opt| {
                let rt = opt.as_ref()?.sync_supervisor.runtime()?;
                let email_bg = email_owned.clone();
                rt.spawn(async move {
                    let found = match SystemDnsLookup::from_system_conf() {
                        Ok(dns) => discover_account(&email_bg, &dns, &DiscoveryOptions::default())
                            .await
                            .ok(),
                        Err(_) => None,
                    };
                    let _ = tx.send(found);
                });
                Some(())
            });
            if spawned.is_some() {
                spawn(async move {
                    let cfg = rx.await.ok().flatten();
                    discovering.set(false);
                    if let Some(found) = cfg {
                        let kind = match &found.transport {
                            DiscoveredTransport::Jmap { .. } => ProviderKind::Jmap,
                            DiscoveredTransport::GmailRest { .. } => ProviderKind::Gmail,
                            DiscoveredTransport::MicrosoftGraph { .. } => {
                                ProviderKind::MicrosoftGraph
                            }
                            DiscoveredTransport::ExchangeEwsEas { .. } => ProviderKind::ExchangeEws,
                            DiscoveredTransport::Pop3Smtp { .. } => ProviderKind::Pop3,
                            DiscoveredTransport::ProtonDirect { .. } => ProviderKind::ProtonDirect,
                            _ => ProviderKind::Imap,
                        };
                        let name = found.provider_name.clone();
                        apply_preview(
                            email_owned,
                            name,
                            "Auto-detected".to_owned(),
                            kind,
                            kind == ProviderKind::ProtonDirect,
                            false,
                            Some(found),
                        );
                    } else {
                        apply_preview(
                            email_owned,
                            format!("IMAP + TLS ({domain_owned})"),
                            "Manual / Default".to_owned(),
                            ProviderKind::Imap,
                            false,
                            false,
                            None,
                        );
                    }
                });
                return;
            }
            discovering.set(false);
        }

        apply_preview(
            trimmed,
            format!("IMAP + TLS ({domain})"),
            "Auto-detected".to_owned(),
            ProviderKind::Imap,
            false,
            false,
            None,
        );
    };

    // Concrete height guarantees the inner `scroll().flex_1().min_h(px(0.0))` never collapses to 0px.
    view()
        .test_id("onboarding-modal")
        .w(px(600.0))
        .max_w(relative(1.0))
        .h(px(610.0))
        .max_h(px(660.0))
        .min_h(px(440.0))
        .child(dialog_close_button(close))
        .child(dialog_header(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(UiIcon::ShieldCheck, 18.0, move || theme().primary))
                .child(
                    text(move || t!("onboarding.welcome"))
                        .role(AccessibilityRole::Header)
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                ),
        ))
        .child(ui_separator())
        .child(
            dialog_body()
                .flex_1()
                .min_h(px(0.0))
                .gap_3()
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
                            .pe_2()
                            .child(
                                nsh_ui::field()
                                    .invalid(move || email_error.with(Option::is_some))
                                    .child(nsh_ui::field_label().child(text(move || {
                                        SharedString::from(t!("onboarding.email_label"))
                                    })))
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                ui_input(
                                                    email_input,
                                                    move || {
                                                        SharedString::from(t!(
                                                            "onboarding.email_placeholder"
                                                        ))
                                                    },
                                                    ControlSize::Md,
                                                )
                                                .accessibility_label(move || {
                                                    Some(SharedString::from(t!(
                                                        "onboarding.email_label"
                                                    )))
                                                })
                                                .test_id("onboarding-email-input")
                                                .flex_1(),
                                            )
                                            .child(ui_button(
                                                move || {
                                                    SharedString::from(t!("onboarding.discover"))
                                                },
                                                ButtonVariant::Primary,
                                                ControlSize::Md,
                                                Some(UiIcon::Search),
                                                run_discover,
                                            )),
                                    )
                                    .child(nsh_ui::field_error().errors(move || {
                                        email_error
                                            .get()
                                            .into_iter()
                                            .collect::<nsh_ui::FieldErrors>()
                                    })),
                            )
                            .child(when(discovering, move || {
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(ui_spinner(ControlSize::Sm))
                                    .child(
                                        text(move || t!("onboarding.discovering"))
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground),
                                    )
                            }))
                            .child(
                                nsh_ui::field()
                                    .child(nsh_ui::field_label().child(text(move || {
                                        SharedString::from(t!("onboarding.credential_label"))
                                    })))
                                    .child(
                                        nsh_ui::input_group()
                                            .size(nsh_ui::Size::Md)
                                            .child(
                                                nsh_ui::input()
                                                    .masked(true)
                                                    .value(move || {
                                                        Some(SharedString::from(
                                                            credential_input.get(),
                                                        ))
                                                    })
                                                    .on_change(move |next: &String| {
                                                        credential_input.set(next.clone());
                                                    })
                                                    .placeholder(move || {
                                                        Some(SharedString::from(t!(
                                                            "onboarding.credential_placeholder"
                                                        )))
                                                    })
                                                    .accessibility_label(move || {
                                                        Some(SharedString::from(t!(
                                                            "onboarding.credential_label"
                                                        )))
                                                    })
                                                    .test_id("onboarding-credential-input"),
                                            )
                                            .child(
                                                nsh_ui::input_group_addon()
                                                    .align(nsh_ui::InputGroupAlign::InlineEnd)
                                                    .child(nsh_ui::input_group_password_toggle()),
                                            ),
                                    )
                                    .child(nsh_ui::field_description().child(text(move || {
                                        SharedString::from(t!("onboarding.credential_help"))
                                    }))),
                            )
                            .child(
                                nsh_ui::field()
                                    .child(nsh_ui::field_label().child(text(move || {
                                        SharedString::from(t!("onboarding.byo_oauth_title"))
                                    })))
                                    .child(
                                        ui_input(
                                            byo_client_id,
                                            move || {
                                                SharedString::from(t!(
                                                    "onboarding.byo_oauth_placeholder"
                                                ))
                                            },
                                            ControlSize::Sm,
                                        )
                                        .accessibility_label(move || {
                                            Some(SharedString::from(t!(
                                                "onboarding.byo_oauth_title"
                                            )))
                                        })
                                        .test_id("onboarding-byo-oauth-input"),
                                    ),
                            )
                            .child(when(
                                move || preview.with(Option::is_some),
                                move || {
                                    let p_for_proton = preview;
                                    let items = protocol_items.clone();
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
                                                                    provider =
                                                                        p.provider_name.as_ref(),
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
                                        .child(
                                            view()
                                                .gap_2()
                                                .child(
                                                    text(move || {
                                                        t!("onboarding.server_settings_title")
                                                    })
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(move || theme().muted_foreground),
                                                )
                                                .child(ui_select(
                                                    items,
                                                    move || {
                                                        Some(SharedString::from(
                                                            selected_protocol.get(),
                                                        ))
                                                    },
                                                    move || {
                                                        SharedString::from(
                                                    crate::mail_sync::provider_display_label(
                                                        provider_kind_from_str(
                                                            &selected_protocol.get(),
                                                        ),
                                                    ),
                                                )
                                                    },
                                                    move || {
                                                        Some(SharedString::from(t!(
                                                            "onboarding.provider_label"
                                                        )))
                                                    },
                                                    move |v: &Option<SharedString>| {
                                                        if let Some(val) = v {
                                                            selected_protocol.set(val.to_string());
                                                        }
                                                    },
                                                ))
                                                .child(
                                                    view()
                                                        .flex_row()
                                                        .gap_2()
                                                        .child(
                                                            ui_input(
                                                                inbound_host_input,
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.imap_host_label"
                                                                    ))
                                                                },
                                                                ControlSize::Sm,
                                                            )
                                                            .flex_1(),
                                                        )
                                                        .child(
                                                            ui_input(
                                                                inbound_port_input,
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.imap_port_label"
                                                                    ))
                                                                },
                                                                ControlSize::Sm,
                                                            )
                                                            .w(px(76.0)),
                                                        ),
                                                )
                                                .child(
                                                    view()
                                                        .flex_row()
                                                        .gap_2()
                                                        .child(
                                                            ui_input(
                                                                smtp_host_input,
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.smtp_host_label"
                                                                    ))
                                                                },
                                                                ControlSize::Sm,
                                                            )
                                                            .flex_1(),
                                                        )
                                                        .child(
                                                            ui_input(
                                                                smtp_port_input,
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.smtp_port_label"
                                                                    ))
                                                                },
                                                                ControlSize::Sm,
                                                            )
                                                            .w(px(76.0)),
                                                        ),
                                                ),
                                        )
                                        .child(when(
                                            move || {
                                                p_for_proton.with(|p| {
                                                    p.as_ref().is_some_and(|x| x.is_proton)
                                                })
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
                                                preview.with(|p| {
                                                    p.as_ref().is_some_and(|x| x.is_expack)
                                                })
                                            },
                                            move || {
                                                text(move || t!("onboarding.expack_notice"))
                                                    .text_xs()
                                                    .text_color(move || theme().muted_foreground)
                                            },
                                        ))
                                        .child(view().flex_row().justify_end().child(ui_button(
                                            move || {
                                                SharedString::from(t!("onboarding.add_account"))
                                            },
                                            ButtonVariant::Primary,
                                            ControlSize::Sm,
                                            Some(UiIcon::Check),
                                            move || {
                                                let email = email_input.get_untracked();
                                                if !is_valid_email_addr(&email) {
                                                    email_error
                                                        .set(Some(t!("onboarding.email_invalid")));
                                                    return;
                                                }
                                                if let Some(info) = preview.get_untracked() {
                                                    let chosen_kind = if info.is_expack {
                                                        info.provider_kind
                                                    } else {
                                                        provider_kind_from_str(
                                                            &selected_protocol.get_untracked(),
                                                        )
                                                    };
                                                    let overrides = ManualServerOverrides {
                                                        inbound_host: Some(
                                                            inbound_host_input.get_untracked(),
                                                        ),
                                                        inbound_port: inbound_port_input
                                                            .get_untracked()
                                                            .trim()
                                                            .parse::<u16>()
                                                            .ok(),
                                                        smtp_host: Some(
                                                            smtp_host_input.get_untracked(),
                                                        ),
                                                        smtp_port: smtp_port_input
                                                            .get_untracked()
                                                            .trim()
                                                            .parse::<u16>()
                                                            .ok(),
                                                        oauth_client_id: Some(
                                                            byo_client_id.get_untracked(),
                                                        ),
                                                        use_xoauth2: matches!(
                                                            chosen_kind,
                                                            ProviderKind::Gmail
                                                                | ProviderKind::MicrosoftGraph
                                                        ),
                                                    };
                                                    let profile = AccountConnectionProfile::build(
                                                        email.trim(),
                                                        chosen_kind,
                                                        info.discovered_config.as_ref(),
                                                        &credential_input.get_untracked(),
                                                        &overrides,
                                                    );
                                                    store.add_account_with_profile(
                                                        email.trim(),
                                                        info.provider_name.as_ref(),
                                                        &profile,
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
                                                    move || {
                                                        SharedString::from(t!(
                                                            "settings.import_mbox"
                                                        ))
                                                    },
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
                                                                        .map(
                                                                            str::to_ascii_lowercase,
                                                                        );
                                                                    if ext.as_deref() == Some("eml")
                                                                    {
                                                                        imported += store
                                                                            .import_eml_file(&path);
                                                                    } else {
                                                                        imported += store
                                                                            .import_mbox_file(
                                                                                &path,
                                                                            );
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
                                                move || {
                                                    store.last_export_summary.with(Option::is_some)
                                                },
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
                ),
        )
}
