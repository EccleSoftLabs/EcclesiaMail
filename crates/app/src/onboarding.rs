//! Three-step plain-language account onboarding and zero-configuration 5-tier provider discovery.
//!
//! Guides users through (1) choosing from 12 featured provider brand logos or entering any email
//! address with non-blocking 5-tier server discovery, (2) entering a masked password /
//! app-password / OAuth token (sealed AEAD-encrypted into `VaultPool`) with Direct (no-bridge)
//! and official Local Bridge (`127.0.0.1`) modes for Proton Mail and Aster Mail, live local
//! bridge port detection, Proton 2FA TOTP & official visible verification handoff, and Aster
//! device pairing (`app.astermail.org/link-device`), and (3) optionally importing `.mbox` or
//! `.eml` mail archives.

use ecclesiamail_core::{BridgeTransportMode, ProviderBrand, ProviderKind};
use ecclesiamail_protocols::aster_direct::{
    ASTER_BRIDGE_DEFAULT_IMAP_PORT, ASTER_BRIDGE_DEFAULT_JMAP_PORT, ASTER_BRIDGE_DEFAULT_SMTP_PORT,
    ASTER_LINK_DEVICE_URL, DEFAULT_ASTER_API_BASE, build_aster_device_pairing,
};
use ecclesiamail_protocols::discovery::{
    DiscoveredAccountConfig, DiscoveredTransport, DiscoveryOptions, IspdbKind, OAuthClientOverride,
    PkceChallenge, SystemDnsLookup, discover_account, extract_domain, lookup_ispdb,
    probe_local_bridge_ports,
};
use nsh_base::{SelectItem, theme};
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;

use crate::mail_sync::{AccountConnectionProfile, ManualServerOverrides};
use crate::oauth_flow::{
    DEFAULT_OAUTH_CALLBACK_TIMEOUT, OAuthProviderPreset, OAuthTokenSet, prepare_browser_oauth,
};
use crate::state::AppStore;
use crate::theme::success;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, provider_logo, ui_badge,
    ui_button, ui_card, ui_input, ui_select, ui_separator, ui_spinner,
};

#[derive(Clone, PartialEq, Eq)]
struct DiscoveryPreview {
    provider_name: SharedString,
    tier_label: SharedString,
    provider_kind: ProviderKind,
    brand: ProviderBrand,
    is_proton: bool,
    is_aster: bool,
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
        "aster_pack" => ProviderKind::AsterPack,
        _ => ProviderKind::Imap,
    }
}

fn brand_sample_domain(brand: ProviderBrand) -> Option<&'static str> {
    match brand {
        ProviderBrand::Gmail => Some("gmail.com"),
        ProviderBrand::Outlook => Some("outlook.com"),
        ProviderBrand::Hotmail => Some("hotmail.com"),
        ProviderBrand::Yahoo => Some("yahoo.com"),
        ProviderBrand::ICloud => Some("icloud.com"),
        ProviderBrand::Fastmail => Some("fastmail.com"),
        ProviderBrand::Proton => Some("proton.me"),
        ProviderBrand::Aster => Some("astermail.org"),
        ProviderBrand::Tuta => Some("tuta.com"),
        ProviderBrand::Zoho => Some("zoho.com"),
        ProviderBrand::Aol => Some("aol.com"),
        _ => None,
    }
}

fn onboarding_body(store: AppStore, close: impl Fn() + Copy + 'static) -> View {
    let email_input = signal(String::new());
    let email_error = signal(None::<String>);
    let credential_input = signal(String::new());
    let byo_client_id = signal(String::new());
    let oauth_tokens_signal = signal(None::<OAuthTokenSet>);
    let oauth_in_flight = signal(false);
    let oauth_status_msg = signal(None::<SharedString>);
    let selected_brand = signal(None::<ProviderBrand>);
    let selected_protocol = signal("imap".to_owned());
    let bridge_mode = signal(BridgeTransportMode::Direct);
    let bridge_tls_sha256_input = signal(String::new());
    let proton_totp_input = signal(String::new());
    let aster_api_base_input = signal(DEFAULT_ASTER_API_BASE.to_owned());
    let aster_pairing_code = signal(None::<SharedString>);
    let bridge_probe_status = signal(None::<SharedString>);
    let bridge_probing = signal(false);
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
        SelectItem::new("proton_direct", "Proton Mail"),
        SelectItem::new("aster_pack", "Aster Mail"),
    ];

    let apply_bridge_defaults = move |mode: BridgeTransportMode| {
        bridge_mode.set(mode);
        match mode {
            BridgeTransportMode::AsterBridgeJmap => {
                inbound_host_input.set(format!(
                    "https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap"
                ));
                inbound_port_input.set(ASTER_BRIDGE_DEFAULT_JMAP_PORT.to_string());
                smtp_host_input.set("127.0.0.1".to_owned());
                smtp_port_input.set(ASTER_BRIDGE_DEFAULT_SMTP_PORT.to_string());
            }
            BridgeTransportMode::AsterBridgeImap => {
                inbound_host_input.set("127.0.0.1".to_owned());
                inbound_port_input.set(ASTER_BRIDGE_DEFAULT_IMAP_PORT.to_string());
                smtp_host_input.set("127.0.0.1".to_owned());
                smtp_port_input.set(ASTER_BRIDGE_DEFAULT_SMTP_PORT.to_string());
            }
            BridgeTransportMode::ProtonBridge => {
                inbound_host_input.set("127.0.0.1".to_owned());
                inbound_port_input.set("1143".to_owned());
                smtp_host_input.set("127.0.0.1".to_owned());
                smtp_port_input.set("1025".to_owned());
            }
            BridgeTransportMode::Direct => {}
        }
    };

    let apply_preview =
        move |trimmed: String,
              provider_name: String,
              tier_label: String,
              provider_kind: ProviderKind,
              is_proton: bool,
              is_aster: bool,
              is_expack: bool,
              discovered_config: Option<DiscoveredAccountConfig>| {
            let domain = extract_domain(&trimmed).unwrap_or("example.com");
            let brand = ProviderBrand::detect(&trimmed, provider_kind);
            selected_brand.set(Some(brand));
            selected_protocol.set(provider_kind.as_str().to_owned());
            bridge_mode.set(BridgeTransportMode::Direct);
            bridge_probe_status.set(None);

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
            } else if is_aster {
                inbound_host_input.set(format!("{DEFAULT_ASTER_API_BASE}/.well-known/jmap"));
                inbound_port_input.set("443".to_owned());
                smtp_host_input.set(String::new());
                smtp_port_input.set(String::new());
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
                brand,
                is_proton,
                is_aster,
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
        let is_aster = matches!(domain.as_str(), "astermail.org" | "aster.me");
        let is_tuta = matches!(
            domain.as_str(),
            "tuta.com" | "tutanota.com" | "tuta.io" | "tutanota.de" | "keemail.me"
        );

        if is_proton {
            apply_preview(
                trimmed,
                "Proton Mail".to_owned(),
                "Direct or Bridge".to_owned(),
                ProviderKind::ProtonDirect,
                true,
                false,
                false,
                None,
            );
            return;
        }
        if is_aster {
            apply_preview(
                trimmed,
                "Aster Mail".to_owned(),
                "Direct or Bridge".to_owned(),
                ProviderKind::AsterPack,
                false,
                true,
                false,
                None,
            );
            return;
        }
        if is_tuta {
            apply_preview(
                trimmed,
                "Tuta".to_owned(),
                "Proprietary protocol".to_owned(),
                ProviderKind::TutaPack,
                false,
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
            false,
            None,
        );
    };

    let run_detect_bridge = move || {
        bridge_probing.set(true);
        bridge_probe_status.set(None);
        let is_aster_ctx = preview.with_untracked(|p| p.as_ref().is_some_and(|x| x.is_aster));
        let (tx, rx) = tokio::sync::oneshot::channel::<
            ecclesiamail_protocols::discovery::DetectedLocalBridge,
        >();
        let spawned = store.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let res = probe_local_bridge_ports().await;
                let _ = tx.send(res);
            });
            Some(())
        });
        if spawned.is_some() {
            spawn(async move {
                let found = rx.await.unwrap_or_default();
                bridge_probing.set(false);
                if found.any_found() {
                    let mut parts = Vec::new();
                    if let Some(p) = found.jmap_port {
                        parts.push(format!("JMAP :{p}"));
                    }
                    if let Some(p) = found.imap_starttls_port {
                        parts.push(format!("IMAP :{p}"));
                    }
                    if let Some(p) = found.imap_implicit_port {
                        parts.push(format!("IMAPS :{p}"));
                    }
                    if let Some(p) = found.smtp_starttls_port {
                        parts.push(format!("SMTP :{p}"));
                    }
                    if let Some(p) = found.dav_port {
                        parts.push(format!("DAV :{p}"));
                    }
                    if is_aster_ctx && found.jmap_port.is_some() {
                        apply_bridge_defaults(BridgeTransportMode::AsterBridgeJmap);
                    } else if is_aster_ctx {
                        apply_bridge_defaults(BridgeTransportMode::AsterBridgeImap);
                    } else {
                        apply_bridge_defaults(BridgeTransportMode::ProtonBridge);
                    }
                    bridge_probe_status.set(Some(SharedString::from(t!(
                        "onboarding.bridge_detected",
                        ports = parts.join(", ")
                    ))));
                } else {
                    bridge_probe_status.set(Some(SharedString::from(t!(
                        "onboarding.bridge_not_detected"
                    ))));
                }
            });
        } else {
            bridge_probing.set(false);
            bridge_probe_status.set(Some(SharedString::from(t!(
                "onboarding.bridge_not_detected"
            ))));
        }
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
                                view()
                                    .gap_1p5()
                                    .child(
                                        text(move || t!("onboarding.choose_provider"))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(move || theme().muted_foreground),
                                    )
                                    .child(
                                        view()
                                            .test_id("onboarding-provider-strip")
                                            .flex_row()
                                            .flex_wrap()
                                            .gap_1p5()
                                            .children(ProviderBrand::QUICK_PICK.into_iter().map(
                                                move |brand| {
                                                    let is_active = move || {
                                                        selected_brand.get() == Some(brand)
                                                    };
                                                    view()
                                                        .test_id(&format!(
                                                            "onboarding-brand-{}",
                                                            brand.id()
                                                        ))
                                                        .focusable(true)
                                                        .role(AccessibilityRole::Button)
                                                        .label(brand.display_name())
                                                        .on_press(move || {
                                                            selected_brand.set(Some(brand));
                                                            email_error.set(None);
                                                            let cur = email_input.get_untracked();
                                                            let local_part = cur
                                                                .split_once('@')
                                                                .map_or(cur.trim(), |(l, _)| l.trim());
                                                            if let Some(dom) =
                                                                brand_sample_domain(brand)
                                                            {
                                                                let next_addr = if local_part.is_empty()
                                                                {
                                                                    format!("you@{dom}")
                                                                } else {
                                                                    format!("{local_part}@{dom}")
                                                                };
                                                                email_input.set(next_addr);
                                                                run_discover();
                                                            }
                                                        })
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_1p5()
                                                        .px_2()
                                                        .py_1()
                                                        .rounded(px(8.0))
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
                                                                theme().primary.opacity(0.10)
                                                            } else {
                                                                theme().card
                                                            }
                                                        })
                                                        .hover(|s| {
                                                            s.bg(move || {
                                                                theme().accent.opacity(0.65)
                                                            })
                                                        })
                                                        .focus_visible(|s| {
                                                            s.outline(px(2.0))
                                                                .outline_color(move || theme().ring)
                                                        })
                                                        .child(provider_logo(brand, 18.0))
                                                        .child(
                                                            text(brand.display_name())
                                                                .text_xs()
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(move || {
                                                                    theme().foreground
                                                                }),
                                                        )
                                                },
                                            )),
                                    ),
                            )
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
                                    )
                                    .child(
                                        view()
                                            .flex_row()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .pt_1()
                                            .child(
                                                ui_button(
                                                    move || {
                                                        SharedString::from(
                                                            if oauth_in_flight.get() {
                                                                t!("onboarding.oauth_waiting")
                                                            } else {
                                                                t!("onboarding.oauth_browser_btn")
                                                            },
                                                        )
                                                    },
                                                    ButtonVariant::Secondary,
                                                    ControlSize::Sm,
                                                    Some(UiIcon::ExternalLink),
                                                    move || {
                                                        let cid = byo_client_id.get_untracked();
                                                        let email_hint =
                                                            email_input.get_untracked();
                                                        let proto = provider_kind_from_str(
                                                            &selected_protocol.get_untracked(),
                                                        );
                                                        let preset = match proto {
                                                            ProviderKind::MicrosoftGraph
                                                            | ProviderKind::ExchangeEws
                                                            | ProviderKind::ExchangeEas => {
                                                                OAuthProviderPreset::Microsoft
                                                            }
                                                            ProviderKind::Jmap => {
                                                                OAuthProviderPreset::Fastmail
                                                            }
                                                            _ => OAuthProviderPreset::Gmail,
                                                        };
                                                        oauth_in_flight.set(true);
                                                        oauth_status_msg.set(None);
                                                        let (tx, rx) = tokio::sync::oneshot::channel::<
                                                            Result<OAuthTokenSet, String>,
                                                        >();
                                                        let spawned = store.backend.with(|opt| {
                                                            let rt = opt
                                                                .as_ref()?
                                                                .sync_supervisor
                                                                .runtime()?;
                                                            rt.spawn(async move {
                                                                let hint = email_hint
                                                                    .trim()
                                                                    .to_owned();
                                                                let hint_opt = (!hint.is_empty())
                                                                    .then_some(hint.as_str());
                                                                let res = match prepare_browser_oauth(
                                                                    preset, &cid, hint_opt,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(pending) => {
                                                                        let url = pending
                                                                            .authorize_url
                                                                            .clone();
                                                                        let _ = ecclesiamail_platform::open_external_url(&url);
                                                                        pending
                                                                            .wait_and_exchange(
                                                                                DEFAULT_OAUTH_CALLBACK_TIMEOUT,
                                                                            )
                                                                            .await
                                                                    }
                                                                    Err(err) => Err(err),
                                                                };
                                                                let _ = tx.send(res);
                                                            });
                                                            Some(())
                                                        });
                                                        if spawned.is_some() {
                                                            spawn(async move {
                                                                let res = rx.await.unwrap_or_else(
                                                                    |_| {
                                                                        Err("OAuth2 browser task cancelled.".to_owned())
                                                                    },
                                                                );
                                                                oauth_in_flight.set(false);
                                                                match res {
                                                                    Ok(tokens) => {
                                                                        credential_input.set(
                                                                            tokens
                                                                                .access_token
                                                                                .clone(),
                                                                        );
                                                                        oauth_tokens_signal
                                                                            .set(Some(tokens));
                                                                        oauth_status_msg.set(Some(
                                                                            SharedString::from(t!(
                                                                                "onboarding.oauth_connected"
                                                                            )),
                                                                        ));
                                                                    }
                                                                    Err(err) => {
                                                                        oauth_status_msg.set(Some(
                                                                            SharedString::from(err),
                                                                        ));
                                                                    }
                                                                }
                                                            });
                                                        } else {
                                                            oauth_in_flight.set(false);
                                                            oauth_status_msg.set(Some(
                                                                SharedString::from(t!(
                                                                    "onboarding.oauth_client_id_required"
                                                                )),
                                                            ));
                                                        }
                                                    },
                                                )
                                                .disabled(move || oauth_in_flight.get())
                                                .test_id("onboarding-oauth-browser-btn"),
                                            )
                                            .child(when(
                                                move || oauth_status_msg.with(Option::is_some),
                                                move || {
                                                    text(move || {
                                                        oauth_status_msg.get().unwrap_or_default()
                                                    })
                                                    .flex_1()
                                                    .text_xs()
                                                    .text_color(move || {
                                                        if oauth_tokens_signal
                                                            .with(Option::is_some)
                                                        {
                                                            success()
                                                        } else {
                                                            theme().destructive
                                                        }
                                                    })
                                                },
                                            )),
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
                                                    view()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap_2()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .child(dynamic(move || {
                                                            let b = preview.with(|p| {
                                                                p.as_ref().map_or(
                                                                    ProviderBrand::CustomImap,
                                                                    |x| x.brand,
                                                                )
                                                            });
                                                            provider_logo(b, 26.0).into_element()
                                                        }))
                                                        .child(
                                                            text(move || {
                                                                preview
                                                                    .get()
                                                                    .map(|p| {
                                                                        t!(
                                                                            "onboarding.tier_result",
                                                                            provider =
                                                                                p.provider_name
                                                                                    .as_ref(),
                                                                            tier = p.tier_label
                                                                                .as_ref()
                                                                        )
                                                                    })
                                                                    .unwrap_or_default()
                                                            })
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .text_sm()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(move || {
                                                                theme().card_foreground
                                                            }),
                                                        ),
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
                                                        view()
                                                            .flex_row()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap_2()
                                                            .child(
                                                                text(move || {
                                                                    t!(
                                                                        "onboarding.connection_mode_label"
                                                                    )
                                                                })
                                                                .text_xs()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(move || {
                                                                    theme().foreground
                                                                }),
                                                            )
                                                            .child(ui_badge(
                                                                move || {
                                                                    SharedString::from(
                                                                        match bridge_mode.get() {
                                                                            BridgeTransportMode::ProtonBridge => t!("onboarding.mode_proton_bridge"),
                                                                            BridgeTransportMode::AsterBridgeJmap => t!("onboarding.mode_aster_bridge_jmap"),
                                                                            BridgeTransportMode::AsterBridgeImap => t!("onboarding.mode_aster_bridge_imap"),
                                                                            BridgeTransportMode::Direct => t!("onboarding.mode_direct_no_bridge"),
                                                                        },
                                                                    )
                                                                },
                                                                BadgeTone::Primary,
                                                                Some(UiIcon::Zap),
                                                            )),
                                                    )
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .flex_wrap()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.mode_direct_no_bridge"
                                                                    ))
                                                                },
                                                                if bridge_mode.get_untracked()
                                                                    == BridgeTransportMode::Direct
                                                                {
                                                                    ButtonVariant::Primary
                                                                } else {
                                                                    ButtonVariant::Outline
                                                                },
                                                                ControlSize::Sm,
                                                                Some(UiIcon::Zap),
                                                                move || {
                                                                    apply_bridge_defaults(
                                                                        BridgeTransportMode::Direct,
                                                                    );
                                                                },
                                                            ))
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.mode_proton_bridge"
                                                                    ))
                                                                },
                                                                ButtonVariant::Outline,
                                                                ControlSize::Sm,
                                                                Some(UiIcon::Lock),
                                                                move || {
                                                                    apply_bridge_defaults(
                                                                        BridgeTransportMode::ProtonBridge,
                                                                    );
                                                                },
                                                            ))
                                                            .child(
                                                                ui_button(
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.detect_bridge_btn"
                                                                        ))
                                                                    },
                                                                    ButtonVariant::Ghost,
                                                                    ControlSize::Sm,
                                                                    Some(UiIcon::Search),
                                                                    run_detect_bridge,
                                                                )
                                                                .test_id(
                                                                    "onboarding-detect-bridge-btn",
                                                                ),
                                                            ),
                                                    )
                                                    .child(when(bridge_probing, move || {
                                                        ui_spinner(ControlSize::Sm)
                                                    }))
                                                    .child(when(
                                                        move || {
                                                            bridge_probe_status.with(Option::is_some)
                                                        },
                                                        move || {
                                                            ui_badge(
                                                                move || {
                                                                    bridge_probe_status
                                                                        .get()
                                                                        .unwrap_or_default()
                                                                },
                                                                BadgeTone::Neutral,
                                                                Some(UiIcon::ShieldCheck),
                                                            )
                                                        },
                                                    ))
                                                    .child(when(
                                                        move || {
                                                            bridge_mode.get()
                                                                == BridgeTransportMode::Direct
                                                        },
                                                        move || {
                                                            view()
                                                                .gap_2()
                                                                .child(
                                                                    text(move || {
                                                                        t!(
                                                                            "onboarding.proton_notice"
                                                                        )
                                                                    })
                                                                    .text_xs()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                                )
                                                                .child(
                                                                    ui_input(
                                                                        proton_totp_input,
                                                                        move || {
                                                                            SharedString::from(t!(
                                                                                "onboarding.proton_totp_placeholder"
                                                                            ))
                                                                        },
                                                                        ControlSize::Sm,
                                                                    )
                                                                    .test_id(
                                                                        "onboarding-proton-totp-input",
                                                                    ),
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
                                                                        proton_handoff_shown
                                                                            .set(true);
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
                                                                .child(when(
                                                                    proton_handoff_shown,
                                                                    move || {
                                                                        ui_badge(
                                                                            move || {
                                                                                SharedString::from(
                                                                                    t!(
                                                                                        "onboarding.proton_handoff_active"
                                                                                    ),
                                                                                )
                                                                            },
                                                                            BadgeTone::Warning,
                                                                            Some(
                                                                                UiIcon::ShieldAlert,
                                                                            ),
                                                                        )
                                                                    },
                                                                ))
                                                        },
                                                    ))
                                                    .child(when(
                                                        move || bridge_mode.get().is_bridge(),
                                                        move || {
                                                            view()
                                                                .gap_1p5()
                                                                .child(
                                                                    text(move || {
                                                                        t!(
                                                                            "onboarding.bridge_tls_help"
                                                                        )
                                                                    })
                                                                    .text_xs()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                                )
                                                                .child(ui_input(
                                                                    bridge_tls_sha256_input,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.bridge_fingerprint_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Sm,
                                                                ))
                                                        },
                                                    ))
                                            },
                                        ))
                                        .child(when(
                                            move || {
                                                preview
                                                    .with(|p| p.as_ref().is_some_and(|x| x.is_aster))
                                            },
                                            move || {
                                                view()
                                                    .gap_2()
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap_2()
                                                            .child(
                                                                text(move || {
                                                                    t!(
                                                                        "onboarding.connection_mode_label"
                                                                    )
                                                                })
                                                                .text_xs()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(move || {
                                                                    theme().foreground
                                                                }),
                                                            )
                                                            .child(ui_badge(
                                                                move || {
                                                                    SharedString::from(
                                                                        match bridge_mode.get() {
                                                                            BridgeTransportMode::ProtonBridge => t!("onboarding.mode_proton_bridge"),
                                                                            BridgeTransportMode::AsterBridgeJmap => t!("onboarding.mode_aster_bridge_jmap"),
                                                                            BridgeTransportMode::AsterBridgeImap => t!("onboarding.mode_aster_bridge_imap"),
                                                                            BridgeTransportMode::Direct => t!("onboarding.mode_direct_no_bridge"),
                                                                        },
                                                                    )
                                                                },
                                                                BadgeTone::Primary,
                                                                Some(UiIcon::Zap),
                                                            )),
                                                    )
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .flex_wrap()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.mode_direct_no_bridge"
                                                                    ))
                                                                },
                                                                ButtonVariant::Outline,
                                                                ControlSize::Sm,
                                                                Some(UiIcon::Zap),
                                                                move || {
                                                                    apply_bridge_defaults(
                                                                        BridgeTransportMode::Direct,
                                                                    );
                                                                },
                                                            ))
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.mode_aster_bridge_jmap"
                                                                    ))
                                                                },
                                                                ButtonVariant::Outline,
                                                                ControlSize::Sm,
                                                                Some(UiIcon::Lock),
                                                                move || {
                                                                    apply_bridge_defaults(
                                                                        BridgeTransportMode::AsterBridgeJmap,
                                                                    );
                                                                },
                                                            ))
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.mode_aster_bridge_imap"
                                                                    ))
                                                                },
                                                                ButtonVariant::Outline,
                                                                ControlSize::Sm,
                                                                Some(UiIcon::Lock),
                                                                move || {
                                                                    apply_bridge_defaults(
                                                                        BridgeTransportMode::AsterBridgeImap,
                                                                    );
                                                                },
                                                            ))
                                                            .child(
                                                                ui_button(
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.detect_bridge_btn"
                                                                        ))
                                                                    },
                                                                    ButtonVariant::Ghost,
                                                                    ControlSize::Sm,
                                                                    Some(UiIcon::Search),
                                                                    run_detect_bridge,
                                                                )
                                                                .test_id(
                                                                    "onboarding-detect-aster-bridge-btn",
                                                                ),
                                                            ),
                                                    )
                                                    .child(when(bridge_probing, move || {
                                                        ui_spinner(ControlSize::Sm)
                                                    }))
                                                    .child(when(
                                                        move || {
                                                            bridge_probe_status.with(Option::is_some)
                                                        },
                                                        move || {
                                                            ui_badge(
                                                                move || {
                                                                    bridge_probe_status
                                                                        .get()
                                                                        .unwrap_or_default()
                                                                },
                                                                BadgeTone::Neutral,
                                                                Some(UiIcon::ShieldCheck),
                                                            )
                                                        },
                                                    ))
                                                    .child(when(
                                                        move || {
                                                            bridge_mode.get()
                                                                == BridgeTransportMode::Direct
                                                        },
                                                        move || {
                                                            view()
                                                                .gap_2()
                                                                .child(
                                                                    text(move || {
                                                                        t!(
                                                                            "onboarding.aster_direct_notice"
                                                                        )
                                                                    })
                                                                    .text_xs()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                                )
                                                                .child(ui_input(
                                                                    aster_api_base_input,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.aster_server_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Sm,
                                                                ))
                                                                .child(
                                                                    view()
                                                                        .flex_row()
                                                                        .flex_wrap()
                                                                        .items_center()
                                                                        .gap_2()
                                                                        .child(ui_button(
                                                                            move || {
                                                                                SharedString::from(t!(
                                                                                    "onboarding.aster_link_device_btn"
                                                                                ))
                                                                            },
                                                                            ButtonVariant::Outline,
                                                                            ControlSize::Sm,
                                                                            Some(
                                                                                UiIcon::ExternalLink,
                                                                            ),
                                                                            move || {
                                                                                let pair = build_aster_device_pairing(None);
                                                                                aster_pairing_code.set(Some(SharedString::from(
                                                                                    pair.pairing_code,
                                                                                )));
                                                                                if data_dir().is_some() {
                                                                                    spawn(async move {
                                                                                        let _ = open_url(
                                                                                            ASTER_LINK_DEVICE_URL.to_owned(),
                                                                                        )
                                                                                        .await;
                                                                                    });
                                                                                }
                                                                            },
                                                                        ))
                                                                        .child(when(
                                                                            move || {
                                                                                aster_pairing_code
                                                                                    .with(
                                                                                        Option::is_some,
                                                                                    )
                                                                            },
                                                                            move || {
                                                                                ui_badge(
                                                                                    move || {
                                                                                        let code = aster_pairing_code
                                                                                            .get()
                                                                                            .unwrap_or_default();
                                                                                        SharedString::from(t!(
                                                                                            "onboarding.aster_pairing_code",
                                                                                            code = code.as_ref()
                                                                                        ))
                                                                                    },
                                                                                    BadgeTone::Primary,
                                                                                    Some(UiIcon::Key),
                                                                                )
                                                                            },
                                                                        )),
                                                                )
                                                        },
                                                    ))
                                                    .child(when(
                                                        move || bridge_mode.get().is_bridge(),
                                                        move || {
                                                            view()
                                                                .gap_1p5()
                                                                .child(
                                                                    text(move || {
                                                                        t!(
                                                                            "onboarding.aster_bridge_notice"
                                                                        )
                                                                    })
                                                                    .text_xs()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                                )
                                                                .child(ui_input(
                                                                    bridge_tls_sha256_input,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.bridge_fingerprint_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Sm,
                                                                ))
                                                        },
                                                    ))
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
                                                        oauth_tokens: oauth_tokens_signal
                                                            .get_untracked(),
                                                        use_xoauth2: matches!(
                                                            chosen_kind,
                                                            ProviderKind::Gmail
                                                                | ProviderKind::MicrosoftGraph
                                                        ) || oauth_tokens_signal
                                                            .with_untracked(Option::is_some),
                                                        bridge_mode: bridge_mode.get_untracked(),
                                                        bridge_tls_sha256: Some(
                                                            bridge_tls_sha256_input.get_untracked(),
                                                        ),
                                                        two_factor_code: Some(
                                                            proton_totp_input.get_untracked(),
                                                        ),
                                                        api_base_url: if chosen_kind
                                                            == ProviderKind::AsterPack
                                                        {
                                                            Some(aster_api_base_input.get_untracked())
                                                        } else {
                                                            None
                                                        },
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
