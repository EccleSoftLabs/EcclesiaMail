//! Three-step plain-language account onboarding and zero-configuration 5-tier provider discovery.
//!
//! Guides users through (1) picking any supported email provider from a searchable multi-color
//! brand dropdown or entering an email address for non-blocking 5-tier server discovery,
//! (2) entering a password / app-password with an optional **Password + OTP (2FA)** one-sweep
//! collapsible drawer (ephemeral OTP zeroized after initial sign-in, never written to disk) or
//! Browser OAuth2 PKCE, with Direct (no-bridge) and official Local Bridge (`127.0.0.1`) modes for
//! Proton Mail and Aster Mail, and (3) optionally importing `.mbox` or `.eml` mail archives.

use ecclesiamail_core::{
    AccountId, AccountRecord, BridgeTransportMode, ProviderBrand, ProviderKind,
};
use ecclesiamail_protocols::aster_direct::{
    ASTER_BRIDGE_DEFAULT_IMAP_PORT, ASTER_BRIDGE_DEFAULT_JMAP_PORT, ASTER_BRIDGE_DEFAULT_SMTP_PORT,
    ASTER_LINK_DEVICE_URL, AsterDeviceIdentity, AsterDirectAdapter, AsterDirectConfig,
    AsterPairingPollStatus, DEFAULT_ASTER_API_BASE, build_aster_device_pairing,
};
use ecclesiamail_protocols::discovery::{
    DiscoveredAccountConfig, DiscoveredTransport, DiscoveryOptions, IspdbKind, OAuthClientOverride,
    PkceChallenge, SystemDnsLookup, discover_account, extract_domain, lookup_ispdb,
    probe_local_bridge_ports,
};
use nsh_base::{SelectItem, button, collapsible, theme};
use nsh_core::desktop::{WindowAttributes, WindowKind, WindowPosition};
use nsh_core::element::StyleRefinement;
use nsh_core::element::desktop::{
    OpenChange, current_window, title_bar as desktop_title_bar_insets,
};
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;
use nsh_ui::theme::{
    semantic::{CONTROL_HEIGHT_MD, RADIUS_LG, RADIUS_MD},
    theme as nsh_ui_theme,
};
use nsh_ui::{AlertVariant, SelectEntry, SelectValue};

use crate::app_icon::refresh_open_window_icons;
use crate::i18n::current_direction;
use crate::mail_sync::{
    AccountConnectionProfile, ConnectionTestResult, ManualServerOverrides, OtpDeliveryMode,
    test_account_connection_detailed,
};
use crate::oauth_flow::{
    DEFAULT_OAUTH_CALLBACK_TIMEOUT, OAuthProviderPreset, OAuthTokenSet, builtin_oauth_client,
    prepare_browser_oauth_with_secret,
};
use crate::state::AppStore;
use crate::theme::success;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DIALOG_BODY_PAD_X, DIALOG_BODY_PAD_Y, DialogPlacement,
    UiIcon, app_title_bar_options, dialog_card, dialog_close_button, dialog_header,
    dismissible_dialog, icon, provider_logo, ui_alert, ui_badge, ui_button, ui_card, ui_input,
    ui_select, ui_separator, ui_spinner, ui_step_tick, ui_window_controls,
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

/// Renders the lazy-mounted Onboarding / Add Account window.
///
/// On desktop (Windows, macOS, Linux), mounts as an independent movable, resizable peer OS window
/// with draggable custom titlebar and Quiet.md-style window controls so users can reposition and
/// resize it freely alongside the main window. On mobile/headless hosts, falls back to a centered
/// modal card.
pub fn onboarding_modal(store: AppStore) -> impl IntoElement {
    let close = move || {
        store.clear_onboarding_window();
        store.editing_account_id.set(None);
        store.onboarding_open.set(false);
    };
    let is_editing = store.editing_account_id.with_untracked(Option::is_some);
    let win_title = if is_editing {
        t!("onboarding.edit_account_title")
    } else {
        t!("onboarding.add_account")
    };

    if os().is_desktop() && idiom() != nsh_core::platform::Idiom::Terminal {
        nsh_core::element::desktop::window()
            .id("onboarding")
            .kind(WindowKind::Normal)
            .modal(false)
            .title(win_title)
            .default_size(size(px(640.0), px(680.0)))
            .default_position(WindowPosition::Center)
            .attributes(move || {
                let mut attrs = WindowAttributes::default();
                attrs.title_bar = Some(app_title_bar_options());
                attrs.resizable = Some(true);
                attrs.movable = Some(true);
                attrs.minimizable = Some(true);
                attrs.maximizable = Some(true);
                attrs.taskbar = Some(true);
                attrs.min_size = Some(Some(size(px(500.0), px(460.0))));
                attrs.close_on_escape = Some(true);
                attrs
            })
            .on_open_change(move |ev: &OpenChange| {
                if !ev.open {
                    close();
                }
            })
            .content(move || {
                provide_context(store);
                store.register_onboarding_window(current_window());
                refresh_open_window_icons();
                effect(move || {
                    if current_window().state().is_some() {
                        refresh_open_window_icons();
                    }
                });
                view()
                    .flex_1()
                    .min_h(px(0.0))
                    .bg(move || theme().card)
                    .direction(current_direction)
                    .child(onboarding_body(store, close, true))
            })
            .into_element()
    } else {
        dismissible_dialog(
            t!("onboarding.add_account"),
            DialogPlacement::Centered { top: px(32.0) },
            close,
            dialog_card(onboarding_body(store, close, false)),
        )
    }
}

fn onboarding_window_title_bar(is_editing: bool) -> impl IntoElement {
    let insets = move || desktop_title_bar_insets();

    view()
        .test_id("onboarding-title-bar")
        .w_full()
        .min_h(move || {
            let h = insets().top.0;
            px(if h > 36.0 { h } else { 42.0 })
        })
        .pl(move || px(12.0 + insets().left.0))
        .pr(move || px(6.0 + insets().right.0))
        .py_1()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .bg(move || theme().sidebar)
        .window_drag(true)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(UiIcon::ShieldCheck, 20.0, move || theme().primary))
                .child(
                    text(move || {
                        if is_editing {
                            t!("onboarding.edit_account_title")
                        } else {
                            t!("onboarding.welcome")
                        }
                    })
                    .role(AccessibilityRole::Header)
                    .text_base()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().sidebar_foreground),
                ),
        )
        .child(ui_window_controls(false))
}

fn step_pill(
    label_key: &'static str,
    is_active: impl Fn() -> bool + Copy + 'static,
    is_done: impl Fn() -> bool + Copy + 'static,
) -> impl IntoElement {
    let t_ui = nsh_ui_theme();
    view()
        .flex_1()
        .min_w(px(0.0))
        .h(move || t_ui.length(CONTROL_HEIGHT_MD))
        .px_3()
        .flex_row()
        .items_center()
        .gap_1p5()
        .rounded(move || t_ui.length(RADIUS_MD))
        .border_curve(BorderCurve::Continuous)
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
                theme().card
            }
        })
        .child(when(is_done, move || ui_step_tick(13.0, success)))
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

fn provider_brand_from_id(id: &str) -> ProviderBrand {
    ProviderBrand::ALL
        .into_iter()
        .find(|b| b.id() == id)
        .unwrap_or(ProviderBrand::CustomImap)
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
        ProviderBrand::EtherMail => Some("ethermail.io"),
        ProviderBrand::Tuta => Some("tuta.com"),
        ProviderBrand::Zoho => Some("zoho.com"),
        ProviderBrand::Aol => Some("aol.com"),
        ProviderBrand::Gmx => Some("gmx.com"),
        ProviderBrand::WebDe => Some("web.de"),
        ProviderBrand::MailCom => Some("mail.com"),
        ProviderBrand::Yandex => Some("yandex.com"),
        ProviderBrand::MailRu => Some("mail.ru"),
        ProviderBrand::Posteo => Some("posteo.de"),
        ProviderBrand::MailboxOrg => Some("mailbox.org"),
        ProviderBrand::StartMail => Some("startmail.com"),
        ProviderBrand::Mailfence => Some("mailfence.com"),
        ProviderBrand::Hushmail => Some("hushmail.com"),
        ProviderBrand::Migadu => Some("migadu.com"),
        ProviderBrand::Runbox => Some("runbox.com"),
        ProviderBrand::Purelymail => Some("purelymail.com"),
        _ => None,
    }
}

fn brand_default_protocol(brand: ProviderBrand) -> ProviderKind {
    match brand {
        ProviderBrand::Gmail => ProviderKind::Gmail,
        ProviderBrand::Outlook | ProviderBrand::Hotmail => ProviderKind::MicrosoftGraph,
        ProviderBrand::Fastmail | ProviderBrand::CustomJmap => ProviderKind::Jmap,
        ProviderBrand::Proton => ProviderKind::ProtonDirect,
        ProviderBrand::Aster => ProviderKind::AsterPack,
        ProviderBrand::Tuta => ProviderKind::TutaPack,
        _ => ProviderKind::Imap,
    }
}

const fn provider_subtitle(brand: ProviderBrand) -> &'static str {
    match brand {
        ProviderBrand::Gmail => "OAuth2 PKCE or App Password, Primary/Social/Promotions",
        ProviderBrand::Outlook => "Microsoft 365 / Graph OAuth2, Focused Inbox & Pinning",
        ProviderBrand::Hotmail => "Microsoft Live / Outlook, Focused Inbox & Sweep",
        ProviderBrand::Yahoo => "IMAP + SMTP, App password or Password + OTP (2FA)",
        ProviderBrand::ICloud => "Apple IMAP + SMTP, App-specific password",
        ProviderBrand::Fastmail => "Native JMAP + CalDAV/CardDAV, Instant Push",
        ProviderBrand::Proton => "Direct SRP-6a + OpenPGP (No Bridge) or Proton Bridge",
        ProviderBrand::Aster => "Direct Post-Quantum Device Link (No Bridge) or Aster Bridge",
        ProviderBrand::EtherMail => "Web3 Email via mail.ethermail.io IMAP/SMTP (Custom Password)",
        ProviderBrand::Tuta => "Encrypted Provider, Local Gateway / Custom IMAP",
        ProviderBrand::Zoho => "IMAP + SMTP + CalDAV/CardDAV, Password + OTP (2FA)",
        ProviderBrand::Aol => "IMAP + SMTP, App password or Password + OTP (2FA)",
        ProviderBrand::Posteo => "IMAP + SMTP + DAV, Password + 2FA OTP",
        ProviderBrand::MailboxOrg => "IMAP + SMTP + DAV, Password + 2FA OTP",
        ProviderBrand::StartMail | ProviderBrand::Mailfence | ProviderBrand::Hushmail => {
            "Privacy-focused IMAP + SMTP with PGP/2FA support"
        }
        ProviderBrand::CustomJmap => "Stalwart, Cyrus, or self-hosted JMAP endpoint",
        ProviderBrand::CustomImap => "Corporate, university, or self-hosted IMAP / SMTP",
        _ => "Auto-configured IMAP + SMTP with TLS",
    }
}

const fn provider_short_tag(brand: ProviderBrand) -> &'static str {
    match brand {
        ProviderBrand::Gmail | ProviderBrand::Outlook | ProviderBrand::Hotmail => "OAuth2 / IMAP",
        ProviderBrand::Proton => "Direct + 2FA",
        ProviderBrand::Aster => "Direct + Bridge",
        ProviderBrand::EtherMail => "Web3 IMAP",
        ProviderBrand::Fastmail | ProviderBrand::CustomJmap => "JMAP",
        ProviderBrand::Tuta => "Gateway",
        ProviderBrand::Zoho | ProviderBrand::Posteo | ProviderBrand::MailboxOrg => "IMAP / DAV",
        ProviderBrand::CustomImap => "Custom",
        _ => "IMAP / SMTP",
    }
}

const fn provider_keywords(brand: ProviderBrand) -> &'static [&'static str] {
    match brand {
        ProviderBrand::Gmail => &["google", "workspace", "gmail.com", "oauth"],
        ProviderBrand::Outlook => &["microsoft", "office365", "365", "exchange", "live"],
        ProviderBrand::Hotmail => &["microsoft", "live.com", "msn", "outlook"],
        ProviderBrand::Yahoo => &["ymail", "rocketmail", "yahoo.com", "otp"],
        ProviderBrand::ICloud => &["apple", "me.com", "mac.com", "icloud.com"],
        ProviderBrand::Fastmail => &["jmap", "fastmail.com"],
        ProviderBrand::Proton => &["protonmail", "pm.me", "bridge", "srp", "2fa"],
        ProviderBrand::Aster => &["astermail", "bridge", "jmap", "device"],
        ProviderBrand::EtherMail => &[
            "ethermail",
            "ethermail.io",
            "web3",
            "ethereum",
            "wallet",
            "0x",
        ],
        ProviderBrand::Tuta => &["tutanota", "tuta.com"],
        ProviderBrand::Zoho => &["zoho.com", "zohomail"],
        ProviderBrand::Aol => &["aim", "verizon", "aol.com"],
        ProviderBrand::CustomImap => &["imap", "smtp", "pop3", "self-hosted", "corporate", "duo"],
        ProviderBrand::CustomJmap => &["jmap", "stalwart", "cyrus", "self-hosted"],
        _ => &["imap", "smtp", "email"],
    }
}

fn provider_dropdown_items() -> Vec<SelectItem> {
    const GROUPS: [(&str, &[ProviderBrand]); 4] = [
        (
            "Popular",
            &[
                ProviderBrand::Gmail,
                ProviderBrand::Outlook,
                ProviderBrand::Hotmail,
                ProviderBrand::Yahoo,
                ProviderBrand::ICloud,
            ],
        ),
        (
            "Privacy & Bridged",
            &[
                ProviderBrand::Proton,
                ProviderBrand::Aster,
                ProviderBrand::EtherMail,
                ProviderBrand::Fastmail,
                ProviderBrand::Posteo,
                ProviderBrand::MailboxOrg,
                ProviderBrand::StartMail,
                ProviderBrand::Mailfence,
                ProviderBrand::Hushmail,
                ProviderBrand::Tuta,
            ],
        ),
        (
            "More Providers",
            &[
                ProviderBrand::Zoho,
                ProviderBrand::Aol,
                ProviderBrand::Gmx,
                ProviderBrand::WebDe,
                ProviderBrand::MailCom,
                ProviderBrand::Yandex,
                ProviderBrand::MailRu,
                ProviderBrand::Migadu,
                ProviderBrand::Runbox,
                ProviderBrand::Purelymail,
            ],
        ),
        (
            "Custom / Enterprise",
            &[ProviderBrand::CustomImap, ProviderBrand::CustomJmap],
        ),
    ];

    let mut out = Vec::with_capacity(26);
    for (group_name, brands) in GROUPS {
        for &brand in brands {
            let mut item = SelectItem::new(brand.id(), brand.display_name()).group(group_name);
            let mut kw: Vec<&'static str> = provider_keywords(brand).to_vec();
            if let Some(dom) = brand_sample_domain(brand) {
                kw.push(dom);
            }
            item = item.keywords(kw);
            out.push(item);
        }
    }
    out
}

fn otp_mode_label(mode: OtpDeliveryMode) -> String {
    match mode {
        OtpDeliveryMode::Auto => t!("onboarding.otp_mode_auto"),
        OtpDeliveryMode::SeparateStep => t!("onboarding.otp_mode_separate"),
        OtpDeliveryMode::AppendDirect => t!("onboarding.otp_mode_append"),
        OtpDeliveryMode::AppendComma => t!("onboarding.otp_mode_comma"),
        OtpDeliveryMode::AppendColon => t!("onboarding.otp_mode_colon"),
    }
}

fn otp_mode_hint(mode: OtpDeliveryMode, is_proton: bool) -> String {
    match mode {
        OtpDeliveryMode::Auto => {
            if is_proton {
                t!("onboarding.otp_hint_proton")
            } else {
                t!("onboarding.otp_hint_auto")
            }
        }
        OtpDeliveryMode::SeparateStep => t!("onboarding.otp_hint_separate"),
        OtpDeliveryMode::AppendDirect => t!("onboarding.otp_hint_append"),
        OtpDeliveryMode::AppendComma => t!("onboarding.otp_hint_comma"),
        OtpDeliveryMode::AppendColon => t!("onboarding.otp_hint_colon"),
    }
}

fn onboarding_body(
    store: AppStore,
    close: impl Fn() + Copy + 'static,
    standalone_window: bool,
) -> View {
    let t_ui = nsh_ui_theme();
    let editing_account_id: Option<AccountId> = store.editing_account_id.get_untracked();
    let existing_data = editing_account_id
        .as_ref()
        .and_then(|id| store.load_account_connection_profile(id));
    let is_editing = existing_data.is_some();

    let (
        init_name,
        init_email,
        init_brand,
        init_proto,
        init_bridge,
        init_in_host,
        init_in_port,
        init_smtp_host,
        init_smtp_port,
        init_oauth_cid,
        init_oauth_secret,
        init_aster_base,
        init_bridge_sha,
        init_preview,
    ) = if let Some((ref acct, ref prof)) = existing_data {
        let mut clean_prof = prof.clone();
        clean_prof.sanitize_profile_hosts();
        let brand = ProviderBrand::detect(&acct.email, acct.provider);
        let is_proton =
            acct.provider == ProviderKind::ProtonDirect || brand == ProviderBrand::Proton;
        let is_aster = acct.provider == ProviderKind::AsterPack || brand == ProviderBrand::Aster;
        let prev = DiscoveryPreview {
            provider_name: SharedString::from(acct.display_name.clone()),
            tier_label: SharedString::from(crate::mail_sync::provider_display_label(acct.provider)),
            provider_kind: acct.provider,
            brand,
            is_proton,
            is_aster,
            is_expack: acct.provider == ProviderKind::TutaPack,
            pkce_badge: None,
            discovered_config: None,
        };
        (
            acct.display_name.clone(),
            acct.email.clone(),
            Some(brand),
            acct.provider.as_str().to_owned(),
            clean_prof.bridge_mode,
            clean_prof
                .inbound_host
                .clone()
                .or_else(|| clean_prof.jmap_session_url.clone())
                .unwrap_or_default(),
            clean_prof.inbound_port.unwrap_or(993).to_string(),
            clean_prof.smtp_host.clone().unwrap_or_default(),
            clean_prof.smtp_port.unwrap_or(465).to_string(),
            clean_prof.oauth_client_id.clone().unwrap_or_default(),
            clean_prof.oauth_client_secret.clone().unwrap_or_default(),
            clean_prof
                .api_base_url
                .clone()
                .unwrap_or_else(|| DEFAULT_ASTER_API_BASE.to_owned()),
            clean_prof.bridge_tls_sha256.clone().unwrap_or_default(),
            Some(prev),
        )
    } else {
        (
            String::new(),
            String::new(),
            None,
            "imap".to_owned(),
            BridgeTransportMode::Direct,
            String::new(),
            "993".to_owned(),
            String::new(),
            "465".to_owned(),
            String::new(),
            String::new(),
            DEFAULT_ASTER_API_BASE.to_owned(),
            String::new(),
            None,
        )
    };

    let init_login_username = existing_data
        .as_ref()
        .and_then(|(acct, prof)| {
            prof.username
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case(acct.email.trim()))
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let account_name_input = signal(init_name);
    let email_input = signal(init_email);
    let login_username_input = signal(init_login_username);
    let email_error = signal(None::<String>);
    let credential_input = signal(String::new());
    let mailbox_password_input = signal(String::new());
    let otp_code_input = signal(String::new());
    let otp_mode = signal(OtpDeliveryMode::Auto);
    let otp_open = signal(false);
    let advanced_open = signal(false);
    let byo_client_id = signal(init_oauth_cid);
    let byo_client_secret = signal(init_oauth_secret);
    let oauth_tokens_signal = signal(None::<OAuthTokenSet>);
    let oauth_in_flight = signal(false);
    let oauth_status_msg = signal(None::<SharedString>);
    let selected_brand = signal(init_brand);
    let selected_protocol = signal(init_proto);
    let bridge_mode = signal(init_bridge);
    let bridge_tls_sha256_input = signal(init_bridge_sha);
    let aster_api_base_input = signal(init_aster_base);
    let init_aster_identity = existing_data
        .as_ref()
        .and_then(|(_, prof)| prof.aster_device_identity.clone());
    let aster_device_identity = signal(init_aster_identity);
    let aster_pairing_code = signal(None::<SharedString>);
    let aster_pairing_status = signal(None::<SharedString>);
    let aster_pairing_in_flight = signal(false);
    let bridge_probe_status = signal(None::<SharedString>);
    let bridge_probing = signal(false);
    let inbound_host_input = signal(init_in_host);
    let inbound_port_input = signal(init_in_port);
    let smtp_host_input = signal(init_smtp_host);
    let smtp_port_input = signal(init_smtp_port);
    let discovering = signal(false);
    let verifying = signal(false);
    let verify_error = signal(None::<SharedString>);
    let preview = signal(init_preview);
    let pkce_state: Stored<Option<PkceChallenge>> = stored(None);
    let proton_handoff_shown = signal(false);
    let proton_hv_url = signal(None::<String>);
    let proton_hv_token_type = signal(None::<String>);
    let proton_hv_token_input = signal(String::new());
    let proton_hv_email = signal(String::new());
    let import_completed = signal(false);

    let provider_items = provider_dropdown_items();

    let otp_mode_items: Vec<SelectItem> = OtpDeliveryMode::ALL
        .into_iter()
        .map(|m| SelectItem::new(m.id(), otp_mode_label(m)))
        .collect();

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
            if is_proton {
                otp_open.set(true);
            }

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
                match entry.kind {
                    IspdbKind::GmailRest => {
                        inbound_host_input.set("imap.gmail.com".to_owned());
                        inbound_port_input.set("993".to_owned());
                        smtp_host_input.set("smtp.gmail.com".to_owned());
                        smtp_port_input.set("465".to_owned());
                    }
                    IspdbKind::MicrosoftGraph => {
                        inbound_host_input.set("outlook.office365.com".to_owned());
                        inbound_port_input.set("993".to_owned());
                        smtp_host_input.set("smtp.office365.com".to_owned());
                        smtp_port_input.set("587".to_owned());
                    }
                    IspdbKind::ProtonDirect => {
                        inbound_host_input.set(String::new());
                        inbound_port_input.set("1143".to_owned());
                        smtp_host_input.set(String::new());
                        smtp_port_input.set("1025".to_owned());
                    }
                    _ => {
                        inbound_host_input.set(entry.inbound_host.to_owned());
                        if entry.inbound_port > 0 {
                            inbound_port_input.set(entry.inbound_port.to_string());
                        }
                        if !entry.smtp_host.is_empty() {
                            smtp_host_input.set(entry.smtp_host.to_owned());
                            smtp_port_input.set(entry.smtp_port.to_string());
                        }
                    }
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

    let build_submission = move || -> Option<(String, String, AccountConnectionProfile)> {
        let raw_email = email_input.get_untracked();
        let email = raw_email.trim().to_ascii_lowercase();
        if !is_valid_email_addr(&email) {
            email_error.set(Some(t!("onboarding.email_invalid")));
            return None;
        }
        email_error.set(None);

        let info = preview.get_untracked();
        let chosen_kind = if let Some(ref p) = info {
            if p.is_expack {
                p.provider_kind
            } else {
                provider_kind_from_str(&selected_protocol.get_untracked())
            }
        } else if let Some(brand) = selected_brand.get_untracked() {
            brand_default_protocol(brand)
        } else {
            let domain = extract_domain(&email).unwrap_or("");
            if let Some(entry) = lookup_ispdb(domain) {
                match entry.kind {
                    IspdbKind::Jmap => ProviderKind::Jmap,
                    IspdbKind::GmailRest => ProviderKind::Gmail,
                    IspdbKind::MicrosoftGraph => ProviderKind::MicrosoftGraph,
                    IspdbKind::ProtonDirect => ProviderKind::ProtonDirect,
                    _ => ProviderKind::Imap,
                }
            } else {
                provider_kind_from_str(&selected_protocol.get_untracked())
            }
        };

        let custom_name = account_name_input.get_untracked();
        let display_name = if !custom_name.trim().is_empty() {
            custom_name.trim().to_owned()
        } else {
            info.as_ref()
                .map(|p| p.provider_name.to_string())
                .or_else(|| {
                    selected_brand
                        .get_untracked()
                        .map(|b| b.display_name().to_owned())
                })
                .unwrap_or_else(|| {
                    ProviderBrand::detect(&email, chosen_kind)
                        .display_name()
                        .to_owned()
                })
        };

        let overrides = ManualServerOverrides {
            username: Some(login_username_input.get_untracked()),
            mailbox_password: Some(mailbox_password_input.get_untracked()),
            inbound_host: Some(inbound_host_input.get_untracked()),
            inbound_port: inbound_port_input
                .get_untracked()
                .trim()
                .parse::<u16>()
                .ok(),
            smtp_host: Some(smtp_host_input.get_untracked()),
            smtp_port: smtp_port_input.get_untracked().trim().parse::<u16>().ok(),
            oauth_client_id: Some(byo_client_id.get_untracked()),
            oauth_client_secret: Some(byo_client_secret.get_untracked()),
            oauth_tokens: oauth_tokens_signal.get_untracked(),
            use_xoauth2: oauth_tokens_signal.with_untracked(Option::is_some),
            bridge_mode: bridge_mode.get_untracked(),
            bridge_tls_sha256: Some(bridge_tls_sha256_input.get_untracked()),
            two_factor_code: Some(otp_code_input.get_untracked()),
            otp_delivery_mode: otp_mode.get_untracked(),
            api_base_url: if chosen_kind == ProviderKind::AsterPack {
                Some(aster_api_base_input.get_untracked())
            } else {
                None
            },
            aster_device_identity: if chosen_kind == ProviderKind::AsterPack {
                aster_device_identity.get_untracked()
            } else {
                None
            },
        };
        let mut profile = AccountConnectionProfile::build(
            &email,
            chosen_kind,
            info.as_ref().and_then(|p| p.discovered_config.as_ref()),
            &credential_input.get_untracked(),
            &overrides,
        );
        let hv_tok = proton_hv_token_input.get_untracked();
        let hv_for_email = proton_hv_email.get_untracked();
        if !hv_tok.trim().is_empty()
            && (hv_for_email.is_empty() || hv_for_email.eq_ignore_ascii_case(&email))
        {
            profile.proton_hv_token = Some(hv_tok.trim().to_owned());
            profile.proton_hv_token_type = proton_hv_token_type
                .get_untracked()
                .or_else(|| Some("captcha".to_owned()));
        }
        Some((email, display_name, profile))
    };

    let edit_id_commit = editing_account_id.clone();
    let commit_account =
        move |email: String, display_name: String, profile: AccountConnectionProfile| {
            if let Some(ref existing_id) = edit_id_commit {
                store.update_account_with_profile(existing_id, &email, &display_name, &profile);
            } else {
                store.add_account_with_profile(&email, &display_name, &profile);
            }
            close();
        };

    let edit_id_save_anyway = editing_account_id.clone();
    let submit_save_without_testing: std::rc::Rc<dyn Fn()> = std::rc::Rc::new(move || {
        let Some((email, display_name, profile)) = build_submission() else {
            return;
        };
        verify_error.set(None);
        if let Some(ref existing_id) = edit_id_save_anyway {
            store.update_account_with_profile(existing_id, &email, &display_name, &profile);
        } else {
            store.add_account_with_profile(&email, &display_name, &profile);
        }
        close();
    });

    let active_oauth_preset = move || -> Option<OAuthProviderPreset> {
        let email = email_input.get();
        let domain = extract_domain(email.trim()).unwrap_or("");
        let brand = selected_brand.get();
        let proto = provider_kind_from_str(&selected_protocol.get());
        if proto == ProviderKind::Gmail
            || brand == Some(ProviderBrand::Gmail)
            || matches!(domain, "gmail.com" | "googlemail.com")
        {
            Some(OAuthProviderPreset::Gmail)
        } else if matches!(
            proto,
            ProviderKind::MicrosoftGraph | ProviderKind::ExchangeEws | ProviderKind::ExchangeEas
        ) || matches!(brand, Some(ProviderBrand::Outlook | ProviderBrand::Hotmail))
            || matches!(
                domain,
                "outlook.com" | "hotmail.com" | "live.com" | "msn.com" | "passport.com"
            )
        {
            Some(OAuthProviderPreset::Microsoft)
        } else if brand == Some(ProviderBrand::Fastmail)
            || domain == "fastmail.com"
            || proto == ProviderKind::Jmap
        {
            Some(OAuthProviderPreset::Fastmail)
        } else if brand == Some(ProviderBrand::Yahoo)
            || matches!(
                domain,
                "yahoo.com"
                    | "ymail.com"
                    | "rocketmail.com"
                    | "yahoo.co.uk"
                    | "yahoo.fr"
                    | "yahoo.de"
            )
        {
            Some(OAuthProviderPreset::Yahoo)
        } else {
            None
        }
    };

    let active_provider_auth_guide =
        move || -> Option<(&'static str, Option<&'static str>, &'static str)> {
            let email = email_input.get();
            let domain = extract_domain(email.trim()).unwrap_or("");
            let brand = selected_brand.get();
            let proto = provider_kind_from_str(&selected_protocol.get());
            if proto == ProviderKind::Gmail
                || brand == Some(ProviderBrand::Gmail)
                || matches!(domain, "gmail.com" | "googlemail.com")
            {
                Some((
                    "onboarding.get_app_password_btn",
                    Some("https://myaccount.google.com/apppasswords"),
                    "onboarding.app_password_quick_hint",
                ))
            } else if matches!(
                proto,
                ProviderKind::MicrosoftGraph
                    | ProviderKind::ExchangeEws
                    | ProviderKind::ExchangeEas
            ) || matches!(brand, Some(ProviderBrand::Outlook | ProviderBrand::Hotmail))
                || matches!(
                    domain,
                    "outlook.com" | "hotmail.com" | "live.com" | "msn.com" | "passport.com"
                )
            {
                Some((
                    "onboarding.get_app_password_btn",
                    None,
                    "onboarding.outlook_oauth_quick_hint",
                ))
            } else if matches!(brand, Some(ProviderBrand::Yahoo | ProviderBrand::Aol))
                || matches!(
                    domain,
                    "yahoo.com"
                        | "ymail.com"
                        | "rocketmail.com"
                        | "yahoo.co.uk"
                        | "yahoo.fr"
                        | "yahoo.de"
                        | "aol.com"
                        | "aim.com"
                        | "verizon.net"
                )
            {
                let url = if brand == Some(ProviderBrand::Aol)
                    || matches!(domain, "aol.com" | "aim.com" | "verizon.net")
                {
                    "https://login.aol.com/myaccount/security/app-password/"
                } else {
                    "https://login.yahoo.com/myaccount/security/app-password/"
                };
                Some((
                    "onboarding.get_app_password_btn",
                    Some(url),
                    "onboarding.app_password_quick_hint",
                ))
            } else if brand == Some(ProviderBrand::ICloud)
                || matches!(domain, "icloud.com" | "me.com" | "mac.com")
            {
                Some((
                    "onboarding.get_app_password_btn",
                    Some("https://account.apple.com/account/manage"),
                    "onboarding.icloud_app_password_hint",
                ))
            } else if brand == Some(ProviderBrand::Fastmail)
                || matches!(
                    domain,
                    "fastmail.com" | "fastmail.fm" | "fastmail.org" | "messagingengine.com"
                )
            {
                Some((
                    "onboarding.fastmail_tokens_btn",
                    Some("https://app.fastmail.com/settings/security/tokens"),
                    "onboarding.fastmail_auth_hint",
                ))
            } else if brand == Some(ProviderBrand::EtherMail) || domain == "ethermail.io" {
                Some((
                    "onboarding.ethermail_setup_btn",
                    Some("https://ethermail.io/guides/ios"),
                    "onboarding.ethermail_auth_hint",
                ))
            } else if brand == Some(ProviderBrand::Zoho)
                || matches!(
                    domain,
                    "zoho.com" | "zohomail.com" | "zoho.eu" | "zoho.in" | "zoho.com.au"
                )
            {
                Some((
                    "onboarding.zoho_security_btn",
                    Some("https://accounts.zoho.com/home#security/security_pwd"),
                    "onboarding.zoho_auth_hint",
                ))
            } else if matches!(
                brand,
                Some(ProviderBrand::Gmx | ProviderBrand::WebDe | ProviderBrand::MailCom)
            ) || matches!(
                domain,
                "gmx.com" | "gmx.net" | "gmx.de" | "web.de" | "mail.com" | "email.com" | "usa.com"
            ) {
                Some((
                    "onboarding.get_app_password_btn",
                    None,
                    "onboarding.gmx_webde_auth_hint",
                ))
            } else if brand == Some(ProviderBrand::Yandex)
                || matches!(domain, "yandex.com" | "yandex.ru" | "ya.ru")
            {
                Some((
                    "onboarding.get_app_password_btn",
                    Some("https://id.yandex.com/security/app-passwords"),
                    "onboarding.yandex_auth_hint",
                ))
            } else if brand == Some(ProviderBrand::MailRu)
                || matches!(domain, "mail.ru" | "bk.ru" | "inbox.ru" | "list.ru")
            {
                Some((
                    "onboarding.get_app_password_btn",
                    Some("https://account.mail.ru/user/2-step-auth/passwords/"),
                    "onboarding.mailru_auth_hint",
                ))
            } else if matches!(brand, Some(ProviderBrand::QqMail | ProviderBrand::NetEase))
                || matches!(domain, "qq.com" | "foxmail.com" | "163.com" | "126.com")
            {
                Some((
                    "onboarding.get_app_password_btn",
                    None,
                    "onboarding.qq_netease_auth_hint",
                ))
            } else if matches!(
                domain,
                "att.net" | "sbcglobal.net" | "bellsouth.net" | "sky.com"
            ) {
                Some((
                    "onboarding.get_app_password_btn",
                    None,
                    "onboarding.att_sky_auth_hint",
                ))
            } else {
                None
            }
        };

    let edit_id_verify = editing_account_id.clone();
    let submit_connect_rc: std::rc::Rc<dyn Fn()> = std::rc::Rc::new(move || {
        if verifying.get_untracked() {
            return;
        }
        let Some((email, display_name, mut profile)) = build_submission() else {
            return;
        };
        verify_error.set(None);

        // On headless tests or when saving an existing account without entering a new secret
        // (e.g. only renaming), commit immediately without blocking on network I/O.
        let needs_live_verify = data_dir().is_some()
            && profile.provider != ProviderKind::LocalOnly
            && (!profile.secret.trim().is_empty() || edit_id_verify.is_none());
        if !needs_live_verify {
            commit_account(email, display_name, profile);
            return;
        }

        verifying.set(true);
        let probe_acct = AccountRecord {
            id: edit_id_verify
                .clone()
                .unwrap_or_else(|| AccountId::new("acc-verify-probe")),
            display_name: display_name.clone(),
            email: email.clone(),
            provider: profile.provider,
            is_default: false,
            created_at_ms: 0,
        };
        let profile_for_probe = profile.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<ConnectionTestResult>();
        let spawned = store.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let res = test_account_connection_detailed(&probe_acct, &profile_for_probe).await;
                let _ = tx.send(res);
            });
            Some(())
        });
        if spawned.is_some() {
            let edit_id_done = edit_id_verify.clone();
            spawn(async move {
                let res = rx.await.unwrap_or_else(|_| {
                    ConnectionTestResult::Failed(
                        "Connection verification was cancelled.".to_owned(),
                    )
                });
                verifying.set(false);
                match res {
                    ConnectionTestResult::Connected {
                        updated_proton_session,
                        ..
                    } => {
                        proton_hv_url.set(None);
                        proton_hv_token_type.set(None);
                        proton_hv_token_input.set(String::new());
                        proton_hv_email.set(String::new());
                        proton_handoff_shown.set(false);
                        if let Some(sess) = updated_proton_session {
                            profile.proton_session = Some(sess);
                        }
                        if let Some(ref existing_id) = edit_id_done {
                            store.update_account_with_profile(
                                existing_id,
                                &email,
                                &display_name,
                                &profile,
                            );
                        } else {
                            store.add_account_with_profile(&email, &display_name, &profile);
                        }
                        close();
                    }
                    ConnectionTestResult::ProtonHumanVerification {
                        message,
                        verification_url,
                        token_type,
                        verification_token,
                    } => {
                        proton_hv_email.set(email.clone());
                        proton_hv_url.set(Some(verification_url.clone()));
                        proton_hv_token_type.set(Some(token_type));
                        proton_hv_token_input.set(verification_token);
                        proton_handoff_shown.set(true);
                        verify_error.set(Some(SharedString::from(message)));
                        if ecclesiamail_platform::open_external_url(&verification_url).is_err() {
                            let url_fallback = verification_url;
                            spawn(async move {
                                let _ = open_url(url_fallback).await;
                            });
                        }
                    }
                    ConnectionTestResult::Failed(reason) => {
                        if reason.contains("Human verification expired") {
                            proton_hv_url.set(None);
                            proton_hv_token_type.set(None);
                            proton_hv_token_input.set(String::new());
                            proton_hv_email.set(String::new());
                            proton_handoff_shown.set(false);
                        }
                        verify_error.set(Some(SharedString::from(reason)));
                    }
                }
            });
        } else {
            verifying.set(false);
            commit_account(email, display_name, profile);
        }
    });

    let submit_connect_stored: Stored<std::rc::Rc<dyn Fn()>> = stored(submit_connect_rc);
    let submit_connect = move || {
        let f = submit_connect_stored.with(|cb| std::rc::Rc::clone(cb));
        f();
    };

    let start_browser_oauth = move || {
        let cid = byo_client_id.get_untracked();
        let csec = byo_client_secret.get_untracked();
        let email_hint = email_input.get_untracked();
        let preset = active_oauth_preset().unwrap_or(OAuthProviderPreset::Gmail);
        if cid.trim().is_empty() && builtin_oauth_client(preset).is_none() {
            advanced_open.set(true);
            oauth_status_msg.set(Some(SharedString::from(t!(
                "onboarding.oauth_setup_prompt",
                provider = preset.display_name()
            ))));
            return;
        }
        oauth_in_flight.set(true);
        oauth_status_msg.set(None);
        verify_error.set(None);
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<OAuthTokenSet, String>>();
        let spawned = store.backend.with(|opt| {
            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
            rt.spawn(async move {
                let hint = email_hint.trim().to_owned();
                let hint_opt = (!hint.is_empty()).then_some(hint.as_str());
                let sec_opt = (!csec.trim().is_empty()).then_some(csec.as_str());
                let res = match prepare_browser_oauth_with_secret(preset, &cid, sec_opt, hint_opt)
                    .await
                {
                    Ok(pending) => {
                        let url = pending.authorize_url.clone();
                        let _ = ecclesiamail_platform::open_external_url(&url);
                        pending
                            .wait_and_exchange(DEFAULT_OAUTH_CALLBACK_TIMEOUT)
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
                let res = rx
                    .await
                    .unwrap_or_else(|_| Err("OAuth2 browser task cancelled.".to_owned()));
                oauth_in_flight.set(false);
                match res {
                    Ok(tokens) => {
                        credential_input.set(tokens.access_token.clone());
                        oauth_tokens_signal.set(Some(tokens));
                        oauth_status_msg
                            .set(Some(SharedString::from(t!("onboarding.oauth_connected"))));
                        submit_connect();
                    }
                    Err(err) => {
                        oauth_status_msg.set(Some(SharedString::from(err)));
                    }
                }
            });
        } else {
            oauth_in_flight.set(false);
            oauth_status_msg.set(Some(SharedString::from(t!(
                "onboarding.oauth_client_id_required"
            ))));
        }
    };

    let is_proton_context = move || -> bool {
        if preview.with(|p| p.as_ref().is_some_and(|x| x.is_proton))
            || selected_brand.get() == Some(ProviderBrand::Proton)
            || selected_protocol.get() == "proton_direct"
        {
            return true;
        }
        let em = email_input.get();
        let dom = extract_domain(em.trim()).unwrap_or("");
        matches!(
            dom,
            "proton.me" | "protonmail.com" | "protonmail.ch" | "pm.me"
        )
    };

    let is_ethermail_alias = move || -> bool {
        let em = email_input.get();
        let trimmed = em.trim();
        let dom = extract_domain(trimmed).unwrap_or("");
        let is_eth =
            selected_brand.get() == Some(ProviderBrand::EtherMail) || dom == "ethermail.io";
        is_eth && !trimmed.starts_with("0x") && !trimmed.starts_with("0X")
    };

    let clear_chevron_style =
        |s: StyleRefinement| s.text_color(move || theme().foreground.opacity(0.82));

    // Standalone desktop window fills its resizable OS frame fluidly; modal fallback uses a
    // concrete height so the inner edge-flush `scroll().flex_1().min_h(0)` never collapses.
    let container = if standalone_window {
        view()
            .test_id("onboarding-modal")
            .w_full()
            .flex_1()
            .min_h(px(0.0))
            .child(onboarding_window_title_bar(is_editing))
    } else {
        view()
            .test_id("onboarding-modal")
            .w(px(600.0))
            .max_w(relative(1.0))
            .h(px(620.0))
            .max_h(px(680.0))
            .min_h(px(460.0))
            .child(dialog_close_button(close))
            .child(dialog_header(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(icon(UiIcon::ShieldCheck, 20.0, move || theme().primary))
                    .child(
                        text(move || {
                            if is_editing {
                                t!("onboarding.edit_account_title")
                            } else {
                                t!("onboarding.welcome")
                            }
                        })
                        .role(AccessibilityRole::Header)
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                    ),
            ))
    };

    container
        .child(ui_separator())
        // Anchored intro + 3-step progress bar (stays fixed above the flush scroll region).
        .child(
            view()
                .w_full()
                .px(px(DIALOG_BODY_PAD_X))
                .pt(px(DIALOG_BODY_PAD_Y + 2.0))
                .pb(px(10.0))
                .gap_2p5()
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
                            move || {
                                selected_brand.with(Option::is_some)
                                    || preview.with(Option::is_some)
                            },
                        ))
                        .child(step_pill(
                            "onboarding.step_2",
                            move || preview.with(Option::is_some) && !import_completed.get(),
                            move || {
                                preview.with(Option::is_some)
                                    || store.has_connected_external_account()
                            },
                        ))
                        .child(step_pill(
                            "onboarding.step_3",
                            move || import_completed.get(),
                            move || import_completed.get(),
                        )),
                ),
        )
        // Full-width scroll region so the scrollbar sits flush against the right edge of the dialog.
        .child(
            scroll().w_full().flex_1().min_h(px(0.0)).child(
                view()
                    .w_full()
                    .px(px(DIALOG_BODY_PAD_X))
                    .pt(px(8.0))
                    .pb(px(14.0))
                    .gap_3p5()
                    // 1. Searchable Email Provider Dropdown (34px two-line spanning brand logos)
                    .child(
                        view()
                            .gap_1p5()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        text(move || t!("onboarding.email_provider_label"))
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(move || theme().foreground),
                                    )
                                    .child(
                                        text(move || t!("onboarding.provider_count_hint"))
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground),
                                    ),
                            )
                            .child(
                                nsh_ui::select()
                                    .test_id("onboarding-provider-select")
                                    .trigger_test_id("onboarding-provider-trigger")
                                    .w_full()
                                    .size(nsh_ui::Size::Md)
                                    .items(provider_items)
                                    .searchable(true)
                                    .search_placeholder(move || {
                                        Some(SharedString::from(t!(
                                            "onboarding.provider_search_placeholder"
                                        )))
                                    })
                                    .value(move || {
                                        SelectValue::Controlled(
                                            selected_brand
                                                .get()
                                                .map(|b| SharedString::from(b.id())),
                                        )
                                    })
                                    .placeholder(move || {
                                        Some(SharedString::from(t!("onboarding.choose_provider")))
                                    })
                                    .accessibility_label(move || {
                                        Some(SharedString::from(t!(
                                            "onboarding.email_provider_label"
                                        )))
                                    })
                                    .cover(Some(false))
                                    .placement(Placement::Bottom)
                                    .align(Align::Start)
                                    .icon_style(clear_chevron_style)
                                    .render_value(move |entry: &SelectEntry| {
                                        let brand = provider_brand_from_id(entry.value.as_ref());
                                        view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_2()
                                                    .min_w(px(0.0))
                                                    .flex_1()
                                                    .child(provider_logo(brand, 22.0))
                                                    .child(
                                                        text(brand.display_name())
                                                            .text_sm()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .truncate()
                                                            .text_color(move || theme().foreground),
                                                    ),
                                            )
                                            .child(
                                                view()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded_full()
                                                    .flex_shrink(0.0)
                                                    .bg(move || theme().muted)
                                                    .child(
                                                        text(provider_short_tag(brand))
                                                            .text_xs()
                                                            .text_color(move || {
                                                                theme().muted_foreground
                                                            }),
                                                    ),
                                            )
                                    })
                                    .render_item(move |entry: &SelectEntry| {
                                        let brand = provider_brand_from_id(entry.value.as_ref());
                                        view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .py_0p5()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_2p5()
                                            .child(
                                                view()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_3()
                                                    .child(provider_logo(brand, 34.0))
                                                    .child(
                                                        view()
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .justify_between()
                                                            .py(px(1.0))
                                                            .child(
                                                                text(brand.display_name())
                                                                    .text_sm()
                                                                    .line_height(px(17.0))
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .truncate()
                                                                    .text_color(move || {
                                                                        theme().popover_foreground
                                                                    }),
                                                            )
                                                            .child(
                                                                text(provider_subtitle(brand))
                                                                    .text_xs()
                                                                    .line_height(px(15.0))
                                                                    .truncate()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                text(provider_short_tag(brand))
                                                    .text_xs()
                                                    .flex_shrink(0.0)
                                                    .text_color(move || theme().muted_foreground),
                                            )
                                    })
                                    .on_change(move |next: &Option<SharedString>| {
                                        let Some(id) = next else {
                                            return;
                                        };
                                        let brand = provider_brand_from_id(id.as_ref());
                                        selected_brand.set(Some(brand));
                                        email_error.set(None);
                                        let proto = brand_default_protocol(brand);
                                        selected_protocol.set(proto.as_str().to_owned());
                                        if brand == ProviderBrand::Proton {
                                            otp_open.set(true);
                                        }
                                        let cur = email_input.get_untracked();
                                        let local_part = cur
                                            .split_once('@')
                                            .map_or(cur.trim(), |(l, _)| l.trim());
                                        if let Some(dom) = brand_sample_domain(brand) {
                                            let next_addr = if local_part.is_empty() {
                                                format!("you@{dom}")
                                            } else {
                                                format!("{local_part}@{dom}")
                                            };
                                            email_input.set(next_addr);
                                            run_discover();
                                        } else {
                                            advanced_open.set(true);
                                        }
                                    }),
                            )
                            .child(when(
                                move || selected_brand.with(Option::is_some),
                                move || {
                                    text(move || {
                                        selected_brand
                                            .get()
                                            .map(provider_subtitle)
                                            .unwrap_or_default()
                                    })
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground)
                                },
                            )),
                    )
                    // 2. Email Address + Auto-discover settings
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
                                        .auto_correct(Some(false))
                                        .auto_capitalize(Some(AutoCapitalize::None))
                                        .accessibility_label(move || {
                                            Some(SharedString::from(t!("onboarding.email_label")))
                                        })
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
                            .child(nsh_ui::field_error().errors(move || {
                                email_error
                                    .get()
                                    .into_iter()
                                    .collect::<nsh_ui::FieldErrors>()
                            })),
                    )
                    // 2a. EtherMail Wallet Login Username (auto-surfaced when using a custom @ethermail.io alias)
                    .child(when(is_ethermail_alias, move || {
                        nsh_ui::field()
                            .child(nsh_ui::field_label().child(text(move || {
                                SharedString::from(t!("onboarding.ethermail_login_label"))
                            })))
                            .child(
                                ui_input(
                                    login_username_input,
                                    move || {
                                        SharedString::from(t!(
                                            "onboarding.ethermail_login_placeholder"
                                        ))
                                    },
                                    ControlSize::Md,
                                )
                                .auto_correct(Some(false))
                                .auto_capitalize(Some(AutoCapitalize::None))
                                .accessibility_label(move || {
                                    Some(SharedString::from(t!(
                                        "onboarding.ethermail_login_label"
                                    )))
                                })
                                .test_id("onboarding-ethermail-login-input")
                                .w_full(),
                            )
                            .child(nsh_ui::field_description().child(text(move || {
                                SharedString::from(t!("onboarding.ethermail_login_help"))
                            })))
                    }))
                    // 2b. Optional custom Account Name (shown on Line 1 in the sidebar above email)
                    .child(
                        nsh_ui::field()
                            .child(nsh_ui::field_label().child(text(move || {
                                SharedString::from(t!("onboarding.account_name_label"))
                            })))
                            .child(
                                ui_input(
                                    account_name_input,
                                    move || {
                                        SharedString::from(t!("onboarding.account_name_placeholder"))
                                    },
                                    ControlSize::Md,
                                )
                                .accessibility_label(move || {
                                    Some(SharedString::from(t!("onboarding.account_name_label")))
                                })
                                .test_id("onboarding-account-name-input")
                                .w_full(),
                            ),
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
                    // 3. Password + Style B "Password + OTP (2FA)" One-Sweep Collapsible Dropdown
                    .child(
                        nsh_ui::field()
                            .child(
                                view()
                                    .w_full()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(nsh_ui::field_label().child(text(move || {
                                        SharedString::from(t!("onboarding.credential_label"))
                                    })))
                                    .child(
                                        button()
                                            .test_id("onboarding-otp-toggle")
                                            .accessibility_label(move || {
                                                Some(SharedString::from(t!(
                                                    "onboarding.password_otp_toggle"
                                                )))
                                            })
                                            .on_press(move || otp_open.update(|v| *v = !*v))
                                            .flex_row()
                                            .items_center()
                                            .gap_1p5()
                                            .ps(px(10.0))
                                            .pe(px(7.0))
                                            .py(px(4.0))
                                            .rounded(move || t_ui.length(RADIUS_MD))
                                            .border_curve(BorderCurve::Continuous)
                                            .border_1()
                                            .border_color(move || {
                                                if otp_open.get() {
                                                    theme().primary
                                                } else {
                                                    theme().primary.opacity(0.42)
                                                }
                                            })
                                            .bg(move || {
                                                if otp_open.get() {
                                                    theme().primary.opacity(0.15)
                                                } else {
                                                    theme().primary.opacity(0.09)
                                                }
                                            })
                                            .hover(|s| {
                                                s.bg(move || theme().primary.opacity(0.17))
                                                    .border_color(move || theme().primary)
                                            })
                                            .focus_visible(|s| {
                                                s.outline(px(2.0))
                                                    .outline_color(move || theme().ring)
                                            })
                                            .child(icon(UiIcon::Lock, 16.0, move || {
                                                theme().primary
                                            }))
                                            .child(
                                                text(move || t!("onboarding.password_otp_toggle"))
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(move || theme().primary),
                                            )
                                            .child(when(
                                                move || {
                                                    !otp_code_input
                                                        .with(|s| s.trim().is_empty())
                                                },
                                                move || {
                                                    view()
                                                        .w(px(7.0))
                                                        .h(px(7.0))
                                                        .rounded_full()
                                                        .bg(success)
                                                        .accessibility_elements_hidden(true)
                                                },
                                            ))
                                            .child(
                                                view()
                                                    .w(px(24.0))
                                                    .h(px(24.0))
                                                    .rounded_full()
                                                    .items_center()
                                                    .justify_center()
                                                    .bg(move || theme().primary.opacity(0.16))
                                                    .child(dynamic(move || {
                                                        let ic = if otp_open.get() {
                                                            UiIcon::ChevronUp
                                                        } else {
                                                            UiIcon::ChevronDown
                                                        };
                                                        icon(ic, 13.5, move || theme().primary)
                                                            .into_element()
                                                    })),
                                            ),
                                    ),
                            )
                            .child(
                                nsh_ui::input_group()
                                    .size(nsh_ui::Size::Md)
                                    .child(
                                        nsh_ui::input()
                                            .masked(true)
                                            .auto_correct(Some(false))
                                            .auto_capitalize(Some(AutoCapitalize::None))
                                            .value(move || {
                                                Some(SharedString::from(credential_input.get()))
                                            })
                                            .on_change(move |next: &String| {
                                                credential_input.set(next.clone());
                                            })
                                            .placeholder(move || {
                                                Some(SharedString::from(if is_editing {
                                                    t!("onboarding.credential_edit_placeholder")
                                                } else {
                                                    t!("onboarding.credential_placeholder")
                                                }))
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
                            .child(when(
                                move || {
                                    active_oauth_preset().is_some()
                                        || active_provider_auth_guide().is_some()
                                },
                                move || {
                                    view()
                                        .w_full()
                                        .pt_1p5()
                                        .gap_1p5()
                                        .child(
                                            view()
                                                .flex_row()
                                                .flex_wrap()
                                                .items_center()
                                                .gap_2()
                                                .child(when(
                                                    move || active_oauth_preset().is_some(),
                                                    move || {
                                                        ui_button(
                                                            move || {
                                                                SharedString::from(
                                                                    if oauth_in_flight.get() {
                                                                        t!(
                                                                            "onboarding.oauth_waiting"
                                                                        )
                                                                    } else {
                                                                        t!(
                                                                            "onboarding.oauth_browser_btn"
                                                                        )
                                                                    },
                                                                )
                                                            },
                                                            ButtonVariant::Secondary,
                                                            ControlSize::Md,
                                                            Some(UiIcon::ExternalLink),
                                                            start_browser_oauth,
                                                        )
                                                        .disabled(move || oauth_in_flight.get())
                                                        .test_id(
                                                            "onboarding-step2-oauth-browser-btn",
                                                        )
                                                    },
                                                ))
                                                .child(when(
                                                    move || {
                                                        active_provider_auth_guide()
                                                            .and_then(|(_, url, _)| url)
                                                            .is_some()
                                                    },
                                                    move || {
                                                        ui_button(
                                                            move || {
                                                                let key =
                                                                    active_provider_auth_guide()
                                                                        .map_or(
                                                                            "onboarding.get_app_password_btn",
                                                                            |(k, _, _)| k,
                                                                        );
                                                                SharedString::from(t!(key))
                                                            },
                                                            ButtonVariant::Outline,
                                                            ControlSize::Md,
                                                            Some(UiIcon::Key),
                                                            move || {
                                                                if let Some((_, Some(url), _)) =
                                                                    active_provider_auth_guide()
                                                                {
                                                                    let _ = ecclesiamail_platform::open_external_url(url);
                                                                }
                                                            },
                                                        )
                                                        .test_id("onboarding-get-app-password-btn")
                                                    },
                                                )),
                                        )
                                        .child(when(
                                            move || active_provider_auth_guide().is_some(),
                                            move || {
                                                text(move || {
                                                    let hint_key = active_provider_auth_guide()
                                                        .map_or(
                                                            "onboarding.app_password_quick_hint",
                                                            |(_, _, h)| h,
                                                        );
                                                    t!(hint_key)
                                                })
                                                .text_xs()
                                                .text_color(move || theme().muted_foreground)
                                            },
                                        ))
                                        .child(when(
                                            move || oauth_status_msg.with(Option::is_some),
                                            move || {
                                                text(move || {
                                                    oauth_status_msg.get().unwrap_or_default()
                                                })
                                                .text_xs()
                                                .text_color(move || {
                                                    if oauth_tokens_signal.with(Option::is_some) {
                                                        success()
                                                    } else {
                                                        theme().destructive
                                                    }
                                                })
                                            },
                                        ))
                                },
                            ))
                            .child(
                                collapsible()
                                    .open(move || otp_open.get())
                                    .reveal(true)
                                    .content(
                                        view()
                                            .w_full()
                                            .pt_1p5()
                                            .child(
                                                view()
                                                    .w_full()
                                                    .p_3()
                                                    .gap_2p5()
                                                    .rounded(move || t_ui.length(RADIUS_LG))
                                                    .border_curve(BorderCurve::Continuous)
                                                    .bg(move || theme().card)
                                                    .border_1()
                                                    .border_color(move || {
                                                        theme().primary.opacity(0.35)
                                                    })
                                                    .child(
                                                        view()
                                                            .w_full()
                                                            .flex_row()
                                                            .flex_wrap()
                                                            .gap_2p5()
                                                            .child(
                                                                view()
                                                                    .flex_1()
                                                                    .min_w(px(210.0))
                                                                    .gap_1()
                                                                    .child(
                                                                        text(move || {
                                                                            t!(
                                                                                "onboarding.otp_code_label"
                                                                            )
                                                                        })
                                                                        .text_xs()
                                                                        .font_weight(
                                                                            FontWeight::SEMIBOLD,
                                                                        )
                                                                        .text_color(move || {
                                                                            theme().foreground
                                                                        }),
                                                                    )
                                                                    .child(
                                                                        ui_input(
                                                                            otp_code_input,
                                                                            move || {
                                                                                SharedString::from(
                                                                                    t!(
                                                                                        "onboarding.otp_code_placeholder"
                                                                                    ),
                                                                                )
                                                                            },
                                                                            ControlSize::Md,
                                                                        )
                                                                        .auto_correct(Some(false))
                                                                        .auto_capitalize(Some(
                                                                            AutoCapitalize::None,
                                                                        ))
                                                                        .accessibility_label(
                                                                            move || {
                                                                                Some(
                                                                                    SharedString::from(
                                                                                        t!(
                                                                                            "onboarding.otp_code_label"
                                                                                        ),
                                                                                    ),
                                                                                )
                                                                            },
                                                                        )
                                                                        .test_id(
                                                                            "onboarding-otp-input",
                                                                        ),
                                                                    ),
                                                            )
                                                            .child(
                                                                view()
                                                                    .flex_1()
                                                                    .min_w(px(210.0))
                                                                    .gap_1()
                                                                    .child(
                                                                        text(move || {
                                                                            t!(
                                                                                "onboarding.otp_mode_label"
                                                                            )
                                                                        })
                                                                        .text_xs()
                                                                        .font_weight(
                                                                            FontWeight::SEMIBOLD,
                                                                        )
                                                                        .text_color(move || {
                                                                            theme().foreground
                                                                        }),
                                                                    )
                                                                    .child(
                                                                        ui_select(
                                                                            otp_mode_items,
                                                                            move || {
                                                                                Some(
                                                                                    SharedString::from(
                                                                                        otp_mode
                                                                                            .get()
                                                                                            .id(),
                                                                                    ),
                                                                                )
                                                                            },
                                                                            move || {
                                                                                SharedString::from(
                                                                                    otp_mode_label(
                                                                                        otp_mode
                                                                                            .get(),
                                                                                    ),
                                                                                )
                                                                            },
                                                                            move || {
                                                                                Some(
                                                                                    SharedString::from(
                                                                                        t!(
                                                                                            "onboarding.otp_mode_label"
                                                                                        ),
                                                                                    ),
                                                                                )
                                                                            },
                                                                            move |next: &Option<
                                                                                SharedString,
                                                                            >| {
                                                                                if let Some(id) =
                                                                                    next
                                                                                {
                                                                                    otp_mode.set(
                                                                                        OtpDeliveryMode::from_id(
                                                                                            id.as_ref(),
                                                                                        ),
                                                                                    );
                                                                                }
                                                                            },
                                                                        )
                                                                        .w_full()
                                                                        .icon_style(
                                                                            clear_chevron_style,
                                                                        )
                                                                        .test_id(
                                                                            "onboarding-otp-mode-select",
                                                                        ),
                                                                    ),
                                                            ),
                                                    )
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .items_center()
                                                            .justify_between()
                                                            .flex_wrap()
                                                            .gap_2()
                                                            .child(
                                                                text(move || {
                                                                    let is_p = preview.with(|p| {
                                                                        p.as_ref().is_some_and(
                                                                            |x| x.is_proton,
                                                                        )
                                                                    }) || selected_brand.get()
                                                                        == Some(
                                                                            ProviderBrand::Proton,
                                                                        );
                                                                    otp_mode_hint(
                                                                        otp_mode.get(),
                                                                        is_p,
                                                                    )
                                                                })
                                                                .flex_1()
                                                                .min_w(px(180.0))
                                                                .text_xs()
                                                                .text_color(move || {
                                                                    theme().muted_foreground
                                                                }),
                                                            )
                                                            .child(
                                                                text(move || {
                                                                    t!(
                                                                        "onboarding.otp_ephemeral_note"
                                                                    )
                                                                })
                                                                .text_xs()
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(success),
                                                            ),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(nsh_ui::field_description().child(text(move || {
                                SharedString::from(t!("onboarding.credential_help"))
                            }))),
                    )
                    // 4. Discovered Account Card (Proton Direct/Bridge, Aster Direct/Bridge, PKCE)
                    .child(when(
                        move || preview.with(Option::is_some) || is_proton_context(),
                        move || {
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
                                                        p.as_ref().map(|x| x.brand)
                                                    }).unwrap_or_else(|| {
                                                        if is_proton_context() {
                                                            ProviderBrand::Proton
                                                        } else {
                                                            ProviderBrand::CustomImap
                                                        }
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
                                                                        p.provider_name.as_ref(),
                                                                    tier = p.tier_label.as_ref()
                                                                )
                                                            })
                                                            .unwrap_or_else(|| {
                                                                t!(
                                                                    "onboarding.tier_result",
                                                                    provider = "Proton Mail",
                                                                    tier = "Direct or Bridge"
                                                                )
                                                            })
                                                    })
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .text_sm()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(move || theme().card_foreground),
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
                                .child(when(
                                    is_proton_context,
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
                                                            t!("onboarding.connection_mode_label")
                                                        })
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(move || theme().foreground),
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
                                                        ControlSize::Md,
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
                                                        ControlSize::Md,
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
                                                            ControlSize::Md,
                                                            Some(UiIcon::Search),
                                                            run_detect_bridge,
                                                        )
                                                        .test_id("onboarding-detect-bridge-btn"),
                                                    ),
                                            )
                                            .child(when(bridge_probing, move || {
                                                ui_spinner(ControlSize::Sm)
                                            }))
                                            .child(when(
                                                move || bridge_probe_status.with(Option::is_some),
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
                                                    bridge_mode.get() == BridgeTransportMode::Direct
                                                },
                                                move || {
                                                    view()
                                                        .gap_2()
                                                        .child(
                                                            text(move || {
                                                                t!("onboarding.proton_notice")
                                                            })
                                                            .text_xs()
                                                            .text_color(move || {
                                                                theme().muted_foreground
                                                            }),
                                                        )
                                                        .child(
                                                            view()
                                                                .gap_1()
                                                                .child(
                                                                    text(move || {
                                                                        t!("onboarding.proton_mailbox_password_label")
                                                                    })
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                                )
                                                                .child(
                                                                    ui_input(
                                                                        mailbox_password_input,
                                                                        move || {
                                                                            SharedString::from(t!(
                                                                                "onboarding.proton_mailbox_password_placeholder"
                                                                            ))
                                                                        },
                                                                        ControlSize::Md,
                                                                    )
                                                                    .masked(true)
                                                                    .auto_correct(Some(false))
                                                                    .auto_capitalize(Some(
                                                                        AutoCapitalize::None,
                                                                    ))
                                                                    .test_id(
                                                                        "onboarding-proton-mailbox-password-input",
                                                                    )
                                                                    .w_full(),
                                                                ),
                                                        )
                                                        .child(when(
                                                            move || proton_hv_url.with(Option::is_none),
                                                            move || {
                                                                ui_button(
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.proton_verify_button"
                                                                        ))
                                                                    },
                                                                    ButtonVariant::Outline,
                                                                    ControlSize::Md,
                                                                    Some(UiIcon::ExternalLink),
                                                                    move || {
                                                                        proton_handoff_shown.set(true);
                                                                        let target_url = "https://verify.proton.me/".to_owned();
                                                                        if data_dir().is_some()
                                                                            && ecclesiamail_platform::open_external_url(&target_url).is_err()
                                                                        {
                                                                            spawn(async move {
                                                                                let _ = open_url(target_url).await;
                                                                            });
                                                                        }
                                                                    },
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
                                                                t!("onboarding.bridge_tls_help")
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
                                                            ControlSize::Md,
                                                        ))
                                                },
                                            ))
                                    },
                                ))
                                .child(when(
                                    move || {
                                        preview.with(|p| p.as_ref().is_some_and(|x| x.is_aster))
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
                                                            t!("onboarding.connection_mode_label")
                                                        })
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(move || theme().foreground),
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
                                                        ControlSize::Md,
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
                                                        ControlSize::Md,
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
                                                        ControlSize::Md,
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
                                                            ControlSize::Md,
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
                                                move || bridge_probe_status.with(Option::is_some),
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
                                                    bridge_mode.get() == BridgeTransportMode::Direct
                                                },
                                                move || {
                                                    view()
                                                        .gap_2()
                                                        .child(
                                                            text(move || {
                                                                t!("onboarding.aster_direct_notice")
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
                                                            ControlSize::Md,
                                                        ))
                                                        .child(
                                                            view()
                                                                .flex_row()
                                                                .flex_wrap()
                                                                .items_center()
                                                                .gap_2()
                                                                .child(ui_button(
                                                                    move || {
                                                                        SharedString::from(
                                                                            if aster_pairing_in_flight.get() {
                                                                                "Waiting for approval..."
                                                                                    .to_owned()
                                                                            } else {
                                                                                t!("onboarding.aster_link_device_btn")
                                                                            },
                                                                        )
                                                                    },
                                                                    ButtonVariant::Outline,
                                                                    ControlSize::Md,
                                                                    Some(UiIcon::ExternalLink),
                                                                    move || {
                                                                        if aster_pairing_in_flight
                                                                            .get_untracked()
                                                                        {
                                                                            return;
                                                                        }
                                                                        let api_base = aster_api_base_input
                                                                            .get_untracked();
                                                                        let email_hint = email_input
                                                                            .get_untracked();
                                                                        let Ok(mut dev_id) =
                                                                            AsterDeviceIdentity::generate()
                                                                        else {
                                                                            let pair =
                                                                                build_aster_device_pairing(None);
                                                                            aster_pairing_code.set(Some(
                                                                                SharedString::from(pair.pairing_code),
                                                                            ));
                                                                            return;
                                                                        };
                                                                        let api_base_trimmed =
                                                                            api_base.trim();
                                                                        let api_base_opt =
                                                                            (!api_base_trimmed.is_empty())
                                                                                .then_some(api_base_trimmed);
                                                                        let Ok(cfg) =
                                                                            AsterDirectConfig::new_with_device(
                                                                                email_hint.trim(),
                                                                                dev_id.clone(),
                                                                                api_base_opt,
                                                                            )
                                                                        else {
                                                                            aster_pairing_status.set(Some(
                                                                                SharedString::from(
                                                                                    "Enter a valid HTTPS Aster Mail server URL.",
                                                                                ),
                                                                            ));
                                                                            return;
                                                                        };
                                                                        let Ok(adapter) =
                                                                            AsterDirectAdapter::new(cfg)
                                                                        else {
                                                                            return;
                                                                        };
                                                                        aster_pairing_in_flight.set(true);
                                                                        aster_pairing_status.set(Some(
                                                                            SharedString::from(
                                                                                "Requesting live pairing code from Aster Mail...",
                                                                            ),
                                                                        ));
                                                                        let (code_tx, code_rx) =
                                                                            tokio::sync::oneshot::channel::<
                                                                                Result<String, String>,
                                                                            >();
                                                                        let (done_tx, done_rx) =
                                                                            tokio::sync::oneshot::channel::<
                                                                                Result<AsterDeviceIdentity, String>,
                                                                            >();
                                                                        let spawned = store.backend.with(|opt| {
                                                                            let rt = opt.as_ref()?.sync_supervisor.runtime()?;
                                                                            rt.spawn(async move {
                                                                                match adapter
                                                                                    .request_device_pairing("EcclesiaMail Desktop")
                                                                                    .await
                                                                                {
                                                                                    Ok(info) => {
                                                                                        let code = info.pairing_code.clone();
                                                                                        let _ = code_tx.send(Ok(code.clone()));
                                                                                        for _ in 0..60 {
                                                                                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                                                                            match adapter.poll_device_pairing(&code).await {
                                                                                                Ok(AsterPairingPollStatus::Confirmed {
                                                                                                    device_id,
                                                                                                    vault_passphrase_b64,
                                                                                                }) => {
                                                                                                    dev_id.device_id = Some(device_id);
                                                                                                    dev_id.vault_passphrase_b64 = Some(vault_passphrase_b64);
                                                                                                    let _ = done_tx.send(Ok(dev_id));
                                                                                                    return;
                                                                                                }
                                                                                                Ok(AsterPairingPollStatus::Expired) => {
                                                                                                    let _ = done_tx.send(Err("Pairing code expired. Click Link Device to generate a fresh code.".to_owned()));
                                                                                                    return;
                                                                                                }
                                                                                                Ok(AsterPairingPollStatus::ActivationPending { .. }) => {}
                                                                                                Ok(AsterPairingPollStatus::Pending) => {}
                                                                                                Err(err) => {
                                                                                                    let _ = done_tx.send(Err(err.to_string()));
                                                                                                    return;
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                        let _ = done_tx.send(Err("Timed out waiting for Aster device approval.".to_owned()));
                                                                                    }
                                                                                    Err(err) => {
                                                                                        let msg = err.to_string();
                                                                                        let _ = code_tx.send(Err(msg.clone()));
                                                                                        let _ = done_tx.send(Err(msg));
                                                                                    }
                                                                                }
                                                                            });
                                                                            Some(())
                                                                        });
                                                                        if spawned.is_some() {
                                                                            spawn(async move {
                                                                                if let Ok(Ok(live_code)) = code_rx.await {
                                                                                    aster_pairing_code.set(Some(
                                                                                        SharedString::from(live_code),
                                                                                    ));
                                                                                    aster_pairing_status.set(Some(
                                                                                        SharedString::from(
                                                                                            "Enter this code in Aster Mail -> Settings -> Devices -> Add Device.",
                                                                                        ),
                                                                                    ));
                                                                                    let _ = ecclesiamail_platform::open_external_url(
                                                                                        ASTER_LINK_DEVICE_URL,
                                                                                    );
                                                                                }
                                                                                match done_rx.await {
                                                                                    Ok(Ok(paired_id)) => {
                                                                                        aster_device_identity
                                                                                            .set(Some(paired_id));
                                                                                        aster_pairing_status.set(Some(
                                                                                            SharedString::from(
                                                                                                "Device paired & encrypted Aster vault key unlocked! Click Verify & save.",
                                                                                            ),
                                                                                        ));
                                                                                    }
                                                                                    Ok(Err(err)) => {
                                                                                        aster_pairing_status.set(Some(
                                                                                            SharedString::from(err),
                                                                                        ));
                                                                                    }
                                                                                    Err(_) => {}
                                                                                }
                                                                                aster_pairing_in_flight.set(false);
                                                                            });
                                                                        } else {
                                                                            aster_pairing_in_flight.set(false);
                                                                        }
                                                                    },
                                                                ))
                                                                .child(when(
                                                                    move || {
                                                                        aster_pairing_code
                                                                            .with(Option::is_some)
                                                                    },
                                                                    move || {
                                                                        ui_badge(
                                                                            move || {
                                                                                let code =
                                                                                    aster_pairing_code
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
                                                        .child(when(
                                                            move || {
                                                                aster_pairing_status
                                                                    .with(Option::is_some)
                                                            },
                                                            move || {
                                                                text(move || {
                                                                    aster_pairing_status
                                                                        .get()
                                                                        .unwrap_or_default()
                                                                })
                                                                .text_xs()
                                                                .text_color(move || {
                                                                    if aster_device_identity.with(|d| {
                                                                        d.as_ref().is_some_and(
                                                                            AsterDeviceIdentity::is_paired,
                                                                        )
                                                                    }) {
                                                                        success()
                                                                    } else {
                                                                        theme().muted_foreground
                                                                    }
                                                                })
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
                                                                t!("onboarding.aster_bridge_notice")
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
                                                            ControlSize::Md,
                                                        ))
                                                },
                                            ))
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
                        },
                    ))
                    // 5. Collapsible Browser OAuth2 (PKCE) & Manual Server Settings
                    .child(
                        view()
                            .w_full()
                            .rounded(move || t_ui.length(RADIUS_LG))
                            .border_curve(BorderCurve::Continuous)
                            .bg(move || theme().card)
                            .border_1()
                            .border_color(move || theme().border)
                            .overflow_hidden()
                            .child(
                                collapsible()
                                    .open(move || advanced_open.get())
                                    .reveal(true)
                                    .child(
                                        button()
                                            .test_id("onboarding-advanced-toggle")
                                            .accessibility_label(move || {
                                                Some(SharedString::from(t!(
                                                    "onboarding.oauth_server_section"
                                                )))
                                            })
                                            .on_press(move || advanced_open.update(|v| *v = !*v))
                                            .w_full()
                                            .px_3()
                                            .py_2()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .hover(|s| {
                                                s.bg(move || theme().accent.opacity(0.45))
                                            })
                                            .focus_visible(|s| {
                                                s.outline(px(2.0))
                                                    .outline_color(move || theme().ring)
                                            })
                                            .child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(icon(
                                                        UiIcon::ExternalLink,
                                                        17.0,
                                                        move || theme().primary,
                                                    ))
                                                    .child(
                                                        text(move || {
                                                            t!("onboarding.oauth_server_section")
                                                        })
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(move || theme().foreground),
                                                    ),
                                            )
                                            .child(
                                                view()
                                                    .w(px(24.0))
                                                    .h(px(24.0))
                                                    .rounded_full()
                                                    .items_center()
                                                    .justify_center()
                                                    .bg(move || theme().muted)
                                                    .child(dynamic(move || {
                                                        let ic = if advanced_open.get() {
                                                            UiIcon::ChevronUp
                                                        } else {
                                                            UiIcon::ChevronDown
                                                        };
                                                        icon(ic, 13.5, move || theme().foreground)
                                                            .into_element()
                                                    })),
                                            ),
                                    )
                                    .content(
                                        view()
                                            .w_full()
                                            .px_3()
                                            .pb_3()
                                            .pt_2()
                                            .gap_2p5()
                                            .border_t(px(1.0))
                                            .border_t_color(move || theme().border)
                                            .child(
                                                view()
                                                    .gap_1p5()
                                                    .child(
                                                        text(move || {
                                                            t!("onboarding.byo_oauth_title")
                                                        })
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                    )
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .flex_wrap()
                                                            .items_center()
                                                            .gap_2()
                                                            .child(
                                                                ui_input(
                                                                    byo_client_id,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.byo_oauth_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Md,
                                                                )
                                                                .auto_correct(Some(false))
                                                                .accessibility_label(move || {
                                                                    Some(SharedString::from(t!(
                                                                        "onboarding.byo_oauth_title"
                                                                    )))
                                                                })
                                                                .test_id(
                                                                    "onboarding-byo-oauth-input",
                                                                )
                                                                .flex_1()
                                                                .min_w(px(180.0)),
                                                            )
                                                            .child(
                                                                ui_input(
                                                                    byo_client_secret,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.byo_oauth_secret_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Md,
                                                                )
                                                                .masked(true)
                                                                .auto_correct(Some(false))
                                                                .accessibility_label(move || {
                                                                    Some(SharedString::from(t!(
                                                                        "onboarding.byo_oauth_secret_placeholder"
                                                                    )))
                                                                })
                                                                .test_id(
                                                                    "onboarding-byo-oauth-secret-input",
                                                                )
                                                                .flex_1()
                                                                .min_w(px(160.0)),
                                                            )
                                                            .child(
                                                                ui_button(
                                                                    move || {
                                                                        SharedString::from(
                                                                            if oauth_in_flight.get()
                                                                            {
                                                                                t!(
                                                                                    "onboarding.oauth_waiting"
                                                                                )
                                                                            } else {
                                                                                t!(
                                                                                    "onboarding.oauth_browser_btn"
                                                                                )
                                                                            },
                                                                        )
                                                                    },
                                                                    ButtonVariant::Secondary,
                                                                    ControlSize::Md,
                                                                    Some(UiIcon::ExternalLink),
                                                                    start_browser_oauth,
                                                                )
                                                                .disabled(move || {
                                                                    oauth_in_flight.get()
                                                                })
                                                                .test_id(
                                                                    "onboarding-oauth-browser-btn",
                                                                ),
                                                            )
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "onboarding.oauth_console_btn"
                                                                    ))
                                                                },
                                                                ButtonVariant::Ghost,
                                                                ControlSize::Md,
                                                                Some(UiIcon::ExternalLink),
                                                                move || {
                                                                    let preset = active_oauth_preset()
                                                                        .unwrap_or(
                                                                            OAuthProviderPreset::Gmail,
                                                                        );
                                                                    let _ = ecclesiamail_platform::open_external_url(
                                                                        preset.developer_console_url(),
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                    .child(when(
                                                        move || {
                                                            oauth_status_msg.with(Option::is_some)
                                                        },
                                                        move || {
                                                            text(move || {
                                                                oauth_status_msg
                                                                    .get()
                                                                    .unwrap_or_default()
                                                            })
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
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                    )
                                                    .child(
                                                        ui_select(
                                                            protocol_items,
                                                            move || {
                                                                Some(SharedString::from(
                                                                    selected_protocol.get(),
                                                                ))
                                                            },
                                                            move || {
                                                                SharedString::from(
                                                                    crate::mail_sync::provider_display_label(
                                                                        provider_kind_from_str(
                                                                            &selected_protocol
                                                                                .get(),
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
                                                                    selected_protocol
                                                                        .set(val.to_string());
                                                                }
                                                            },
                                                        )
                                                        .w_full()
                                                        .icon_style(clear_chevron_style),
                                                    )
                                                    .child(
                                                        view()
                                                            .gap_1()
                                                            .child(
                                                                text(move || {
                                                                    t!(
                                                                        "onboarding.login_username_label"
                                                                    )
                                                                })
                                                                .text_xs()
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .text_color(move || {
                                                                    theme().muted_foreground
                                                                }),
                                                            )
                                                            .child(
                                                                ui_input(
                                                                    login_username_input,
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "onboarding.login_username_placeholder"
                                                                        ))
                                                                    },
                                                                    ControlSize::Md,
                                                                )
                                                                .auto_correct(Some(false))
                                                                .auto_capitalize(Some(
                                                                    AutoCapitalize::None,
                                                                ))
                                                                .test_id(
                                                                    "onboarding-login-username-input",
                                                                )
                                                                .w_full(),
                                                            ),
                                                    )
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
                                                                    ControlSize::Md,
                                                                )
                                                                .auto_correct(Some(false))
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
                                                                    ControlSize::Md,
                                                                )
                                                                .w(px(84.0)),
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
                                                                    ControlSize::Md,
                                                                )
                                                                .auto_correct(Some(false))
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
                                                                    ControlSize::Md,
                                                                )
                                                                .w(px(84.0)),
                                                            ),
                                                    ),
                                            ),
                                    ),
                            ),
                    )
                    // 6. Proton Human Verification Step Card (always visible whenever HTTP 9001 fires)
                    .child(when(
                        move || proton_hv_url.with(Option::is_some),
                        move || {
                            ui_card()
                                .border_color(move || theme().primary.opacity(0.45))
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(icon(UiIcon::ShieldAlert, 18.0, move || {
                                            theme().primary
                                        }))
                                        .child(
                                            text(move || t!("onboarding.proton_hv_title"))
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().foreground),
                                        ),
                                )
                                .child(
                                    text(move || t!("onboarding.proton_hv_steps"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!(
                                                    "onboarding.proton_verify_button"
                                                ))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            Some(UiIcon::ExternalLink),
                                            move || {
                                                proton_handoff_shown.set(true);
                                                let target_url = proton_hv_url
                                                    .get_untracked()
                                                    .unwrap_or_else(|| {
                                                        "https://verify.proton.me/".to_owned()
                                                    });
                                                if data_dir().is_some()
                                                    && ecclesiamail_platform::open_external_url(
                                                        &target_url,
                                                    )
                                                    .is_err()
                                                {
                                                    spawn(async move {
                                                        let _ = open_url(target_url).await;
                                                    });
                                                }
                                            },
                                        ))
                                        .child(
                                            ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "onboarding.proton_hv_continue_btn"
                                                    ))
                                                },
                                                ButtonVariant::Primary,
                                                ControlSize::Md,
                                                Some(UiIcon::Check),
                                                submit_connect,
                                            )
                                            .disabled(move || verifying.get())
                                            .test_id("onboarding-proton-hv-continue-btn"),
                                        )
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!(
                                                    "onboarding.switch_to_proton_bridge"
                                                ))
                                            },
                                            ButtonVariant::Ghost,
                                            ControlSize::Md,
                                            Some(UiIcon::Lock),
                                            move || {
                                                apply_bridge_defaults(
                                                    BridgeTransportMode::ProtonBridge,
                                                );
                                                proton_hv_url.set(None);
                                                proton_hv_token_type.set(None);
                                                proton_hv_token_input.set(String::new());
                                                proton_hv_email.set(String::new());
                                                proton_handoff_shown.set(false);
                                                verify_error.set(None);
                                            },
                                        )),
                                )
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
                    // 7. Verification Spinner, Error Alert & Optional Step 3 MBOX / EML Import Row
                    .child(when(verifying, move || {
                        view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(ui_spinner(ControlSize::Sm))
                            .child(
                                text(move || t!("onboarding.verifying_connection"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().foreground),
                            )
                    }))
                    .child(when(
                        move || verify_error.with(Option::is_some) && proton_hv_url.with(Option::is_none),
                        {
                            let submit_save_rc = std::rc::Rc::clone(&submit_save_without_testing);
                            move || {
                                let save_now = std::rc::Rc::clone(&submit_save_rc);
                                let is_proton_direct = move || {
                                    is_proton_context()
                                        && bridge_mode.get() == BridgeTransportMode::Direct
                                };
                                view()
                                    .gap_2()
                                    .child(ui_alert(
                                        AlertVariant::Destructive,
                                        move || {
                                            SharedString::from(t!("onboarding.verify_failed_title"))
                                        },
                                        move || verify_error.get().unwrap_or_default(),
                                    ))
                                    .child(
                                        view()
                                            .flex_row()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(when(is_proton_direct, move || {
                                                ui_button(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "onboarding.switch_to_proton_bridge"
                                                        ))
                                                    },
                                                    ButtonVariant::Secondary,
                                                    ControlSize::Md,
                                                    Some(UiIcon::Lock),
                                                    move || {
                                                        apply_bridge_defaults(
                                                            BridgeTransportMode::ProtonBridge,
                                                        );
                                                        verify_error.set(None);
                                                    },
                                                )
                                            }))
                                            .child(ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "onboarding.save_without_testing"
                                                    ))
                                                },
                                                ButtonVariant::Outline,
                                                ControlSize::Md,
                                                Some(UiIcon::Save),
                                                move || save_now(),
                                            )),
                                    )
                            }
                        },
                    ))
                    .child(ui_separator())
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
                                                SharedString::from(t!("settings.import_mbox"))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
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
                                                                imported += store
                                                                    .import_eml_file(&path);
                                                            } else {
                                                                imported += store
                                                                    .import_mbox_file(&path);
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
        // Edge-to-edge footer divider + Sticky action bar
        .child(ui_separator())
        .child(
            view()
                .w_full()
                .px(px(DIALOG_BODY_PAD_X))
                .py(px(9.0))
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(ui_badge(
                    move || SharedString::from(t!("onboarding.status_ready")),
                    BadgeTone::Neutral,
                    Some(UiIcon::ShieldCheck),
                ))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(ui_button(
                            move || SharedString::from(t!("onboarding.local_inbox_btn")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Lock),
                            close,
                        ))
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if verifying.get() {
                                        t!("onboarding.verifying_connection")
                                    } else if is_editing {
                                        t!("onboarding.save_account_changes")
                                    } else if otp_code_input.with(|s| s.trim().is_empty()) {
                                        t!("onboarding.sign_in_connect")
                                    } else {
                                        t!("onboarding.sign_in_with_otp")
                                    })
                                },
                                ButtonVariant::Primary,
                                ControlSize::Md,
                                Some(UiIcon::Check),
                                submit_connect,
                            )
                            .disabled(move || verifying.get())
                            .test_id("onboarding-connect-btn"),
                        ),
                ),
        )
}
