//! Headless integration tests covering critical audit invariants:
//! - Real disk persistence across restarts (reopening the same encrypted vault dir in a fresh
//!   `Headless` engine session renders emails from `BlobStore` without blank bodies and preserves
//!   `settings.toml` theme/language/zoom + Argon2id/XChaCha20 `VaultRecoveryKey` wrap/unwrap).
//! - Zero idle polling timers (`ToastController::is_ticker_active() == false` and
//!   `AppStore::is_undo_ticker_active() == false` at idle).
//! - Composer collapsible `Cc`/`Bcc` fields + `mailto:` launch intent prefill (`P0-05`, `P2-01`).
//! - Light theme automatically defaulting email canvas polarity to Light (`P1-10`).
//! - Vault Recovery Key reveal in Settings Privacy tab (`P0-01`).

use std::time::Duration;

use nsh_core::geometry::{px, size};
use nsh_core::platform::{Languages, Locale};
use nsh_core::prelude::*;
use nsh_engine::EngineConfig;
use nsh_testing::Headless;

use ecclesiamail_app::cli_ipc::LaunchIntent;
use ecclesiamail_app::persistence::{AppSettings, VaultKeyMaterial, verify_recovery_key_format};
use ecclesiamail_app::shell::workspace_shell;
use ecclesiamail_app::state::{AppStore, VaultBackend};
use ecclesiamail_app::theme::{ThemeChoice, find_family};

#[derive(Clone, PartialEq, Props)]
struct RestartProbeProps {
    support_dir: Prop<SharedString>,
}

#[component]
fn RestartProbe(props: RestartProbeProps) -> impl IntoElement {
    let support_dir = std::path::PathBuf::from(props.support_dir.get_untracked().as_str());
    let (backend, mut settings) =
        VaultBackend::open_at_dir(support_dir.clone(), true).expect("open vault");
    let welcome = ecclesiamail_core::ThreadId::new("thread-welcome");
    let already_saved = settings.theme_id == "warm_linen";
    let ram_empty_on_open = backend.raw_messages.borrow().is_empty();
    let rendered = backend
        .render_thread(&welcome, ecclesiamail_renderer::SurfaceMode::Light)
        .expect("welcome email renders from BlobStore");
    assert!(!rendered.native_doc.nodes.is_empty());

    if !already_saved {
        let warm = find_family("warm_linen").expect("warm_linen exists");
        settings.apply_theme_choice(ThemeChoice {
            family: warm,
            appearance: nsh_core::platform::Appearance::Light,
            ..ThemeChoice::default()
        });
        settings.ui_zoom = 1.15;
        settings.save_to_dir(&support_dir).expect("save settings");

        let rk = backend
            .keys
            .generate_and_persist_recovery_key(&backend.vault_dir)
            .expect("wrap recovery key");
        assert!(verify_recovery_key_format(&rk));
        let restored = VaultKeyMaterial::restore_from_recovery_key(&backend.vault_dir, &rk, false)
            .expect("unwrap recovery key");
        assert_eq!(restored.master_key, backend.keys.master_key);
        view().child(text("session=1;saved=ok"))
    } else {
        assert!(ram_empty_on_open, "RAM cache must start empty on restart");
        assert!((settings.ui_zoom - 1.15).abs() < 0.01);
        let reloaded = AppSettings::load_from_dir(&backend.support_dir);
        assert_eq!(reloaded.theme_id, "warm_linen");
        view().child(text("session=2;persisted=ok"))
    }
}

#[test]
fn persisted_vault_renders_emails_and_settings_cleanly_across_restart() -> Result<(), String> {
    let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let dir_str = temp.path().to_string_lossy().into_owned();

    // Session 1: initialize enclave-sealed vault, save `settings.toml`, wrap/unwrap Recovery Key.
    {
        let dir = dir_str.clone();
        let root = nsh_core::element::Root::new::<RestartProbe>(move || RestartProbeProps {
            support_dir: SharedString::from(dir.clone()).into(),
        })
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
        let mut config = EngineConfig::new(root);
        config.viewport = size(px(800.0), px(600.0));
        let locale = Locale::parse("en").expect("valid locale");
        config.environment.locale = locale;
        config.environment.locale_settings.languages = Languages::one(locale);
        let mut app = Headless::start(config).expect("session 1 starts");
        app.wait_for("session=1;saved=ok")?;
    }

    // Session 2 (cold restart): RAM cache starts empty; email MUST load from encrypted `BlobStore`
    // and `settings.toml` MUST preserve `warm_linen` + `1.15` zoom!
    {
        let dir = dir_str;
        let root = nsh_core::element::Root::new::<RestartProbe>(move || RestartProbeProps {
            support_dir: SharedString::from(dir.clone()).into(),
        })
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
        let mut config = EngineConfig::new(root);
        config.viewport = size(px(800.0), px(600.0));
        let locale = Locale::parse("en").expect("valid locale");
        config.environment.locale = locale;
        config.environment.locale_settings.languages = Languages::one(locale);
        let mut app = Headless::start(config).expect("session 2 starts");
        app.wait_for("session=2;persisted=ok")?;
    }
    Ok(())
}

#[component]
fn ZeroIdleProbe() -> impl IntoElement {
    let store = AppStore::new();
    let toast_idle = !store.toasts.is_ticker_active();
    let undo_idle = !store.is_undo_ticker_active();
    let warm = find_family("warm_linen").expect("warm_linen exists");
    store.set_theme_choice(ThemeChoice {
        family: warm,
        appearance: nsh_core::platform::Appearance::Light,
        ..ThemeChoice::default()
    });
    let light_canvas_default = store
        .effective_surface_mode(&ecclesiamail_core::ThreadId::new("thread-welcome"))
        == ecclesiamail_renderer::SurfaceMode::Light;

    view().child(text(format!(
        "idle={toast_idle},{undo_idle};light_default={light_canvas_default}"
    )))
}

#[test]
fn zero_idle_timers_and_light_theme_defaults_to_light_canvas() -> Result<(), String> {
    let root = nsh_core::element::Root::of::<ZeroIdleProbe>()
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
    let mut config = EngineConfig::new(root);
    config.viewport = size(px(800.0), px(600.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    let mut app = Headless::start(config).expect("headless starts");
    app.wait_for("idle=true,true;light_default=true")?;
    Ok(())
}

#[component]
fn MailtoLaunchHarness() -> impl IntoElement {
    let store = AppStore::new();
    provide_context(store);
    store.apply_launch_intent(LaunchIntent::ComposeMailto {
        to: vec!["ada@example.org".to_owned()],
        cc: vec!["grace@example.org".to_owned()],
        bcc: vec!["audit@example.org".to_owned()],
        subject: Some("Security Audit Follow-up".to_owned()),
        body: Some("Confirming all findings.".to_owned()),
    });
    workspace_shell(store)
}

#[test]
fn mailto_intent_prefills_composer_cc_bcc_and_recovery_key_reveals() -> Result<(), String> {
    let root = nsh_core::element::Root::of::<MailtoLaunchHarness>()
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
    let mut config = EngineConfig::new(root);
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    let mut app = Headless::start(config).expect("headless starts");

    // Composer automatically opened with `mailto:` fields including Cc/Bcc expanded!
    app.wait_for("New Message")?;
    assert_eq!(
        app.screen().input_text("id:composer-to-input")?,
        Some("ada@example.org")
    );
    assert_eq!(
        app.screen().input_text("id:composer-cc-input")?,
        Some("grace@example.org")
    );
    assert_eq!(
        app.screen().input_text("id:composer-bcc-input")?,
        Some("audit@example.org")
    );

    // Discard composer, open Settings -> Privacy and Shield -> Reveal Vault Recovery Key.
    app.press("Discard draft")?;
    app.wait_for_gone("New Message", Duration::from_secs(2))?;
    app.press("id:titlebar-settings-btn")?;
    app.wait_for("Settings")?;
    app.press("Privacy and Shield")?;
    app.wait_for("Recovery Key")?;
    app.press("id:recovery-key-reveal-btn")?;
    app.wait_for("text:/^EMRK-/")?;
    Ok(())
}

#[component]
fn AuditBatch1Probe() -> impl IntoElement {
    let store = AppStore::new();
    provide_context(store);

    // 1. Audit #5 & #35: Protected link clears draft_html and leaks zero plaintext; no schedule header.
    store.draft_to.set("recipient@example.org".to_owned());
    store.draft_subject.set("Launch Plans".to_owned());
    store
        .draft_body
        .set("TOP-SECRET-LAUNCH-CODE-9941".to_owned());
    store
        .draft_html
        .set("<p><strong>TOP-SECRET-LAUNCH-CODE-9941</strong></p>".to_owned());
    store
        .draft_send_later
        .set(Some(SharedString::from("Tomorrow (8:00 AM)")));
    let _pass = store
        .seal_draft_with_passphrase()
        .expect("seal protected draft");
    assert!(
        store.draft_html.get_untracked().is_empty(),
        "sealing must clear draft_html"
    );
    let sealed_draft = store.current_composed_draft();
    assert!(
        sealed_draft.body_html.is_none(),
        "sealed protected draft must not emit text/html"
    );
    assert!(
        !sealed_draft
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("X-EcclesiaMail-Schedule")),
        "scheduled messages must not leak private X-EcclesiaMail-Schedule header"
    );
    let linted = ecclesiamail_core::build_and_lint_rfc5322_with_inline(&sealed_draft, &[])
        .expect("lint sealed draft");
    assert!(
        !linted.raw_rfc5322.contains("TOP-SECRET-LAUNCH-CODE-9941"),
        "sealed RFC 5322 output must contain zero plaintext bytes"
    );
    assert!(
        linted
            .raw_rfc5322
            .contains("-----BEGIN ECCLESIAMAIL PROTECTED MESSAGE-----")
    );

    // 2. Audit #4: Quick inline reply must NEVER touch open composer draft_* signals or leak draft_html.
    let profile = ecclesiamail_app::mail_sync::AccountConnectionProfile::build(
        "alice@example.org",
        ecclesiamail_core::ProviderKind::Imap,
        None,
        "app-pass-1234",
        &ecclesiamail_app::mail_sync::ManualServerOverrides::default(),
    );
    store.add_account_with_profile("alice@example.org", "Alice", &profile);
    store.draft_to.set("ceo@secret-corp.example".to_owned());
    store.draft_subject.set("Board Memo".to_owned());
    store.draft_body.set("CONFIDENTIAL-BOARD-DRAFT".to_owned());
    store
        .draft_html
        .set("<p>CONFIDENTIAL-HTML-DRAFT</p>".to_owned());
    let welcome = ecclesiamail_core::ThreadId::new("thread-welcome");
    store.select_thread(welcome);
    store.send_inline_reply("Thanks, sounds great!");
    assert_eq!(
        store.draft_to.get_untracked(),
        "ceo@secret-corp.example",
        "quick reply must not overwrite composer draft_to"
    );
    assert_eq!(
        store.draft_body.get_untracked(),
        "CONFIDENTIAL-BOARD-DRAFT",
        "quick reply must not overwrite composer draft_body"
    );
    assert_eq!(
        store.draft_html.get_untracked(),
        "<p>CONFIDENTIAL-HTML-DRAFT</p>",
        "quick reply must not overwrite composer draft_html"
    );
    let queued = store.pending_outbox.get_untracked();
    assert_eq!(queued.len(), 1, "quick reply must enqueue one outbox item");
    let raw_reply = String::from_utf8_lossy(&queued[0].raw_rfc5322);
    assert!(raw_reply.contains("Thanks, sounds great!"));
    assert!(
        !raw_reply.contains("CONFIDENTIAL"),
        "quick reply wire bytes must never contain open composer draft text or HTML"
    );

    // 3. Single-click Light/Dark appearance toggle flips polarity immediately.
    let initial_dark = store.is_dark_mode();
    store.toggle_light_dark();
    let after_first = store.is_dark_mode();
    assert_ne!(
        initial_dark, after_first,
        "single click must immediately toggle Light/Dark mode"
    );
    store.toggle_light_dark();
    assert_eq!(
        initial_dark,
        store.is_dark_mode(),
        "second click must flip back immediately"
    );

    workspace_shell(store)
}

#[test]
fn audit_batch1_privacy_quick_reply_and_titlebar_theme_switcher() -> Result<(), String> {
    let root = nsh_core::element::Root::of::<AuditBatch1Probe>()
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
    let mut config = EngineConfig::new(root);
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    let mut app = Headless::start(config).expect("headless starts");

    // Wait for first frame so titlebar controls mount, then verify Light/Dark toggle presses cleanly.
    app.wait_for("EcclesiaMail")?;
    app.press("id:titlebar-appearance-btn")?;
    app.press("id:titlebar-appearance-btn")?;
    Ok(())
}
