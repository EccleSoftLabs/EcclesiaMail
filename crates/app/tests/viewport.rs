//! Headless integration tests for the Pure-Rust Dual-Mode Email Viewport (Mode A `NativeGrid` <->
//! Mode B `EditorialReader`), `d`-key surface toggle, UTS #39 Punycode homograph warning banner,
//! Privacy Shield OHTTP blind image loading, anchored URL safety hover pill + phishing
//! confirmation interstitial, RFC 8058 One-Click Unsubscribe, and `Ctrl+U` Raw Source Inspector.

use std::time::Duration;

use nsh_core::geometry::{px, size};
use nsh_core::platform::{Languages, Locale};
use nsh_engine::EngineConfig;
use nsh_testing::Headless;

fn start_desktop() -> Headless {
    let mut config = EngineConfig::new(ecclesiamail_app::root());
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    Headless::start(config).expect("headless engine starts")
}

#[test]
fn mode_a_to_mode_b_editorial_and_ohttp_blind_image_load() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Verify stacked conversation view (3 messages) and Option A Inline Header Trust Dock.
    assert!(app.screen().shows("3 messages in conversation"));
    assert!(app.screen().id("id:privacy-shield-banner").is_ok());

    // Expanding Privacy details reveals SPF/DKIM/DMARC/BIMI verdicts, blocked tracker summary,
    // and plain-language explainer.
    app.press("id:privacy-shield-toggle-btn")?;
    app.wait_for("SPF: Pass")?;
    assert!(app.screen().shows("Blocked 2 trackers"));
    assert!(app.screen().shows("How this works"));

    // One-click private image load flips the unified Image dock icon to the loaded state.
    app.press("id:ohttp-load-images-btn")?;
    app.wait_for("Images loaded privately")?;
    assert!(app.screen().id("id:ohttp-images-loaded-btn").is_ok());

    // Switch to Mode B Editorial Reader (`680pt` `text_view`) with Newsreader font selector.
    app.press("Editorial Reader")?;
    app.wait_for("Newsreader")?;
    app.wait_for("Text size: 16pt")?;

    // Distinct font-size buttons adjust scale cleanly.
    app.press("id:editorial-font-increase-btn")?;
    app.wait_for("Text size: 18pt")?;
    app.press("id:editorial-font-decrease-btn")?;
    app.wait_for("Text size: 16pt")?;

    // Switch back to Mode A Structured View.
    app.press("Structured View")?;
    app.wait_for("SPF: Pass")?;

    // Inspect raw message source & authentication headers (`Ctrl+U` button).
    app.press("id:viewport-raw-source-btn")?;
    app.wait_for("Show original")?;
    app.wait_for("text:/Authentication-Results:/")?;
    app.press("Close")?;
    app.wait_for_gone("text:/Authentication-Results:/", Duration::from_secs(2))?;

    // Send an inline quick reply right from the reading pane.
    app.type_text("id:inline-reply-input", "Looks great, thank you!")?;
    app.press("id:inline-reply-send-btn")?;
    app.wait_for("4 messages in conversation")?;
    Ok(())
}

#[test]
fn surface_toggle_homograph_banner_url_pill_and_phishing_interstitial() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Toggle per-message surface between Dark canvas and Light canvas (`d` / dock icon).
    assert!(app.screen().id("id:surface-toggle-btn").is_ok());
    app.press("id:surface-toggle-btn")?;
    assert!(app.screen().id("id:surface-toggle-btn").is_ok());

    // Newsletter exposes RFC 8058 One-Click Unsubscribe dock icon.
    app.press("Designing calm long-form email typography at 680pt")?;
    assert!(app.screen().id("id:one-click-unsubscribe-btn").is_ok());

    // Select the lookalike Punycode alert thread and verify the icon-only lookalike dock alert
    // opens the full UTS #39 Homograph Warning details card.
    app.press("Action needed: verify lookalike domain alert")?;
    assert!(app.screen().id("id:homograph-warning-banner").is_ok());
    app.press("id:homograph-warning-banner")?;
    app.wait_for("Potential lookalike domain detected: xn--pypal-4ve.com")?;

    // Inspect the lookalike URL to populate the anchored URL safety hover pill.
    app.press("text:https://paypal.com/verify")?;
    app.wait_for("Lookalike domain warning")?;
    assert!(app.screen().shows("https://xn--pypal-4ve.com/verify"));

    // Pressing "Open link" on a lookalike domain MUST trigger the high-friction phishing modal!
    app.press("id:url-hover-open-btn")?;
    app.wait_for("Confirm opening suspicious link")?;
    Ok(())
}

#[test]
fn thread_style_switches_live_between_stacked_and_conversational() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Default style is classic Stacked view.
    assert!(app.screen().id("id:viewport-stacked-stream").is_ok());
    assert!(
        app.screen()
            .id("id:viewport-conversational-stream")
            .is_err()
    );

    // Switch live to Conversational in Settings -> Appearance -> Layout and density.
    app.press("id:titlebar-settings-btn")?;
    app.wait_for("Conversation style")?;
    app.press("id:settings-thread-style-select")?;
    app.wait_for("Conversational")?;
    app.press("Conversational")?;
    app.press_key("escape")?;
    app.wait_for_gone(
        "Pick a look. You can change it any time.",
        Duration::from_secs(2),
    )?;

    // Viewport immediately switches to Conversational bubbles (2-person sample omits group header).
    assert!(
        app.screen().id("id:viewport-conversational-stream").is_ok(),
        "expected conversational stream after switching in Settings"
    );
    assert!(
        app.screen().id("id:conv-latest-bubble-direct").is_ok(),
        "2-person thread should render direct bubble without group sender header"
    );

    // Switch back to Stacked live from Settings.
    app.press("id:titlebar-settings-btn")?;
    app.wait_for("Conversation style")?;
    app.press("id:settings-thread-style-select")?;
    app.wait_for("Stacked")?;
    app.press("Stacked")?;
    app.press_key("escape")?;
    app.wait_for_gone(
        "Pick a look. You can change it any time.",
        Duration::from_secs(2),
    )?;
    assert!(app.screen().id("id:viewport-stacked-stream").is_ok());
    Ok(())
}
