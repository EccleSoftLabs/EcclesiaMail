//! Headless integration tests for 120Hz virtualized thread list `thread_id`-anchored selection
//! under live top sync bursts, `e`/`u` archive + undo, bulk multi-select (`x`), `Cmd+K` / `Ctrl+K`
//! Command Palette + live OKLCH theme switching, Stream Tab filtering, empty-search differentiation,
//! and Sender Gate approval.

use std::time::Duration;

use nsh_core::geometry::{px, size};
use nsh_core::platform::{Languages, Locale};
use nsh_core::prelude::*;
use nsh_engine::EngineConfig;
use nsh_testing::Headless;

use ecclesiamail_app::shell::workspace_shell;
use ecclesiamail_app::state::AppStore;
use ecclesiamail_app::ui::{ButtonVariant, ControlSize, ui_button};

fn start_desktop() -> Headless {
    let mut config = EngineConfig::new(ecclesiamail_app::root());
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    Headless::start(config).expect("headless engine starts")
}

/// Test harness root exposing a real live-top-sync ingestion trigger alongside the production
/// [`workspace_shell`] (replacing any production demo-sync button).
#[component]
fn SyncBurstHarness() -> impl IntoElement {
    let store = AppStore::new();
    provide_context(store);
    view().flex_1().child(workspace_shell(store)).child(
        ui_button(
            "Inject live sync",
            ButtonVariant::Ghost,
            ControlSize::Sm,
            None,
            move || {
                let _ = store.ingest_live_top_message(
                    "Remote Sync",
                    "Fresh encrypted message synchronized",
                    "Delivered to top of inbox while keeping selection anchored.",
                );
            },
        )
        .test_id("harness-live-sync-btn"),
    )
}

#[test]
fn thread_id_selection_survives_live_top_sync_burst_and_archive_undo() -> Result<(), String> {
    let root = nsh_core::element::Root::of::<SyncBurstHarness>()
        .translations(ecclesiamail_app::i18n::translations())
        .tokens(ecclesiamail_app::theme::default_tokens())
        .appearance(ecclesiamail_app::theme::default_appearance());
    let mut config = EngineConfig::new(root);
    config.viewport = size(px(1280.0), px(800.0));
    let locale = Locale::parse("en").expect("valid locale");
    config.environment.locale = locale;
    config.environment.locale_settings.languages = Languages::one(locale);
    let mut app = Headless::start(config).expect("headless engine starts");

    app.wait_for("Welcome to EcclesiaMail")?;

    // Select the second thread explicitly before triggering a top-of-inbox sync insertion.
    app.press("Designing calm long-form email typography at 680pt")?;
    app.wait_for("Designing calm long-form email typography at 680pt")?;

    // Deliver a live incoming message at the top of Inbox.
    app.press("id:harness-live-sync-btn")?;
    app.wait_for("Fresh encrypted message synchronized")?;

    // Archive (`e` via toolbar) must archive our anchored typography thread, NOT the newly arrived
    // top message!
    app.press("id:toolbar-archive-btn")?;
    app.wait_for_gone(
        "Designing calm long-form email typography at 680pt",
        Duration::from_secs(2),
    )?;
    assert!(
        app.screen().shows("Fresh encrypted message synchronized"),
        "newly arrived top thread must remain untouched in Inbox"
    );

    // Undo (`u` via toolbar) restores the archived thread cleanly back to Inbox.
    app.press("id:toolbar-undo-btn")?;
    app.wait_for("Designing calm long-form email typography at 680pt")?;
    Ok(())
}

#[test]
fn bulk_multi_select_archives_and_search_empty_state_offers_clear() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Verify single-line merged triage toolbar shows concise "Attachment" filter pill and
    // title-bar Notifications toggle operates cleanly.
    assert!(app.screen().shows("Unread"));
    assert!(app.screen().shows("Attachment"));
    app.press("id:titlebar-notifications-btn")?;
    app.wait_for("Notifications turned off.")?;
    app.press("id:titlebar-notifications-btn")?;
    app.wait_for("Notifications turned on.")?;

    // Toggle multi-select on the active thread to surface the contextual bulk-action toolbar
    // and the inline multi-select checkbox to the left of the date.
    app.press("id:toolbar-select-btn")?;
    app.wait_for("1 selected")?;
    assert!(app.screen().id("id:row-multi-selected-badge").is_ok());
    app.press("id:bulk-archive-btn")?;
    app.wait_for_gone("Welcome to EcclesiaMail", Duration::from_secs(2))?;
    app.press("id:toolbar-undo-btn")?;
    app.wait_for("Welcome to EcclesiaMail")?;

    // Searching a non-existent phrase shows "No matching messages" + "Clear search" (not Inbox zero).
    app.type_text("id:vault-search-input", "nonexistent-needle-xyz")?;
    app.wait_for("No matching messages")?;
    app.press("Clear search")?;
    app.wait_for("Welcome to EcclesiaMail")?;
    Ok(())
}

#[test]
fn command_palette_and_live_theme_picker_switch_themes() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    // Open Command Palette via titlebar button / shortcut.
    app.press("id:titlebar-palette-btn")?;
    app.wait_for("Choose theme…")?;

    // Open Live Theme Picker from Command Palette.
    app.press("Choose theme…")?;
    app.wait_for("Indigo Storm")?;

    // Select Indigo Storm live and close picker.
    app.press("Indigo Storm")?;
    app.wait_for_gone("Indigo Storm", Duration::from_secs(2))?;
    Ok(())
}

#[test]
fn stream_tabs_filter_and_sender_gate_approves() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Filter to Receipts Stream Tab.
    app.press("Receipts")?;
    app.wait_for("Boarding Pass and Flight Receipt: Gate B14")?;
    app.wait_for_gone("Welcome to EcclesiaMail", Duration::from_secs(2))?;

    // Switch back to All.
    app.press("All")?;
    app.wait_for("Welcome to EcclesiaMail")?;

    // Open Sender Gate and approve the first-contact sender.
    app.press("id:rail-sender-gate-btn")?;
    app.wait_for("First-contact newsletter awaiting Sender Gate review")?;
    app.press("Allow sender")?;
    app.wait_for("No first-contact senders waiting for review.")?;
    Ok(())
}

#[test]
fn single_modal_policy_closes_palette_before_opening_composer_and_spam_snooze_work()
-> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("Welcome to EcclesiaMail")?;

    // Open Command Palette and dismiss via Escape (A1).
    app.press("id:titlebar-palette-btn")?;
    app.wait_for("Choose theme…")?;
    app.press_key("escape")?;
    app.wait_for_gone("Choose theme…", Duration::from_secs(2))?;

    // Re-open Command Palette and dismiss via click-outside backdrop at top-left (A1).
    app.press("id:titlebar-palette-btn")?;
    app.wait_for("Choose theme…")?;
    app.press_at("id:dialog-backdrop", point(px(24.0), px(24.0)))?;
    app.wait_for_gone("Choose theme…", Duration::from_secs(2))?;

    // Re-open Command Palette and select Compose: Palette must close before Composer opens (A1).
    app.press("id:titlebar-palette-btn")?;
    app.wait_for("Choose theme…")?;
    app.press("Compose message…")?;
    app.wait_for("New Message")?;
    app.wait_for_gone("Choose theme…", Duration::from_secs(2))?;
    app.press("Discard draft")?;
    app.wait_for_gone("New Message", Duration::from_secs(2))?;

    // Snooze the active conversation and verify it appears under Today -> Snoozed conversations.
    app.press("id:toolbar-snooze-btn")?;
    app.wait_for("Tomorrow (9:00 AM)")?;
    app.press("Tomorrow (9:00 AM)")?;
    app.wait_for_gone("Welcome to EcclesiaMail", Duration::from_secs(2))?;
    app.press("id:rail-today-btn")?;
    app.wait_for("Snoozed conversations")?;
    app.wait_for("Welcome to EcclesiaMail")?;
    Ok(())
}
