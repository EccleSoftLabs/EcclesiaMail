//! Headless integration tests for the Native Composer (`/snippet` expansion, pre-flight RFC 5322
//! missing-attachment warning, Undo-Send recall), Standalone Settings Window navigation across
//! tabs, Onboarding discovery, Calendar `.ics` RSVP + `/meet`, Contact Dossier, Team Notes, and
//! Visual Rules Builder.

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
fn composer_snippet_expansion_linter_warning_and_undo_send_recall() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    // Open composer from titlebar.
    app.press("id:titlebar-compose-btn")?;
    app.wait_for("New Message")?;

    // Type recipient & body mentioning an attachment to trigger Pre-Flight RFC 5322 Linter warning.
    app.type_text("id:composer-to-input", "ada@example.org")?;
    app.wait_for("Send as a protected link")?;
    app.type_text("id:composer-subject-input", "Quarterly review")?;
    app.type_text("id:composer-body-input", "Please find attached the report.")?;
    app.wait_for("Body mentions an attachment, but none is attached.")?;

    // Open `/` slash commands and expand `/snippet` with `{{recipient}}` variable substitution.
    app.press("id:composer-slash-toggle")?;
    app.wait_for("Slash commands")?;
    app.press("id:slash-cmd-snippet")?;
    let body_text = app
        .screen()
        .input_text("id:composer-body-input")?
        .unwrap_or_default();
    assert!(
        body_text.contains("Hi ada, following up"),
        "expected /snippet recipient expansion, got: {body_text}"
    );

    // Send with 10s Undo-Send window, then recall cleanly back into composer.
    app.press("id:composer-send-btn")?;
    app.wait_for("Recall (u)")?;
    app.press("id:undo-send-recall-btn")?;
    app.wait_for("New Message")?;
    Ok(())
}

#[test]
fn settings_tabs_packs_portability_and_intelligence_work() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    app.press("id:titlebar-settings-btn")?;
    app.wait_for("Pick a look. You can change it any time.")?;
    assert!(app.screen().shows("Look and style"));
    assert!(app.screen().shows("Visual style"));
    assert!(app.screen().shows("Corner radius"));
    assert!(app.screen().shows("Control density"));
    assert!(app.screen().shows("Menu surface"));
    assert!(app.screen().shows("Application icon"));
    assert!(app.screen().shows("Carrier Dove"));
    assert!(app.screen().shows("Barn Swallow"));
    assert!(app.screen().shows("Active"));
    app.press("id:app-icon-tile-02")?;
    assert!(app.screen().shows("Active"));
    app.press("id:app-icon-tile-01")?;
    assert!(app.screen().shows("Interface icons"));
    assert!(app.screen().shows("Colored icons"));
    assert!(app.screen().shows("App and sidebar icon size"));
    assert!(app.screen().shows("Overall font size"));
    assert!(app.screen().shows("Scrollbar width"));
    assert!(app.screen().shows("Kubai Line"));
    assert!(app.screen().shows("Kubai Duotone"));
    assert!(app.screen().shows("Kubai Layered"));
    app.press("id:ui-icon-pack-tile-kubai_line")?;
    app.press("id:ui-icon-pack-tile-kubai_duotone")?;
    app.press("id:ui-icon-pack-tile-kubai_layered")?;
    app.press("id:ui-icon-pack-tile-classic")?;
    assert!(app.screen().shows("Layout and density"));
    assert!(app.screen().shows("Conversation style"));
    assert!(app.screen().shows("Sidebar mode"));
    assert!(app.screen().shows("Accounts section placement"));
    assert!(app.screen().id("id:settings-preview-lines-select").is_ok());
    assert!(
        app.screen()
            .id("id:settings-fetch-sender-icons-switch")
            .is_ok()
    );
    assert!(app.screen().id("id:settings-reading-width-select").is_ok());
    app.press("id:settings-reading-width-select")?;
    app.wait_for("Custom width (px)")?;
    app.press("Custom width (px)")?;
    app.wait_for("Custom reading width")?;
    assert!(
        app.screen()
            .id("id:settings-reading-width-custom-input")
            .is_ok()
    );
    app.press("id:settings-reading-width-select")?;
    app.wait_for("Standard (Sender / 680 px)")?;
    app.press("Standard (Sender / 680 px)")?;

    // Notifications tab exposes desktop notifications, quiet hours, and subtle sound/haptic cues.
    app.press("Notifications")?;
    app.wait_for("Desktop notifications")?;
    assert!(app.screen().shows("Subtle sound and haptic cues"));

    // Accounts tab exposes Email sync mode (Auto / Manual) and Local disk storage retention controls.
    app.press("id:settings-tab-accounts")?;
    app.wait_for("Email sync & local disk storage")?;
    assert!(app.screen().id("id:sync-storage-settings-card").is_ok());
    assert!(app.screen().id("id:settings-sync-mode-select").is_ok());
    assert!(app.screen().id("id:settings-retention-mode-select").is_ok());
    app.press("id:settings-sync-mode-select")?;
    app.wait_for("Manual sync only")?;
    app.press("Manual sync only")?;
    app.wait_for("Manual sync mode enabled. Click Check mail whenever you want to sync.")?;
    app.press("id:settings-retention-mode-select")?;
    app.wait_for("Custom period (days)")?;
    app.press("Custom period (days)")?;
    app.wait_for("Custom storage period")?;
    assert!(app.screen().id("id:settings-retention-days-input").is_ok());
    assert!(app.screen().id("id:settings-retention-clean-btn").is_ok());

    // Advanced tab exposes live sidebar spacing and theme.json token controls.
    app.press("Advanced")?;
    app.wait_for("Advanced theme tokens")?;
    assert!(app.screen().shows("Sidebar spacing and geometry"));
    assert!(app.screen().shows("Surface and card spacing (theme.json)"));
    assert!(
        app.screen()
            .shows("Elevation, borders, and strokes (theme.json)")
    );
    assert!(app.screen().shows("Host conventions (theme.json)"));
    assert!(app.screen().id("id:adv-sidebar-width").is_ok());
    assert!(app.screen().id("id:adv-sidebar-item-gap").is_ok());
    app.press("id:settings-advanced-copy-json-btn")?;
    app.wait_for("Copied theme.json to clipboard")?;
    app.press("id:settings-advanced-reset-btn")?;

    // Add-ons tab reports friendly message while PACKS_VERIFYING_KEY is None.
    app.press("Add-ons")?;
    app.wait_for("Add-ons aren't available in this version yet.")?;

    // Import and Export tab runs real lossless .mbox export via ecclesiamail_cli.
    app.press("Import and Export")?;
    app.press("Export mail to .mbox")?;
    app.wait_for("text:/^Exported [0-9]+ messages cleanly\\.$/")?;

    // Smart Features tab defaults strictly to offline.
    app.press("Smart Features")?;
    app.wait_for("text:/Offline/")?;

    // Updates tab exposes in-app updater controls and channel preferences.
    app.press("Updates")?;
    app.wait_for("Check for updates automatically")?;
    assert!(app.screen().shows("Check for updates"));
    app.press("id:settings-open-about-btn")?;

    // Dedicated About page renders hero overview, links, runtime details, and legal dialogs.
    app.wait_for("Support, diagnostics, and legal")?;
    assert!(app.screen().shows("GitHub Repository"));
    assert!(app.screen().shows("Native Shell & Design Stack"));
    assert!(app.screen().shows("Build and runtime"));
    app.press("id:about-whats-new-btn")?;
    app.wait_for("Built-in NSH in-app updater backed by GitHub Releases")?;
    app.press("Close")?;
    app.press("id:about-notices-btn")?;
    app.wait_for("Third-Party Notices")?;
    app.press("Close")?;
    Ok(())
}

#[test]
fn lazy_calendar_dossier_team_notes_and_rules_views_operate() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    // Calendar Agenda + one-click .ics RSVP + /meet Availability Booking Link.
    app.press("id:rail-calendar-btn")?;
    app.wait_for("EcclesiaMail Q1 Security and Design Review")?;
    app.press("id:rsvp-accept-btn")?;
    app.wait_for("RSVP: ACCEPTED")?;
    app.press("id:calendar-generate-meet-btn")?;
    app.wait_for("Availability Booking Links (/meet)")?;

    // Contact Dossier view.
    app.press("id:rail-contacts-btn")?;
    app.wait_for("Contact Dossier")?;
    app.wait_for("Shared attachments")?;

    // Team Notes & Live Shared Drafting with "Internal Only - Never Sent" indicator.
    app.press("id:rail-team-notes-btn")?;
    app.wait_for("Internal Only - Never Sent")?;
    app.type_text("id:team-note-input", "Private review checklist for team")?;
    app.press("id:add-team-note-btn")?;
    app.wait_for("Private review checklist for team")?;

    // Rules view.
    app.press("id:rail-rules-btn")?;
    app.wait_for("Automatic local filters applied in priority order.")?;
    app.type_text("id:rule-name-input", "Invoices")?;
    app.type_text("id:rule-match-input", "billing.example.org")?;
    app.press("id:rule-add-btn")?;
    app.wait_for("Invoices")?;

    // New daily-driver views: Reading List, Attachments, Subscriptions, and Shortcuts Help.
    app.press("id:rail-reading-list-btn")?;
    app.wait_for("Newsletters and long-form reading, away from your main inbox.")?;
    app.press("id:rail-attachments-btn")?;
    app.wait_for("Every file across your mail, searchable by name.")?;
    app.press("id:rail-unsubscribe-btn")?;
    app.wait_for(
        "Review newsletters in one place and unsubscribe or move them to your Reading List.",
    )?;

    // Onboarding 3-step discovery wizard (Proton plain-language verification button).
    app.press("id:rail-add-account-btn")?;
    app.wait_for("Welcome to EcclesiaMail")?;
    app.type_text("id:onboarding-email-input", "alice@proton.me")?;
    app.press("Auto-discover settings")?;
    app.wait_for("Verify it's you on Proton's website")?;
    app.press("Close")?;
    app.wait_for_gone(
        "Verify it's you on Proton's website",
        Duration::from_secs(2),
    )?;
    Ok(())
}

#[test]
fn sidebar_toggle_cycles_expanded_compact_icon_rail_and_hidden() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    // Initial state: full expanded navigation rail with text labels.
    assert!(app.screen().id("id:navigation-rail").is_ok());
    assert!(app.screen().id("id:navigation-rail-compact").is_err());
    assert!(app.screen().shows("Reading List"));

    // Click 1: Expanded -> Compact (icon-only rail, no sidebar text labels).
    app.press("id:titlebar-sidebar-btn")?;
    assert!(
        app.screen().id("id:navigation-rail-compact").is_ok(),
        "first click should show compact icon-only rail"
    );
    assert!(app.screen().id("id:navigation-rail").is_err());
    assert!(!app.screen().shows("Reading List"));

    // Clicking an icon in the compact icon rail switches sections immediately.
    app.press("id:compact-rail-calendar-btn")?;
    app.wait_for("EcclesiaMail Q1 Security and Design Review")?;

    // Click 2: Compact -> Hidden (sidebar completely hidden).
    app.press("id:titlebar-sidebar-btn")?;
    assert!(app.screen().id("id:navigation-rail-compact").is_err());
    assert!(app.screen().id("id:navigation-rail").is_err());

    // Click 3: Hidden -> Expanded (full sidebar restored).
    app.press("id:titlebar-sidebar-btn")?;
    assert!(app.screen().id("id:navigation-rail").is_ok());
    assert!(app.screen().id("id:navigation-rail-compact").is_err());
    assert!(app.screen().shows("Reading List"));
    Ok(())
}

#[test]
fn customizable_sidebar_less_more_folders_labels_and_aliases_work() -> Result<(), String> {
    let mut app = start_desktop();
    app.wait_for("EcclesiaMail")?;

    // Primary and More/Less items render cleanly by default.
    assert!(app.screen().shows("Scheduled"));
    assert!(app.screen().shows("Snoozed"));
    assert!(app.screen().shows("Starred"));
    assert!(app.screen().shows("All mail"));
    assert!(app.screen().shows("No folders yet"));
    assert!(app.screen().shows("No labels yet"));
    assert!(app.screen().shows("No aliases yet"));

    // Toggle Less -> More collapses secondary items, and toggling back restores them.
    app.press("id:rail-less-toggle-btn")?;
    assert!(!app.screen().shows("All mail"));
    app.press("id:rail-less-toggle-btn")?;
    assert!(app.screen().shows("All mail"));

    // Create a custom folder and cycle folder sorting.
    app.press("id:rail-new-folder-btn")?;
    app.type_text("id:rail-new-folder-input", "Finance")?;
    app.press("id:rail-new-folder-confirm-btn")?;
    app.wait_for("Finance")?;
    app.press("id:rail-folders-sort-btn")?;
    app.wait_for("Sort folders: A to Z")?;

    // Create a custom colored label.
    app.press("id:rail-new-label-btn")?;
    app.type_text("id:rail-new-label-input", "Urgent")?;
    app.press("id:rail-new-label-confirm-btn")?;
    app.wait_for("Urgent")?;

    // Create a custom email alias.
    app.press("id:rail-new-alias-btn")?;
    app.type_text("id:rail-new-alias-input", "receipts@ecclesiamail.local")?;
    app.press("id:rail-new-alias-confirm-btn")?;
    app.wait_for("receipts@ecclesiamail.local")?;
    Ok(())
}
