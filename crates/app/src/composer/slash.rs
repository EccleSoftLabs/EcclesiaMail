//! Composer `/` slash commands (`/meet`, `/snippet`, `/poll`, `/cloud`) with live variable
//! expansion (`{{recipient}}`, `{{date}}`) and real encrypted [`ecclesiamail_store::BlobStore`]
//! staging for `/cloud` references (zero hardcoded placeholder URLs).

use chrono::Utc;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::ui::{ButtonVariant, ControlSize, UiIcon, ui_button};

/// Supported composer slash commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashCommand {
    /// Insert a zero-knowledge `/meet` Availability Booking Link.
    Meet,
    /// Expand a reusable snippet with `{{recipient}}` and `{{date}}` variables.
    Snippet,
    /// Insert a lightweight scheduling poll block.
    Poll,
    /// Seal current draft attachment / note into encrypted `BlobStore` and insert its hash ref.
    Cloud,
}

/// Expands a snippet template replacing `{{recipient}}` and `{{date}}` variables cleanly.
#[must_use]
pub fn expand_snippet_variables(template: &str, recipient: &str) -> String {
    let display_recipient = recipient
        .split(['@', ',', ';'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("there");
    let today = Utc::now().format("%Y-%m-%d").to_string();
    template
        .replace("{{recipient}}", display_recipient)
        .replace("{{date}}", &today)
}

/// Applies `cmd` to `store.draft_body`, replacing a trailing slash trigger if present.
pub fn apply_slash_command(store: AppStore, cmd: SlashCommand) {
    let recipient = store.draft_to.get_untracked();
    let insertion = match cmd {
        SlashCommand::Meet => {
            let link = store.generate_availability_booking_link();
            format!("Book a time that works for you: {link}")
        }
        SlashCommand::Snippet => expand_snippet_variables(
            "Hi {{recipient}}, following up on {{date}} with the requested review notes.",
            &recipient,
        ),
        SlashCommand::Poll => {
            "Quick time poll:\n- Option A: Tomorrow 10:00 UTC\n- Option B: Tomorrow 15:00 UTC\n- Option C: Thursday 14:00 UTC"
                .to_owned()
        }
        SlashCommand::Cloud => {
            let payload = store
                .draft_attachments
                .with_untracked(|atts| atts.first().map(|a| a.bytes.clone()))
                .unwrap_or_else(|| store.draft_body.get_untracked().into_bytes());
            match store.stage_encrypted_cloud_blob(&payload) {
                Some(hash) => format!(
                    "Protected file link prepared (ref: {} - connect a file relay in Settings to share)",
                    &hash.as_str()[..hash.as_str().len().min(16)]
                ),
                None => "Protected file link sharing is unavailable right now.".to_owned(),
            }
        }
    };

    store.draft_body.update(|body| {
        for trigger in ["/meet", "/snippet", "/poll", "/cloud", "/"] {
            if let Some(stripped) = body.strip_suffix(trigger) {
                *body = stripped.to_owned();
                break;
            }
        }
        if !body.is_empty() && !body.ends_with('\n') && !body.ends_with(' ') {
            body.push('\n');
        }
        body.push_str(&insertion);
    });
}

/// Renders the contextual `/` slash command popup strip inside the composer when `/` is typed or
/// when toggled from the composer toolbar.
pub fn slash_command_bar(store: AppStore, force_open: Signal<bool>) -> impl IntoElement {
    let visible = move || {
        force_open.get()
            || store.draft_body.with(|b| {
                let trimmed = b.trim_end();
                trimmed.ends_with('/')
                    || trimmed.ends_with("/meet")
                    || trimmed.ends_with("/snippet")
                    || trimmed.ends_with("/poll")
                    || trimmed.ends_with("/cloud")
            })
    };

    when(visible, move || {
        view()
            .test_id("slash-command-popup")
            .w_full()
            .min_w(px(0.0))
            .p_2()
            .gap_1p5()
            .rounded(px(8.0))
            .bg(move || theme().card)
            .border_1()
            .border_color(move || theme().border)
            .child(
                text(move || t!("composer.slash_title"))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().muted_foreground),
            )
            .child(
                view()
                    .w_full()
                    .min_w(px(0.0))
                    .flex_row()
                    .flex_wrap()
                    .gap_1p5()
                    .child(
                        ui_button(
                            move || SharedString::from(t!("composer.slash_snippet")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Sparkles),
                            move || {
                                apply_slash_command(store, SlashCommand::Snippet);
                                force_open.set(false);
                            },
                        )
                        .test_id("slash-cmd-snippet"),
                    )
                    .child(
                        ui_button(
                            move || SharedString::from(t!("composer.slash_meet")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Calendar),
                            move || {
                                apply_slash_command(store, SlashCommand::Meet);
                                force_open.set(false);
                            },
                        )
                        .test_id("slash-cmd-meet"),
                    )
                    .child(
                        ui_button(
                            move || SharedString::from(t!("composer.slash_poll")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Clock),
                            move || {
                                apply_slash_command(store, SlashCommand::Poll);
                                force_open.set(false);
                            },
                        )
                        .test_id("slash-cmd-poll"),
                    )
                    .child(
                        ui_button(
                            move || SharedString::from(t!("composer.slash_cloud")),
                            ButtonVariant::Secondary,
                            ControlSize::Md,
                            Some(UiIcon::Lock),
                            move || {
                                apply_slash_command(store, SlashCommand::Cloud);
                                force_open.set(false);
                            },
                        )
                        .test_id("slash-cmd-cloud"),
                    ),
            )
    })
}
