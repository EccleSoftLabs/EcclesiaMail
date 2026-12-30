//! `Cmd+K` / `Ctrl+K` Command Palette and Live OKLCH Theme Picker.
//!
//! Centered `72px` below the window top, `560px` wide, max `384px` row viewport, with recently
//! invoked commands surfaced first, grouped commands (`Triage`, `Preferences`, `View`,
//! `Workspace`), quick mailbox/folder jumps, searchable conversation and sender entries, platform-
//! aware shortcut hints (`Cmd`/`Ctrl`), live theme preview behind the dialog, and miniature three-
//! pane theme previews.

use std::collections::BTreeSet;

use ecclesiamail_core::{MailboxRole, ThreadId};
use nsh_base::{Command, CommandApi, CommandEntry, CommandItem, command, theme};
use nsh_core::element::next_frame;
use nsh_core::prelude::*;

use crate::state::{AppStore, WorkspaceSection};
use crate::theme::{Contrast, FAMILIES, ThemeChoice, ThemeFamily, apply_choice, find_family};
use crate::triage::keymap::{ALL_COMMANDS, CommandAction, execute_command};
use crate::ui::{list_dialog_lazy, style_command, ui_theme_family_preview};

/// Quick mailbox jump targets surfaced inside the Command Palette.
const MAILBOX_JUMPS: [(&str, &str, &str); 6] = [
    ("mailbox:inbox", "nav.inbox", "inbox mail"),
    ("mailbox:sent", "nav.sent", "sent outbox"),
    ("mailbox:drafts", "nav.drafts", "drafts compose"),
    ("mailbox:archive", "nav.archive", "archive all"),
    ("mailbox:spam", "nav.spam", "spam junk"),
    ("mailbox:trash", "nav.trash", "trash bin deleted"),
];

/// Renders the `Cmd+K` / `Ctrl+K` Command Palette when `store.palette_open` is `true`.
pub fn command_palette_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.palette_open.set(false);
    list_dialog_lazy(t!("command.palette"), close, move || {
        let list_handle = component_ref::<Command>();
        spawn(async move {
            next_frame().await;
            if let Some(api) = list_handle.api::<CommandApi>() {
                api.focus();
            }
        });

        let items = move || {
            let _lang = store.language.get();
            let recent_ids = store.recent_commands.get();
            let folders = store.custom_folders.get();
            let threads = store.threads.get();
            let contacts = store.list_vault_contacts();

            let mut out = Vec::with_capacity(
                ALL_COMMANDS.len()
                    + MAILBOX_JUMPS.len()
                    + folders.len()
                    + contacts.len().min(30)
                    + threads.len().min(40),
            );
            let mut emitted_cmds = BTreeSet::new();

            // Recently used commands first under localized "Recent" without duplicating them below.
            let recent_group = SharedString::from(t!("palette.group_recent"));
            for recent_id in &recent_ids {
                if let Some(cmd) = CommandAction::from_id(recent_id.as_ref())
                    && emitted_cmds.insert(cmd.id())
                {
                    let shortcut = cmd.display_shortcut(store);
                    out.push(
                        CommandItem::new(cmd.id(), t!(cmd.label_key()))
                            .keywords([SharedString::from(cmd.id()), SharedString::from(shortcut)])
                            .group(recent_group.clone()),
                    );
                }
            }

            // All remaining product commands grouped cleanly by section.
            for &cmd in &ALL_COMMANDS {
                if !emitted_cmds.insert(cmd.id()) {
                    continue;
                }
                let shortcut = cmd.display_shortcut(store);
                out.push(
                    CommandItem::new(cmd.id(), t!(cmd.label_key()))
                        .keywords([SharedString::from(cmd.id()), SharedString::from(shortcut)])
                        .group(t!(cmd.group_key())),
                );
            }

            // Quick Mailbox and custom folder jump targets.
            let folder_group = SharedString::from(t!("nav.folders"));
            for &(id, key, extra_kw) in &MAILBOX_JUMPS {
                out.push(
                    CommandItem::new(id, t!(key))
                        .keywords([SharedString::from(id), SharedString::from(extra_kw)])
                        .group(folder_group.clone()),
                );
            }
            for folder in &folders {
                let id = format!("folder:{folder}");
                out.push(
                    CommandItem::new(id, folder.clone())
                        .keywords([
                            SharedString::from("folder"),
                            SharedString::from(folder.clone()),
                        ])
                        .group(folder_group.clone()),
                );
            }

            // Searchable contacts jumping straight to their Contact Dossier.
            let contacts_group = SharedString::from(t!("nav.contacts"));
            for (email, name) in contacts.iter().take(30) {
                let id = format!("contact:{email}");
                let label = if name.trim().is_empty() {
                    email.clone()
                } else {
                    name.clone()
                };
                out.push(
                    CommandItem::new(id, label)
                        .keywords([SharedString::from(email.clone())])
                        .group(contacts_group.clone()),
                );
            }

            // Searchable conversations and senders (bounded for instant palette filtering).
            let threads_group = SharedString::from(t!("dossier.recent_subjects"));
            for row in threads.iter().take(40) {
                let id = format!("thread:{}", row.thread_id.as_str());
                out.push(
                    CommandItem::new(id, row.subject.clone())
                        .keywords([
                            row.sender_name.clone(),
                            row.sender_email.clone(),
                            row.snippet.clone(),
                        ])
                        .group(threads_group.clone()),
                );
            }

            out
        };

        style_command(
            command()
                .component_ref(&list_handle)
                .test_id("command-palette")
                .items(items)
                .placeholder(t!("command.palette_placeholder"))
                .accessibility_label(t!("command.palette"))
                .auto_focus(true)
                .on_cancel(close)
                .on_select(move |id: &SharedString| {
                    close();
                    let raw = id.as_ref();
                    if let Some(cmd) = CommandAction::from_id(raw) {
                        execute_command(store, cmd);
                    } else if let Some(mb_key) = raw.strip_prefix("mailbox:") {
                        let role = match mb_key {
                            "sent" => MailboxRole::Sent,
                            "drafts" => MailboxRole::Drafts,
                            "archive" => MailboxRole::Archive,
                            "spam" => MailboxRole::Spam,
                            "trash" => MailboxRole::Trash,
                            _ => MailboxRole::Inbox,
                        };
                        batch(|| {
                            store.active_custom_folder.set(None);
                            store
                                .active_mail_scope
                                .set(crate::state::MailFilterScope::Mailbox);
                            store.active_section.set(WorkspaceSection::Mail);
                            store.active_mailbox.set(role);
                            if store.window_width.get_untracked() < 900.0 {
                                store.mobile_reader_open.set(false);
                            }
                        });
                    } else if let Some(folder_name) = raw.strip_prefix("folder:") {
                        let shared = SharedString::from(folder_name.to_owned());
                        batch(|| {
                            store.active_section.set(WorkspaceSection::Mail);
                            store.active_custom_folder.set(Some(shared.clone()));
                            store
                                .active_mail_scope
                                .set(crate::state::MailFilterScope::CustomFolder(shared));
                            if store.window_width.get_untracked() < 900.0 {
                                store.mobile_reader_open.set(false);
                            }
                        });
                    } else if let Some(contact_email) = raw.strip_prefix("contact:") {
                        let needle = contact_email.to_ascii_lowercase();
                        let matching_tid = store.threads.with_untracked(|rows| {
                            rows.iter()
                                .find(|r| r.sender_email.to_ascii_lowercase() == needle)
                                .map(|r| r.thread_id.clone())
                        });
                        if let Some(tid) = matching_tid {
                            store.select_thread(tid);
                            store.active_section.set(WorkspaceSection::Mail);
                            store.dossier_open.set(true);
                        } else {
                            store.active_section.set(WorkspaceSection::Contacts);
                        }
                    } else if let Some(tid_str) = raw.strip_prefix("thread:") {
                        let tid = ThreadId::new(tid_str.to_owned());
                        store.active_section.set(WorkspaceSection::Mail);
                        store.select_thread(tid);
                        if store.window_width.get_untracked() < 900.0 {
                            store.mobile_reader_open.set(true);
                        }
                    }
                })
                .render_item(move |entry: &CommandEntry| {
                    let trailing: SharedString = if let Some(cmd) =
                        CommandAction::from_id(entry.id.as_ref())
                    {
                        SharedString::from(cmd.display_shortcut(store))
                    } else if entry.id.starts_with("thread:") || entry.id.starts_with("contact:") {
                        entry.keywords.first().cloned().unwrap_or_default()
                    } else if entry.id.starts_with("mailbox:") || entry.id.starts_with("folder:") {
                        SharedString::from(t!("nav.folders"))
                    } else {
                        SharedString::default()
                    };
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            text(entry.label.clone())
                                .flex_1()
                                .min_w(px(0.0))
                                .number_of_lines(1)
                                .text_sm(),
                        )
                        .child(
                            text(trailing)
                                .number_of_lines(1)
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                }),
        )
    })
}

/// Renders the live OKLCH 16-Theme Picker with instant WYSIWYG preview on row highlight and
/// automatic revert on Escape or outside press.
pub fn theme_picker_modal(store: AppStore) -> impl IntoElement {
    let revert = move || {
        apply_choice(store.theme_choice.get_untracked());
        store.theme_picker_open.set(false);
    };
    list_dialog_lazy(t!("command.choose_theme"), revert, move || {
        let list_handle = component_ref::<Command>();
        let placed = signal(false);
        spawn(async move {
            next_frame().await;
            if let Some(api) = list_handle.api::<CommandApi>() {
                let current_id = store.theme_choice.get_untracked().family.id;
                api.highlight(current_id.to_owned());
                api.focus();
            }
            placed.set(true);
        });

        let preview = move |id: &Option<SharedString>| {
            if !placed.get_untracked() {
                return;
            }
            let now = store.theme_choice.get_untracked();
            let shown = id
                .as_deref()
                .and_then(find_family)
                .map(|family| ThemeChoice {
                    family,
                    appearance: family.preferred_appearance.unwrap_or(now.appearance),
                    ..now
                })
                .unwrap_or(now);
            apply_choice(shown);
        };

        let choose = move |id: &SharedString| {
            let now = store.theme_choice.get_untracked();
            if let Some(family) = find_family(id.as_ref()) {
                let next = ThemeChoice {
                    family,
                    appearance: family.preferred_appearance.unwrap_or(now.appearance),
                    ..now
                };
                store.set_theme_choice(next);
            }
            store.theme_picker_open.set(false);
        };

        style_command(
            command()
                .component_ref(&list_handle)
                .test_id("theme-picker")
                .items(move || {
                    let current_id = store.theme_choice.get().family.id;
                    FAMILIES
                        .iter()
                        .map(|family| {
                            CommandItem::new(family.id, t!(family.name_key))
                                .keywords([family.id])
                                .checked(family.id == current_id)
                        })
                        .collect::<Vec<_>>()
                })
                .placeholder(t!("settings.theme_hint"))
                .accessibility_label(t!("command.choose_theme"))
                .auto_focus(true)
                .on_highlight_change(preview)
                .on_select(choose)
                .on_cancel(revert)
                .render_item(move |entry: &CommandEntry| {
                    let family_opt = find_family(entry.id.as_ref());
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_3()
                        .children(family_opt.map(|f| {
                            theme_swatch_reactive(f, move || store.theme_choice.get().contrast)
                        }))
                        .child(text(entry.label.clone()).flex_1().min_w(px(0.0)).text_sm())
                        .child(
                            view()
                                .w(px(6.0))
                                .h(px(6.0))
                                .rounded_full()
                                .bg(move || theme().primary)
                                .opacity(if entry.checked { 1.0 } else { 0.0 }),
                        )
                }),
        )
    })
}

/// Miniature three-pane preview swatch that reacts automatically when contrast changes.
pub fn theme_swatch_reactive(
    family: &'static ThemeFamily,
    contrast: impl Fn() -> Contrast + Copy + 'static,
) -> impl IntoElement {
    ui_theme_family_preview(family, contrast)
}
