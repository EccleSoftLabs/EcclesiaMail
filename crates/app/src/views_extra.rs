//! Daily-driver workspace views and focused quick-action pickers:
//! - [`today_view`]: Calm Today view uniting schedule, messages waiting on reply, and snoozed mail.
//! - [`reading_list_view`]: Magazine-style newsletter Reading List opening in Editorial Reader.
//! - [`attachments_view`]: Searchable cross-mail Attachments browser.
//! - [`unsubscribe_view`]: Newsletter Subscriptions manager with one-click unsubscribe & routing.
//! - [`shortcuts_help_modal`]: `?` keyboard shortcut reference overlay.
//! - [`move_to_modal`]: `v` move-to-folder picker with inline folder creation.
//! - [`snooze_picker_modal`]: `h` snooze preset picker.

use chrono::Local;
use ecclesiamail_core::{MailboxRole, SenderDecision, StreamCategory, ThreadId};
use ecclesiamail_sync::ics::RsvpStatus;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::{AppStore, ReaderMode, WorkspaceSection};
use crate::triage::keymap::ALL_COMMANDS;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_avatar_tinted, ui_badge,
    ui_badge_reactive, ui_button, ui_card, ui_empty_state, ui_input, ui_kbd, ui_nav_row,
    ui_section_header, ui_separator, ui_tooltip,
};

fn sender_initials(name: &str, email: &str) -> SharedString {
    let source = if name.trim().is_empty() { email } else { name };
    let mut chars = source
        .split_whitespace()
        .filter_map(|w| w.chars().next())
        .take(2);
    let first = chars.next().unwrap_or('?');
    let second = chars.next();
    let out = match second {
        Some(b) => format!("{}{}", first.to_uppercase(), b.to_uppercase()),
        None => first.to_uppercase().to_string(),
    };
    SharedString::from(out)
}

fn open_thread_in_mail(store: AppStore, thread_id: ThreadId, editorial: bool) {
    batch(|| {
        store.active_custom_folder.set(None);
        store
            .active_mail_scope
            .set(crate::state::MailFilterScope::Mailbox);
        store.active_stream.set(StreamCategory::All);
        if editorial {
            store.reader_mode.set(ReaderMode::EditorialReader);
        }
        store.active_section.set(WorkspaceSection::Mail);
    });
    store.reload_threads();
    store.select_thread(thread_id);
    if store.window_width.get_untracked() < 900.0 {
        store.mobile_reader_open.set(true);
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Renders the calm **Today** view combining today's calendar schedule, messages waiting on your
/// reply, and snoozed conversations with one-click unsnooze.
pub fn today_view(store: AppStore) -> impl IntoElement {
    let waiting_rows = computed(move || {
        let _ = store.threads.get();
        let _ = store.snoozed_threads.get();
        store.needs_reply_thread_rows()
    });
    let snoozed_rows = computed(move || {
        let _ = store.threads.get();
        store.snoozed_thread_rows()
    });
    let todays_events = computed(move || {
        let today = Local::now().date_naive();
        store.calendar_events.with(|events| {
            events
                .iter()
                .filter(|ev| ev.start_utc.with_timezone(&Local).date_naive() == today)
                .cloned()
                .collect::<Vec<_>>()
        })
    });

    view()
        .test_id("today-view")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Sun, 18.0, move || theme().primary))
                                .child(
                                    text(move || t!("today.title"))
                                        .role(AccessibilityRole::Header)
                                        .text_lg()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().foreground),
                                ),
                        )
                        .child(
                            text(move || t!("today.subtitle"))
                                .text_sm()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(ui_button(
                    move || SharedString::from(t!("command.open_calendar")),
                    ButtonVariant::Outline,
                    ControlSize::Sm,
                    Some(UiIcon::Calendar),
                    move || store.active_section.set(WorkspaceSection::Calendar),
                )),
        )
        .child(ui_separator())
        .child(
            scroll().flex_1().min_h(px(0.0)).child(
                view()
                    .max_w(px(820.0))
                    .gap_6()
                    .child(
                        view()
                            .gap_2p5()
                            .child(ui_section_header(move || {
                                SharedString::from(t!("today.meetings"))
                            }))
                            .child(when(
                                move || todays_events.with(Vec::is_empty),
                                move || {
                                    ui_card().child(
                                        text(move || t!("today.no_meetings"))
                                            .text_sm()
                                            .text_color(move || theme().muted_foreground),
                                    )
                                },
                            ))
                            .child(each(
                                todays_events,
                                |ev| ev.uid.clone(),
                                move |ev, _| {
                                    let status = move || {
                                        ev.with(|e| {
                                            e.attendees
                                                .first()
                                                .map_or(RsvpStatus::NeedsAction, |a| a.status)
                                        })
                                    };
                                    ui_card().child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_3()
                                            .child(
                                                view()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .gap_0p5()
                                                    .child(
                                                        text(move || ev.get().summary)
                                                            .text_sm()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(move || {
                                                                theme().card_foreground
                                                            }),
                                                    )
                                                    .child(
                                                        text(move || {
                                                            let e = ev.get();
                                                            let loc =
                                                                e.location.unwrap_or_default();
                                                            let start_local =
                                                                e.start_utc.with_timezone(&Local);
                                                            let end_local =
                                                                e.end_utc.with_timezone(&Local);
                                                            if loc.is_empty() {
                                                                format!(
                                                                    "{} - {}",
                                                                    start_local.format(
                                                                        "%b %-d, %-I:%M %p"
                                                                    ),
                                                                    end_local.format("%-I:%M %p")
                                                                )
                                                            } else {
                                                                format!(
                                                                    "{} - {} ({loc})",
                                                                    start_local.format(
                                                                        "%b %-d, %-I:%M %p"
                                                                    ),
                                                                    end_local.format("%-I:%M %p")
                                                                )
                                                            }
                                                        })
                                                        .text_xs()
                                                        .tabular_nums()
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                    ),
                                            )
                                            .child(ui_badge_reactive(
                                                move || {
                                                    SharedString::from(t!(
                                                        "calendar.rsvp_status",
                                                        status = status().as_partstat()
                                                    ))
                                                },
                                                move || match status() {
                                                    RsvpStatus::Accepted => BadgeTone::Success,
                                                    RsvpStatus::Declined => BadgeTone::Danger,
                                                    RsvpStatus::Tentative => BadgeTone::Warning,
                                                    _ => BadgeTone::Neutral,
                                                },
                                                Some(UiIcon::Calendar),
                                            )),
                                    )
                                },
                            )),
                    )
                    .child(
                        view()
                            .gap_2p5()
                            .child(ui_section_header(move || {
                                SharedString::from(t!("today.needs_reply"))
                            }))
                            .child(
                                when(
                                    move || waiting_rows.with(Vec::is_empty),
                                    move || {
                                        ui_card().child(
                                            text(move || t!("triage.inbox_zero_calm"))
                                                .text_sm()
                                                .text_color(move || theme().muted_foreground),
                                        )
                                    },
                                )
                                .otherwise(move || {
                                    view().gap_2().child(each(
                                        waiting_rows,
                                        |r| r.thread_id.as_str().to_owned(),
                                        move |row, _| {
                                            let tid = row.get_untracked().thread_id;
                                            let seed = row.get_untracked().avatar_seed;
                                            let initials = sender_initials(
                                                row.get_untracked().sender_name.as_ref(),
                                                row.get_untracked().sender_email.as_ref(),
                                            );
                                            ui_card().child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_3()
                                                    .child(ui_avatar_tinted(
                                                        initials,
                                                        move || seed,
                                                        30.0,
                                                    ))
                                                    .child(
                                                        view()
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .gap_0p5()
                                                            .child(
                                                                view()
                                                                    .flex_row()
                                                                    .items_center()
                                                                    .justify_between()
                                                                    .gap_2()
                                                                    .child(
                                                                        text(move || {
                                                                            row.get().sender_name
                                                                        })
                                                                        .text_sm()
                                                                        .font_weight(
                                                                            FontWeight::SEMIBOLD,
                                                                        )
                                                                        .text_color(move || {
                                                                            theme().card_foreground
                                                                        }),
                                                                    )
                                                                    .child(
                                                                        text(move || {
                                                                            row.get()
                                                                                .timestamp_label
                                                                        })
                                                                        .text_xs()
                                                                        .tabular_nums()
                                                                        .text_color(move || {
                                                                            theme().muted_foreground
                                                                        }),
                                                                    ),
                                                            )
                                                            .child(
                                                                text(move || row.get().subject)
                                                                    .text_sm()
                                                                    .number_of_lines(1)
                                                                    .text_color(move || {
                                                                        theme().card_foreground
                                                                    }),
                                                            )
                                                            .child(
                                                                text(move || row.get().snippet)
                                                                    .text_xs()
                                                                    .number_of_lines(1)
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                            ),
                                                    )
                                                    .child(ui_button(
                                                        move || {
                                                            SharedString::from(t!("command.reply"))
                                                        },
                                                        ButtonVariant::Secondary,
                                                        ControlSize::Sm,
                                                        Some(UiIcon::MailOpen),
                                                        move || {
                                                            open_thread_in_mail(
                                                                store,
                                                                tid.clone(),
                                                                false,
                                                            );
                                                        },
                                                    )),
                                            )
                                        },
                                    ))
                                }),
                            ),
                    )
                    .child(
                        view()
                            .gap_2p5()
                            .child(ui_section_header(move || {
                                SharedString::from(t!("today.snoozed"))
                            }))
                            .child(
                                when(
                                    move || snoozed_rows.with(Vec::is_empty),
                                    move || {
                                        ui_card().child(
                                            text(move || t!("triage.empty_hint"))
                                                .text_sm()
                                                .text_color(move || theme().muted_foreground),
                                        )
                                    },
                                )
                                .otherwise(move || {
                                    view().gap_2().child(each(
                                        snoozed_rows,
                                        |r| r.thread_id.as_str().to_owned(),
                                        move |row, _| {
                                            let tid_open = row.get_untracked().thread_id;
                                            let tid_unsnooze = tid_open.clone();
                                            let unsnooze_id =
                                                format!("unsnooze-{}", tid_unsnooze.as_str());
                                            ui_card().child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        view()
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .gap_0p5()
                                                            .child(
                                                                text(move || row.get().subject)
                                                                    .text_sm()
                                                                    .font_weight(
                                                                        FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(move || {
                                                                        theme().card_foreground
                                                                    }),
                                                            )
                                                            .child(
                                                                text(move || row.get().sender_name)
                                                                    .text_xs()
                                                                    .text_color(move || {
                                                                        theme().muted_foreground
                                                                    }),
                                                            ),
                                                    )
                                                    .child(
                                                        view()
                                                            .flex_row()
                                                            .items_center()
                                                            .gap_2()
                                                            .child(ui_badge(
                                                                move || {
                                                                    row.get()
                                                                        .snooze_label
                                                                        .unwrap_or_else(|| {
                                                                            SharedString::from(t!(
                                                                                "triage.snooze"
                                                                            ))
                                                                        })
                                                                },
                                                                BadgeTone::Neutral,
                                                                Some(UiIcon::Clock),
                                                            ))
                                                            .child(ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "viewport.mode_native"
                                                                    ))
                                                                },
                                                                ButtonVariant::Ghost,
                                                                ControlSize::Sm,
                                                                Some(UiIcon::MailOpen),
                                                                move || {
                                                                    open_thread_in_mail(
                                                                        store,
                                                                        tid_open.clone(),
                                                                        false,
                                                                    );
                                                                },
                                                            ))
                                                            .child(
                                                                ui_button(
                                                                    move || {
                                                                        SharedString::from(t!(
                                                                            "nav.inbox"
                                                                        ))
                                                                    },
                                                                    ButtonVariant::Outline,
                                                                    ControlSize::Sm,
                                                                    Some(UiIcon::Undo),
                                                                    move || {
                                                                        store.unsnooze_thread(
                                                                            &tid_unsnooze,
                                                                        );
                                                                    },
                                                                )
                                                                .test_id(&unsnooze_id)
                                                                .tooltip(ui_tooltip(move || {
                                                                    SharedString::from(t!(
                                                                        "triage.unsnoozed_toast"
                                                                    ))
                                                                })),
                                                            ),
                                                    ),
                                            )
                                        },
                                    ))
                                }),
                            ),
                    ),
            ),
        )
}

/// Renders the serene magazine-style **Reading List** for newsletters, opening any selected issue
/// directly in [`ReaderMode::EditorialReader`].
pub fn reading_list_view(store: AppStore) -> impl IntoElement {
    let items = computed(move || {
        let _ = store.threads.get();
        store.reading_list_thread_rows()
    });

    view()
        .test_id("reading-list-view")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::BookOpen, 18.0, move || theme().primary))
                        .child(
                            text(move || t!("reading_list.title"))
                                .role(AccessibilityRole::Header)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        ),
                )
                .child(
                    text(move || t!("reading_list.subtitle"))
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(ui_separator())
        .child(
            when(
                move || items.with(Vec::is_empty),
                move || {
                    ui_empty_state(
                        UiIcon::BookOpen,
                        move || SharedString::from(t!("reading_list.title")),
                        move || SharedString::from(t!("reading_list.empty")),
                    )
                },
            )
            .otherwise(move || {
                scroll()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(view().max_w(px(720.0)).gap_3().child(each(
                        items,
                        |r| r.thread_id.as_str().to_owned(),
                        move |row, _| {
                            let tid = row.get_untracked().thread_id;
                            let seed = row.get_untracked().avatar_seed;
                            let initials = sender_initials(
                                row.get_untracked().sender_name.as_ref(),
                                row.get_untracked().sender_email.as_ref(),
                            );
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
                                                .child(ui_avatar_tinted(
                                                    initials,
                                                    move || seed,
                                                    26.0,
                                                ))
                                                .child(
                                                    text(move || row.get().sender_name)
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                ),
                                        )
                                        .child(
                                            text(move || row.get().timestamp_label)
                                                .text_xs()
                                                .tabular_nums()
                                                .text_color(move || theme().muted_foreground),
                                        ),
                                )
                                .child(
                                    text(move || row.get().subject)
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || row.get().snippet)
                                        .text_sm()
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(view().flex_row().justify_end().child(ui_button(
                                    move || SharedString::from(t!("viewport.mode_editorial")),
                                    ButtonVariant::Secondary,
                                    ControlSize::Sm,
                                    Some(UiIcon::BookOpen),
                                    move || open_thread_in_mail(store, tid.clone(), true),
                                )))
                        },
                    )))
            }),
        )
}

/// Renders the searchable cross-mail **Attachments** view indexing files across every conversation.
pub fn attachments_view(store: AppStore) -> impl IntoElement {
    let filter = signal(String::new());
    let filtered = computed(move || {
        let _ = store.threads.get();
        let needle = filter.get().trim().to_ascii_lowercase();
        store
            .all_workspace_attachments()
            .into_iter()
            .filter(|item| {
                needle.is_empty()
                    || item.filename.to_ascii_lowercase().contains(&needle)
                    || item.mime_type.to_ascii_lowercase().contains(&needle)
                    || item.subject.to_ascii_lowercase().contains(&needle)
                    || item.sender_name.to_ascii_lowercase().contains(&needle)
            })
            .collect::<Vec<_>>()
    });

    view()
        .test_id("attachments-view")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_3()
                .child(
                    view()
                        .gap_1()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Paperclip, 18.0, move || theme().primary))
                                .child(
                                    text(move || t!("attachments.title"))
                                        .role(AccessibilityRole::Header)
                                        .text_lg()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().foreground),
                                ),
                        )
                        .child(
                            text(move || t!("attachments.subtitle"))
                                .text_sm()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(
                    ui_input(
                        filter,
                        move || SharedString::from(t!("attachments.search_placeholder")),
                        ControlSize::Sm,
                    )
                    .w(px(260.0))
                    .test_id("attachments-search-input"),
                ),
        )
        .child(ui_separator())
        .child(
            when(
                move || filtered.with(Vec::is_empty),
                move || {
                    ui_empty_state(
                        UiIcon::Paperclip,
                        move || SharedString::from(t!("attachments.title")),
                        move || SharedString::from(t!("attachments.empty")),
                    )
                },
            )
            .otherwise(move || {
                scroll()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(view().max_w(px(820.0)).gap_2p5().child(each(
                        filtered,
                        |a| format!("{}:{}", a.thread_id.as_str(), a.filename.as_ref()),
                        move |item, _| {
                            let tid = item.get_untracked().thread_id;
                            ui_card().child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        view()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex_row()
                                            .items_center()
                                            .gap_3()
                                            .child(icon(UiIcon::FileText, 18.0, move || {
                                                theme().primary
                                            }))
                                            .child(
                                                view()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .gap_0p5()
                                                    .child(
                                                        text(move || item.get().filename)
                                                            .text_sm()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(move || {
                                                                theme().card_foreground
                                                            }),
                                                    )
                                                    .child(
                                                        text(move || {
                                                            let a = item.get();
                                                            format!(
                                                                "{} - {}",
                                                                a.sender_name, a.subject
                                                            )
                                                        })
                                                        .text_xs()
                                                        .number_of_lines(1)
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .child(ui_badge(
                                                move || item.get().mime_type,
                                                BadgeTone::Neutral,
                                                None,
                                            ))
                                            .child(
                                                text(move || format_bytes(item.get().size_bytes))
                                                    .text_xs()
                                                    .tabular_nums()
                                                    .text_color(move || theme().muted_foreground),
                                            )
                                            .child(ui_button(
                                                move || SharedString::from(t!("nav.inbox")),
                                                ButtonVariant::Outline,
                                                ControlSize::Sm,
                                                Some(UiIcon::MailOpen),
                                                move || {
                                                    open_thread_in_mail(store, tid.clone(), false);
                                                },
                                            )),
                                    ),
                            )
                        },
                    )))
            }),
        )
}

/// Renders the **Subscriptions** (Unsubscribe) manager listing detected newsletters with one-click
/// RFC 8058 unsubscribe and Reading List routing.
pub fn unsubscribe_view(store: AppStore) -> impl IntoElement {
    let subs = computed(move || {
        let _ = store.threads.get();
        store.newsletter_subscriptions()
    });

    view()
        .test_id("unsubscribe-view")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .gap_1()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::MailOpen, 18.0, move || theme().primary))
                        .child(
                            text(move || t!("unsubscribe.title"))
                                .role(AccessibilityRole::Header)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        ),
                )
                .child(
                    text(move || t!("unsubscribe.subtitle"))
                        .text_sm()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(ui_separator())
        .child(
            when(
                move || subs.with(Vec::is_empty),
                move || {
                    ui_empty_state(
                        UiIcon::MailOpen,
                        move || SharedString::from(t!("unsubscribe.title")),
                        move || SharedString::from(t!("unsubscribe.empty")),
                    )
                },
            )
            .otherwise(move || {
                scroll()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(view().max_w(px(820.0)).gap_3().child(each(
                        subs,
                        |s| s.sender_email.to_string(),
                        move |sub, _| {
                            let snap = sub.get_untracked();
                            let email_feed = snap.sender_email.to_string();
                            let unsub_target = snap
                                .unsubscribe_target
                                .unwrap_or_else(|| snap.sender_email.to_string());
                            ui_card()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_3()
                                        .child(
                                            view()
                                                .flex_1()
                                                .min_w(px(0.0))
                                                .gap_0p5()
                                                .child(
                                                    text(move || sub.get().sender_name)
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .text_color(move || {
                                                            theme().card_foreground
                                                        }),
                                                )
                                                .child(
                                                    text(move || sub.get().sender_email)
                                                        .text_xs()
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                )
                                                .child(
                                                    text(move || sub.get().subject)
                                                        .text_xs()
                                                        .number_of_lines(1)
                                                        .text_color(move || {
                                                            theme().muted_foreground
                                                        }),
                                                ),
                                        ),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!(
                                                    "shield.unsubscribe_one_click"
                                                ))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Sm,
                                            Some(UiIcon::Close),
                                            move || {
                                                store.trigger_one_click_unsubscribe(&unsub_target);
                                            },
                                        ))
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!(
                                                    "unsubscribe.move_reading_list"
                                                ))
                                            },
                                            ButtonVariant::Secondary,
                                            ControlSize::Sm,
                                            Some(UiIcon::BookOpen),
                                            move || {
                                                store.decide_sender_gate(
                                                    &email_feed,
                                                    SenderDecision::Feed,
                                                );
                                            },
                                        )),
                                )
                        },
                    )))
            }),
        )
}

/// Renders the `?` Keyboard Shortcuts reference overlay grouped by Triage, View, Workspace, and
/// Preferences, reflecting live user shortcut overrides.
pub fn shortcuts_help_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.shortcuts_help_open.set(false);
    let groups: [&'static str; 4] = [
        "palette.group_triage",
        "palette.group_view",
        "palette.group_workspace",
        "palette.group_preferences",
    ];

    dismissible_dialog(
        t!("shortcuts.title"),
        DialogPlacement::Centered { top: px(48.0) },
        close,
        dialog_card(
            view()
                .test_id("shortcuts-help-modal")
                .w(px(600.0))
                .max_h(px(540.0))
                .min_h(px(0.0))
                .child(dialog_close_button(close))
                .child(dialog_header(
                    view()
                        .gap_0p5()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::HelpCircle, 17.0, move || theme().primary))
                                .child(
                                    text(move || t!("shortcuts.title"))
                                        .role(AccessibilityRole::Header)
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().popover_foreground),
                                ),
                        )
                        .child(
                            text(move || t!("shortcuts.subtitle"))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        ),
                ))
                .child(ui_separator())
                .child(
                    dialog_body().flex_1().min_h(px(0.0)).child(
                        scroll()
                            .flex_1()
                            .min_h(px(0.0))
                            .child(view().gap_4().children(groups.iter().map(|&group_key| {
                                let cmds: Vec<_> = ALL_COMMANDS
                                    .iter()
                                    .copied()
                                    .filter(|c| c.group_key() == group_key)
                                    .collect();
                                view()
                                    .gap_1p5()
                                    .child(ui_section_header(move || {
                                        SharedString::from(t!(group_key))
                                    }))
                                    .children(cmds.into_iter().map(|cmd| {
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .gap_3()
                                            .py_1()
                                            .child(
                                                text(move || t!(cmd.label_key()))
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .text_sm()
                                                    .text_color(move || theme().popover_foreground),
                                            )
                                            .child(when(
                                                move || !cmd.display_shortcut(store).is_empty(),
                                                move || {
                                                    ui_kbd(move || {
                                                        SharedString::from(
                                                            cmd.display_shortcut(store),
                                                        )
                                                    })
                                                },
                                            ))
                                    }))
                            }))),
                    ),
                ),
        ),
    )
}

/// Renders the `v` Move-to-Folder picker modal offering standard mailboxes, custom folders, and
/// inline folder creation.
pub fn move_to_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.move_to_open.set(false);
    let new_folder = signal(String::new());

    let standard_targets: [(MailboxRole, UiIcon, &'static str); 4] = [
        (MailboxRole::Inbox, UiIcon::Inbox, "nav.inbox"),
        (MailboxRole::Archive, UiIcon::Archive, "nav.archive"),
        (MailboxRole::Spam, UiIcon::AlertOctagon, "nav.spam"),
        (MailboxRole::Trash, UiIcon::Trash, "nav.trash"),
    ];

    dismissible_dialog(
        t!("triage.move_to_title"),
        DialogPlacement::Centered { top: px(72.0) },
        close,
        dialog_card(
            view()
                .test_id("move-to-modal")
                .w(px(420.0))
                .max_h(px(480.0))
                .min_h(px(0.0))
                .child(dialog_close_button(close))
                .child(dialog_header(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::Folder, 16.0, move || theme().primary))
                        .child(
                            text(move || t!("triage.move_to_title"))
                                .role(AccessibilityRole::Header)
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().popover_foreground),
                        ),
                ))
                .child(ui_separator())
                .child(
                    dialog_body()
                        .flex_1()
                        .min_h(px(0.0))
                        .gap_2p5()
                        .child(
                            scroll().flex_1().min_h(px(0.0)).child(
                                view()
                                    .gap_2()
                                    .children(standard_targets.iter().map(
                                        |&(role, ic, label_key)| {
                                            ui_nav_row(
                                                ic,
                                                move || SharedString::from(t!(label_key)),
                                                || false,
                                                || None,
                                                move || {
                                                    if role == MailboxRole::Spam {
                                                        store.report_spam_selected();
                                                    } else {
                                                        store.move_selected_thread(role);
                                                    }
                                                    close();
                                                },
                                            )
                                        },
                                    ))
                                    .child(ui_separator())
                                    .child(ui_section_header(move || {
                                        SharedString::from(t!("nav.folders"))
                                    }))
                                    .child(each(
                                        store.custom_folders,
                                        |name| name.clone(),
                                        move |folder_sig, _| {
                                            ui_nav_row(
                                                UiIcon::Folder,
                                                move || SharedString::from(folder_sig.get()),
                                                || false,
                                                || None,
                                                move || {
                                                    let target = folder_sig.get_untracked();
                                                    store.move_selected_to_custom_folder(&target);
                                                },
                                            )
                                        },
                                    )),
                            ),
                        )
                        .child(ui_separator())
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(
                                    ui_input(
                                        new_folder,
                                        move || SharedString::from(t!("nav.new_folder")),
                                        ControlSize::Sm,
                                    )
                                    .flex_1()
                                    .test_id("move-to-new-folder-input"),
                                )
                                .child(
                                    ui_button(
                                        move || SharedString::from(t!("nav.folders")),
                                        ButtonVariant::Primary,
                                        ControlSize::Sm,
                                        Some(UiIcon::FolderPlus),
                                        move || {
                                            let name = new_folder.get_untracked();
                                            if !name.trim().is_empty() {
                                                store.move_selected_to_custom_folder(&name);
                                                new_folder.set(String::new());
                                            }
                                        },
                                    )
                                    .test_id("move-to-create-btn"),
                                ),
                        ),
                ),
        ),
    )
}

/// Renders the `h` Snooze preset picker modal offering four scheduling presets plus a custom
/// date/time picker (`YYYY-MM-DD HH:MM`) with automatic wakeup and Undo support.
pub fn snooze_picker_modal(store: AppStore) -> impl IntoElement {
    let close = move || store.snooze_picker_open.set(false);
    let custom_dt_input = signal(String::new());
    let custom_error = signal(false);
    let presets: [(&'static str, &'static str); 4] = [
        ("triage.snooze_later_today", "snooze-preset-today"),
        ("triage.snooze_tomorrow", "snooze-preset-tomorrow"),
        ("triage.snooze_next_week", "snooze-preset-next-week"),
        ("triage.snooze_no_reply", "snooze-preset-no-reply"),
    ];

    dismissible_dialog(
        t!("triage.snooze"),
        DialogPlacement::Centered { top: px(72.0) },
        close,
        dialog_card(
            view()
                .test_id("snooze-picker-modal")
                .w(px(420.0))
                .child(dialog_close_button(close))
                .child(dialog_header(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::Clock, 16.0, move || theme().primary))
                        .child(
                            text(move || t!("triage.snooze"))
                                .role(AccessibilityRole::Header)
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().popover_foreground),
                        ),
                ))
                .child(ui_separator())
                .child(
                    dialog_body()
                        .gap_1p5()
                        .children(presets.iter().map(|&(label_key, tid)| {
                            ui_nav_row(
                                UiIcon::Clock,
                                move || SharedString::from(t!(label_key)),
                                || false,
                                || None,
                                move || {
                                    let label = t!(label_key);
                                    store.snooze_selected_thread(&label);
                                },
                            )
                            .test_id(tid)
                        }))
                        .child(ui_separator())
                        .child(
                            view()
                                .gap_1p5()
                                .child(
                                    text(move || t!("triage.snooze_custom_label"))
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
                                            ui_input(
                                                custom_dt_input,
                                                move || {
                                                    SharedString::from(t!(
                                                        "triage.snooze_custom_placeholder"
                                                    ))
                                                },
                                                ControlSize::Sm,
                                            )
                                            .flex_1()
                                            .test_id("snooze-custom-datetime-input"),
                                        )
                                        .child(
                                            ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "triage.snooze_custom_apply"
                                                    ))
                                                },
                                                ButtonVariant::Primary,
                                                ControlSize::Sm,
                                                Some(UiIcon::Clock),
                                                move || {
                                                    let raw = custom_dt_input.get_untracked();
                                                    if let Some(ts) = crate::state::parse_custom_snooze_datetime_ms(&raw) {
                                                        custom_error.set(false);
                                                        store.snooze_selected_thread_until(
                                                            raw.trim(),
                                                            Some(ts),
                                                        );
                                                    } else {
                                                        custom_error.set(true);
                                                    }
                                                },
                                            )
                                            .test_id("snooze-custom-apply-btn"),
                                        ),
                                )
                                .child(when(custom_error, move || {
                                    text(move || t!("triage.snooze_custom_invalid"))
                                        .text_xs()
                                        .text_color(move || theme().destructive)
                                })),
                        ),
                ),
        ),
    )
}
