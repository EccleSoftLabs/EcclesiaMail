//! Rapid Triage controls: Stream Tabs (*All*, *VIP*, *Needs Reply*, *Newsletters*, *Receipts*,
//! *Team*) with smooth fading overflow + quick menu, live encrypted search + filter chips + recent
//! searches, contextual multi-select bulk action bar, compact triage toolbar (with Snooze, Move
//! to, Spam/Not spam, and singular/plural counts), and the first-contact **Sender Gate** view.

pub mod keymap;
pub mod palette;
pub mod thread_list;

use std::time::Duration;

use ecclesiamail_core::{
    FocusedTab, GmailCategory, InboxViewMode, MailboxRole, SenderDecision, StreamCategory,
};
use nsh_base::theme;
use nsh_core::prelude::*;
use nsh_core::{FadingEdge, ScrollbarSetting};
use nsh_ui::{
    Size as NshSize,
    theme::{semantic::RADIUS_MD, theme as nsh_ui_theme},
};

use crate::find_in_message::DestructivePurgeTarget;
use crate::state::{AppStore, MailFilterScope, OutboxStatus, ReadingPaneLayout, WorkspaceSection};
use crate::triage::keymap::{CommandAction, execute_command};
use crate::triage::thread_list::thread_list_view;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_badge, ui_badge_reactive,
    ui_button, ui_button_icon_sized, ui_card, ui_empty_state, ui_icon_button, ui_icon_button_sized,
    ui_input, ui_menu, ui_menu_item, ui_menu_separator, ui_separator, ui_tab, ui_tabs, ui_tooltip,
};

/// Renders the persistent Outbox list when `MailboxRole::Outbox` or `MailFilterScope::Scheduled`
/// is selected, exposing live delivery status (`Sending in Xs`, `Scheduled`, `Waiting to send`,
/// `Failed`) and explicit Send Now / Edit Draft / Cancel Send actions so queued mail is always
/// visible and recoverable.
fn outbox_list_view(store: AppStore, scheduled_only: bool) -> impl IntoElement {
    let visible_items = computed(move || {
        store.pending_outbox.with(|list| {
            if scheduled_only {
                list.iter()
                    .filter(|it| matches!(it.status, OutboxStatus::Scheduled))
                    .cloned()
                    .collect()
            } else {
                list.clone()
            }
        })
    });
    view()
        .test_id(if scheduled_only {
            "scheduled-list"
        } else {
            "outbox-list"
        })
        .flex_1()
        .min_h(px(0.0))
        .child(when(
            move || visible_items.with(Vec::is_empty),
            move || {
                ui_empty_state(
                    if scheduled_only {
                        UiIcon::Clock
                    } else {
                        UiIcon::Send
                    },
                    move || {
                        SharedString::from(if scheduled_only {
                            t!("outbox.scheduled_empty_title")
                        } else {
                            t!("outbox.empty_title")
                        })
                    },
                    move || {
                        SharedString::from(if scheduled_only {
                            t!("outbox.scheduled_empty_desc")
                        } else {
                            t!("outbox.empty_desc")
                        })
                    },
                )
            },
        ))
        .child(when(
            move || !visible_items.with(Vec::is_empty),
            move || {
                scroll()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(view().p_3().gap_2p5().child(each(
                        visible_items,
                        |item| item.mutation_id.as_str().to_owned(),
                        move |item, _| {
                            let mid_send = item.get_untracked().mutation_id;
                            let mid_edit = mid_send.clone();
                            let mid_cancel = mid_send.clone();
                            ui_card()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            text(move || {
                                                let s = item.get().subject;
                                                if s.trim().is_empty() {
                                                    SharedString::from("(No Subject)")
                                                } else {
                                                    s
                                                }
                                            })
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .number_of_lines(1)
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(move || theme().card_foreground),
                                        )
                                        .child(ui_badge_reactive(
                                            move || {
                                                let it = item.get();
                                                SharedString::from(match it.status {
                                                    OutboxStatus::WaitingUndo => t!(
                                                        "outbox.status_countdown",
                                                        seconds = it.remaining_secs.to_string()
                                                    ),
                                                    OutboxStatus::WaitingToSend => {
                                                        t!("outbox.status_waiting")
                                                    }
                                                    OutboxStatus::Sending => {
                                                        t!("outbox.status_sending")
                                                    }
                                                    OutboxStatus::Scheduled => t!(
                                                        "outbox.status_scheduled",
                                                        when = it
                                                            .scheduled_label
                                                            .as_deref()
                                                            .unwrap_or("")
                                                    ),
                                                    OutboxStatus::Failed(ref err) => t!(
                                                        "outbox.status_failed",
                                                        reason = err.as_ref()
                                                    ),
                                                })
                                            },
                                            move || match item.get().status {
                                                OutboxStatus::Failed(_) => BadgeTone::Danger,
                                                OutboxStatus::Sending => BadgeTone::Primary,
                                                OutboxStatus::Scheduled => BadgeTone::Neutral,
                                                OutboxStatus::WaitingUndo
                                                | OutboxStatus::WaitingToSend => BadgeTone::Warning,
                                            },
                                            Some(UiIcon::Clock),
                                        )),
                                )
                                .child(
                                    text(move || item.get().to)
                                        .number_of_lines(1)
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("outbox.send_now")),
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            Some(UiIcon::Send),
                                            move || store.send_outbox_item_now(&mid_send),
                                        ))
                                        .child(ui_button(
                                            move || SharedString::from(t!("outbox.edit_draft")),
                                            ButtonVariant::Secondary,
                                            ControlSize::Md,
                                            Some(UiIcon::Compose),
                                            move || store.recall_outbox_item(&mid_edit),
                                        ))
                                        .child(ui_button(
                                            move || SharedString::from(t!("outbox.discard")),
                                            ButtonVariant::Ghost,
                                            ControlSize::Md,
                                            Some(UiIcon::Trash),
                                            move || store.discard_outbox_item(&mid_cancel),
                                        )),
                                )
                        },
                    )))
            },
        ))
}

/// Ordered Stream Tabs displayed across the thread-list header.
const STREAMS: [(StreamCategory, &str); 6] = [
    (StreamCategory::All, "stream.all"),
    (StreamCategory::Vip, "stream.vip"),
    (StreamCategory::NeedsReply, "stream.needs_reply"),
    (StreamCategory::Newsletters, "stream.newsletters"),
    (StreamCategory::Receipts, "stream.receipts"),
    (StreamCategory::Team, "stream.team"),
];

/// Keystroke debounce interval for desktop vault search queries before re-querying SQLite/Tantivy.
const SEARCH_DEBOUNCE_MS: u64 = 120;

/// Renders the middle triage pane containing the encrypted search box, Stream Tabs strip with
/// overflow menu, merged compact filter + count + action toolbar row, conditional recent-search
/// chips and contextual bulk action bar, and 120Hz virtualized thread list.
pub fn triage_column(store: AppStore, search_ref: ComponentRef<nsh_ui::Input>) -> impl IntoElement {
    let debounced_query = signal(store.search_query.get_untracked());
    let debounce_gen = stored(0u64);
    let debounce_initial_mount = stored(true);
    effect(move || {
        let query = store.search_query.get();
        let generation = debounce_gen.with(|g| {
            *g = g.wrapping_add(1);
            *g
        });
        if debounce_initial_mount.with(|first| {
            let was = *first;
            *first = false;
            was
        }) {
            return;
        }
        // Clear search immediately (0 ms) and bypass debouncing in ephemeral headless tests
        // (`data_dir().is_none()`) so deterministic UI assertions observe instant results.
        if query.trim().is_empty() || data_dir().is_none() {
            debounced_query.set(query);
            return;
        }
        spawn(async move {
            timer(Duration::from_millis(SEARCH_DEBOUNCE_MS)).await;
            if debounce_gen.with(|g| *g == generation) {
                debounced_query.set(query);
            }
        });
    });

    let initial_mount = stored(true);
    effect(move || {
        let _ = debounced_query.get();
        let _ = store.active_stream.get();
        let _ = store.active_mailbox.get();
        let _ = store.active_account_id.get();
        let _ = store.search_filter_unread.get();
        let _ = store.search_filter_has_attachment.get();
        let _ = store.active_custom_folder.get();
        let _ = store.active_mail_scope.get();
        let _ = store.thread_labels.get();
        let _ = store.inbox_view_mode.get();
        let _ = store.active_focused_tab.get();
        let _ = store.active_gmail_category.get();
        if initial_mount.with(|first| {
            let was = *first;
            *first = false;
            was
        }) {
            return;
        }
        store.reload_threads();
    });

    let is_side_by_side = computed(move || {
        store.window_width.get() >= 900.0
            && store.reading_pane_layout.get() == ReadingPaneLayout::Right
    });
    let is_bottom_split = computed(move || {
        store.window_width.get() >= 900.0
            && store.reading_pane_layout.get() == ReadingPaneLayout::Bottom
    });

    view()
        .test_id("triage-column")
        .min_w(px(0.0))
        .min_h(px(0.0))
        .h_full()
        .w(move || -> Length {
            if is_side_by_side.get() {
                px(store.list_pane_width.get().clamp(260.0, 520.0)).into()
            } else {
                relative(1.0).into()
            }
        })
        .style_when(is_side_by_side, |s| {
            s.flex_shrink(0.0)
                .min_w(px(260.0))
                .max_w(px(520.0))
                .border_e(px(1.0))
                .border_e_color(move || theme().border)
        })
        .style_when(move || !is_side_by_side.get(), |s| s.flex_1().w_full())
        .style_when(is_bottom_split, |s| {
            s.border_b_1().border_color(move || theme().border)
        })
        .bg(move || theme().background)
        .child(
            view()
                .px_3()
                .py_2()
                .gap_1p5()
                .min_w(px(0.0))
                .child(search_bar_row(store, search_ref))
                .child(stream_tabs_bar(store))
                .child(triage_toolbar_row(store))
                .child(when(
                    move || {
                        store.search_query.with(String::is_empty)
                            && !store.recent_searches.with(Vec::is_empty)
                    },
                    move || recent_searches_strip(store),
                ))
                .child(when(
                    move || store.compiled_nl_query.with(Option::is_some),
                    move || {
                        ui_badge(
                            move || {
                                let q = store.compiled_nl_query.get().unwrap_or_default();
                                SharedString::from(t!("triage.nl_compiled", query = q.as_ref()))
                            },
                            BadgeTone::Encrypted,
                            Some(UiIcon::Sparkles),
                        )
                    },
                ))
                .child(when(
                    move || !store.multi_selected.with(|s| s.is_empty()),
                    move || bulk_selection_bar(store),
                )),
        )
        .child(ui_separator())
        .child(dynamic(move || {
            let scope = store.active_mail_scope.get();
            if scope == MailFilterScope::Scheduled {
                outbox_list_view(store, true).into_element()
            } else if scope == MailFilterScope::Mailbox
                && store.active_mailbox.get() == MailboxRole::Outbox
            {
                outbox_list_view(store, false).into_element()
            } else {
                thread_list_view(store).into_element()
            }
        }))
        .child(when(
            move || {
                store.has_connected_external_account()
                    && store.active_mail_scope.get() != MailFilterScope::Scheduled
                    && store.active_mailbox.get() != MailboxRole::Outbox
            },
            move || {
                view()
                    .w_full()
                    .px_3()
                    .py_1p5()
                    .items_center()
                    .justify_center()
                    .border_t_1()
                    .border_color(move || theme().border.opacity(0.6))
                    .child(
                        ui_button(
                            move || SharedString::from(t!("triage.load_older_messages")),
                            ButtonVariant::Ghost,
                            ControlSize::Sm,
                            Some(UiIcon::Refresh),
                            move || store.load_older_messages(),
                        )
                        .test_id("load-older-messages-btn"),
                    )
            },
        ))
        .child(when(
            move || !store.tip_dismissed.get(),
            move || {
                view()
                    .test_id("coach-tip-bar")
                    .w_full()
                    .px_3()
                    .py_1p5()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .bg(move || theme().muted.opacity(0.45))
                    .border_t_1()
                    .border_color(move || theme().border)
                    .child(
                        text(move || t!("triage.coach_tip"))
                            .flex_1()
                            .min_w(px(0.0))
                            .number_of_lines(1)
                            .text_xs()
                            .text_color(move || theme().muted_foreground),
                    )
                    .child(
                        ui_icon_button_sized(
                            UiIcon::Close,
                            25.0,
                            move || Some(SharedString::from(t!("triage.dismiss_tip"))),
                            ControlSize::Md,
                            || false,
                            move || store.dismiss_coach_tip(),
                        )
                        .test_id("dismiss-coach-tip-btn"),
                    )
            },
        ))
}

fn search_bar_row(store: AppStore, search_ref: ComponentRef<nsh_ui::Input>) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .gap_2()
        .min_w(px(0.0))
        .child(
            ui_input(
                store.search_query,
                move || SharedString::from(t!("triage.search_placeholder")),
                ControlSize::Md,
            )
            .test_id("vault-search-input")
            .component_ref(&search_ref)
            .on_submit(move |submitted: &String| {
                store.record_recent_search(submitted);
            })
            .flex_1()
            .min_w(px(0.0)),
        )
        .child(when(
            move || !store.search_query.with(String::is_empty),
            move || {
                ui_icon_button(
                    UiIcon::Close,
                    move || Some(SharedString::from(t!("triage.clear_search"))),
                    ControlSize::Sm,
                    || false,
                    move || {
                        let prev = store.search_query.get_untracked();
                        if prev.trim().len() >= 2 {
                            store.record_recent_search(&prev);
                        }
                        store.search_query.set(String::new());
                    },
                )
                .test_id("clear-search-btn")
            },
        ))
        .child(ui_icon_button_sized(
            UiIcon::Command,
            22.0,
            move || Some(SharedString::from(t!("command.palette"))),
            ControlSize::Md,
            move || store.palette_open.get(),
            move || store.open_palette(),
        ))
}

fn recent_searches_strip(store: AppStore) -> impl IntoElement {
    view()
        .w_full()
        .max_w(relative(1.0))
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap_1()
        .min_w(px(0.0))
        .child(each(
            store.recent_searches,
            |q| q.to_string(),
            move |q_sig, _| {
                ui_button(
                    move || q_sig.get(),
                    ButtonVariant::Ghost,
                    ControlSize::Sm,
                    Some(UiIcon::Clock),
                    move || {
                        store.search_query.set(q_sig.get_untracked().to_string());
                    },
                )
            },
        ))
}

fn stream_tabs_bar(store: AppStore) -> impl IntoElement {
    let t_ui = nsh_ui_theme();
    let more_trigger = view()
        .test_id("more-streams-btn")
        .w(px(32.0))
        .h(px(32.0))
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .rounded(move || t_ui.length(RADIUS_MD))
        .border_curve(BorderCurve::Continuous)
        .label(move || SharedString::from(t!("triage.more_streams")))
        .hover(|s| s.bg(move || theme().accent.opacity(0.75)))
        .active(|s| s.bg(move || theme().accent))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .tooltip(ui_tooltip(move || {
            SharedString::from(t!("triage.inbox_mode_tooltip"))
        }))
        .child(icon(UiIcon::MoreHorizontal, 22.0, move || {
            theme().foreground
        }));

    view()
        .flex_row()
        .items_center()
        .gap_1()
        .min_w(px(0.0))
        .child(
            scroll()
                .horizontal()
                .scrollbar(ScrollbarSetting::Hidden)
                .flex_1()
                .min_w(px(0.0))
                .fading_edge_length(move || FadingEdge::both(px(18.0)))
                .child(dynamic(move || match store.inbox_view_mode.get() {
                    InboxViewMode::Streams => ui_tabs()
                        .children(STREAMS.iter().map(|&(stream, key)| {
                            ui_tab(
                                move || SharedString::from(t!(key)),
                                move || store.active_stream.get() == stream,
                                move || store.active_stream.set(stream),
                            )
                            .px_2p5()
                        }))
                        .into_element(),
                    InboxViewMode::OutlookFocused => ui_tabs()
                        .children(FocusedTab::ALL.iter().map(|&tab| {
                            ui_tab(
                                move || SharedString::from(t!(tab.label_key())),
                                move || store.active_focused_tab.get() == tab,
                                move || store.select_focused_tab(tab),
                            )
                            .px_3()
                        }))
                        .into_element(),
                    InboxViewMode::GmailCategories => ui_tabs()
                        .children(GmailCategory::ALL.iter().map(|&cat| {
                            ui_tab(
                                move || SharedString::from(t!(cat.label_key())),
                                move || store.active_gmail_category.get() == cat,
                                move || store.select_gmail_category(cat),
                            )
                            .px_2p5()
                        }))
                        .child(
                            ui_tab(
                                move || SharedString::from(t!("nav.unsubscribe")),
                                || false,
                                move || store.active_section.set(WorkspaceSection::Unsubscribe),
                            )
                            .px_2p5(),
                        )
                        .into_element(),
                })),
        )
        .child(
            ui_menu(more_trigger)
                .child(ui_menu_item(
                    move || SharedString::from(t!("triage.mode_streams")),
                    Some(UiIcon::Layers),
                    None,
                    move || store.set_inbox_view_mode(InboxViewMode::Streams),
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("triage.mode_outlook_focused")),
                    Some(UiIcon::Filter),
                    None,
                    move || store.set_inbox_view_mode(InboxViewMode::OutlookFocused),
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("triage.mode_gmail_categories")),
                    Some(UiIcon::Inbox),
                    None,
                    move || store.set_inbox_view_mode(InboxViewMode::GmailCategories),
                ))
                .child(ui_menu_separator())
                .children(STREAMS.iter().map(|&(stream, key)| {
                    ui_menu_item(
                        move || SharedString::from(t!(key)),
                        Some(UiIcon::Tag),
                        None,
                        move || {
                            store.set_inbox_view_mode(InboxViewMode::Streams);
                            store.active_stream.set(stream);
                        },
                    )
                })),
        )
}

fn triage_toolbar_row(store: AppStore) -> impl IntoElement {
    view()
        .w_full()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_1p5()
        .min_w(px(0.0))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1()
                .min_w(px(0.0))
                .max_w(relative(1.0))
                .child(
                    when(
                        move || store.search_filter_unread.get(),
                        move || {
                            ui_button_icon_sized(
                                move || SharedString::from(t!("triage.filter_unread")),
                                ButtonVariant::Primary,
                                ControlSize::Sm,
                                Some(UiIcon::Check),
                                13.0,
                                move || store.search_filter_unread.set(false),
                            )
                            .size(NshSize::Xs)
                            .px(px(6.0))
                            .test_id("filter-unread-chip")
                        },
                    )
                    .otherwise(move || {
                        ui_button_icon_sized(
                            move || SharedString::from(t!("triage.filter_unread")),
                            ButtonVariant::Outline,
                            ControlSize::Sm,
                            Some(UiIcon::Mail),
                            13.0,
                            move || store.search_filter_unread.set(true),
                        )
                        .size(NshSize::Xs)
                        .px(px(6.0))
                        .test_id("filter-unread-chip")
                    }),
                )
                .child(
                    when(
                        move || store.search_filter_has_attachment.get(),
                        move || {
                            ui_button_icon_sized(
                                move || SharedString::from(t!("triage.filter_attachments")),
                                ButtonVariant::Primary,
                                ControlSize::Sm,
                                Some(UiIcon::Check),
                                13.0,
                                move || store.search_filter_has_attachment.set(false),
                            )
                            .size(NshSize::Xs)
                            .px(px(6.0))
                            .test_id("filter-attachments-chip")
                        },
                    )
                    .otherwise(move || {
                        ui_button_icon_sized(
                            move || SharedString::from(t!("triage.filter_attachments")),
                            ButtonVariant::Outline,
                            ControlSize::Sm,
                            Some(UiIcon::Paperclip),
                            13.0,
                            move || store.search_filter_has_attachment.set(true),
                        )
                        .size(NshSize::Xs)
                        .px(px(6.0))
                        .test_id("filter-attachments-chip")
                    }),
                )
                .child(
                    text(move || {
                        let count = store.threads.with(Vec::len);
                        if count == 1 {
                            t!("triage.threads_count_one")
                        } else {
                            t!("triage.threads_count", count = count.to_string())
                        }
                    })
                    .whitespace_nowrap()
                    .text_size(px(11.0))
                    .tabular_nums()
                    .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(0.0))
                .min_w(px(0.0))
                .max_w(relative(1.0))
                .child(
                    ui_icon_button_sized(
                        UiIcon::CheckSquare,
                        17.0,
                        move || {
                            Some(SharedString::from(t!(
                                "triage.selected_count",
                                count = store.multi_selected.with(|s| s.len()).to_string()
                            )))
                        },
                        ControlSize::Sm,
                        move || !store.multi_selected.with(|s| s.is_empty()),
                        move || store.toggle_multi_select_current(),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-select-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Pin,
                        17.0,
                        move || Some(SharedString::from(t!("command.pin"))),
                        ControlSize::Sm,
                        move || {
                            store.selected_thread_id.get().is_some_and(|sel| {
                                store.pinned_threads.with(|set| set.contains(&sel))
                            })
                        },
                        move || execute_command(store, CommandAction::TogglePin),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-pin-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Archive,
                        17.0,
                        move || Some(SharedString::from(t!("command.archive"))),
                        ControlSize::Sm,
                        || false,
                        move || execute_command(store, CommandAction::Archive),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-archive-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Clock,
                        17.0,
                        move || Some(SharedString::from(t!("triage.snooze"))),
                        ControlSize::Sm,
                        move || store.snooze_picker_open.get(),
                        move || execute_command(store, CommandAction::Snooze),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-snooze-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Folder,
                        17.0,
                        move || Some(SharedString::from(t!("triage.move_to"))),
                        ControlSize::Sm,
                        move || store.move_to_open.get(),
                        move || execute_command(store, CommandAction::MoveToFolder),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-move-btn"),
                )
                .child(
                    when(
                        move || store.active_mailbox.get() == MailboxRole::Spam,
                        move || {
                            ui_button(
                                move || SharedString::from(t!("triage.not_spam")),
                                ButtonVariant::Secondary,
                                ControlSize::Sm,
                                Some(UiIcon::ShieldCheck),
                                move || store.mark_not_spam_selected(),
                            )
                            .size(NshSize::Xs)
                            .test_id("toolbar-not-spam-btn")
                        },
                    )
                    .otherwise(move || {
                        ui_icon_button_sized(
                            UiIcon::AlertOctagon,
                            17.0,
                            move || Some(SharedString::from(t!("triage.report_spam"))),
                            ControlSize::Sm,
                            || false,
                            move || execute_command(store, CommandAction::ReportSpam),
                        )
                        .size(NshSize::Xs)
                        .test_id("toolbar-spam-btn")
                    }),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Trash,
                        17.0,
                        move || Some(SharedString::from(t!("command.delete"))),
                        ControlSize::Sm,
                        || false,
                        move || execute_command(store, CommandAction::Trash),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-trash-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Undo,
                        17.0,
                        move || Some(SharedString::from(t!("command.undo"))),
                        ControlSize::Sm,
                        || false,
                        move || execute_command(store, CommandAction::Undo),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-undo-btn"),
                )
                .child(when(
                    move || {
                        DestructivePurgeTarget::from_mailbox(store.active_mailbox.get()).is_some()
                            && store.active_mail_scope.get() == MailFilterScope::Mailbox
                            && !store.threads.with(Vec::is_empty)
                    },
                    move || {
                        ui_button(
                            move || {
                                let key = DestructivePurgeTarget::from_mailbox(
                                    store.active_mailbox.get(),
                                )
                                .map_or(
                                    "triage.empty_trash",
                                    DestructivePurgeTarget::button_label_key,
                                );
                                SharedString::from(t!(key))
                            },
                            ButtonVariant::Danger,
                            ControlSize::Sm,
                            Some(UiIcon::Trash),
                            move || {
                                if let Some(target) = DestructivePurgeTarget::from_mailbox(
                                    store.active_mailbox.get_untracked(),
                                ) {
                                    store.request_purge_mailbox(target);
                                }
                            },
                        )
                        .size(NshSize::Xs)
                        .test_id("toolbar-empty-folder-btn")
                    },
                ))
                .child(
                    ui_icon_button_sized(
                        UiIcon::Refresh,
                        17.0,
                        move || Some(SharedString::from(t!("command.check_mail"))),
                        ControlSize::Sm,
                        || false,
                        move || execute_command(store, CommandAction::CheckMail),
                    )
                    .size(NshSize::Xs)
                    .test_id("toolbar-sync-btn"),
                ),
        )
}

fn bulk_selection_bar(store: AppStore) -> impl IntoElement {
    let t_ui = nsh_ui_theme();
    view()
        .test_id("bulk-selection-bar")
        .w_full()
        .min_w(px(0.0))
        .px_2p5()
        .py_1p5()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_1p5()
        .rounded(move || t_ui.length(RADIUS_MD))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().accent)
        .child(
            text(move || {
                t!(
                    "triage.selected_count",
                    count = store.multi_selected.with(|s| s.len()).to_string()
                )
            })
            .whitespace_nowrap()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .tabular_nums()
            .text_color(move || theme().accent_foreground),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap_1()
                .min_w(px(0.0))
                .max_w(relative(1.0))
                .flex_shrink(1.0)
                .child(
                    ui_button_icon_sized(
                        move || SharedString::from(t!("triage.bulk_archive")),
                        ButtonVariant::Secondary,
                        ControlSize::Sm,
                        Some(UiIcon::Archive),
                        14.0,
                        move || store.move_selected_thread(MailboxRole::Archive),
                    )
                    .px_2()
                    .text_xs()
                    .test_id("bulk-archive-btn"),
                )
                .child(
                    ui_button_icon_sized(
                        move || SharedString::from(t!("triage.bulk_read")),
                        ButtonVariant::Outline,
                        ControlSize::Sm,
                        Some(UiIcon::MailOpen),
                        14.0,
                        move || store.toggle_read_selected(),
                    )
                    .px_2()
                    .text_xs()
                    .test_id("bulk-read-btn"),
                )
                .child(
                    ui_button_icon_sized(
                        move || SharedString::from(t!("triage.bulk_trash")),
                        ButtonVariant::Danger,
                        ControlSize::Sm,
                        Some(UiIcon::Trash),
                        14.0,
                        move || store.move_selected_thread(MailboxRole::Trash),
                    )
                    .px_2()
                    .text_xs()
                    .test_id("bulk-trash-btn"),
                )
                .child(ui_icon_button(
                    UiIcon::Close,
                    move || Some(SharedString::from(t!("triage.clear_selection"))),
                    ControlSize::Sm,
                    || false,
                    move || store.clear_multi_select(),
                )),
        )
}

/// Renders the lazy-loaded **Sender Gate** first-contact screening view wired directly to
/// [`ecclesiamail_store::VaultPool::set_sender_decision`].
pub fn sender_gate_view(store: AppStore) -> impl IntoElement {
    view()
        .test_id("sender-gate-view")
        .flex_1()
        .min_w(px(0.0))
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .min_w(px(0.0))
                .child(
                    view()
                        .gap_1()
                        .min_w(px(0.0))
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .min_w(px(0.0))
                                .child(icon(UiIcon::Shield, 18.0, move || theme().primary))
                                .child(
                                    text(move || t!("sender_gate.title"))
                                        .role(AccessibilityRole::Header)
                                        .text_lg()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().foreground),
                                ),
                        )
                        .child(
                            text(move || t!("sender_gate.subtitle"))
                                .text_sm()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(ui_badge(
                    move || {
                        SharedString::from(t!(
                            "sender_gate.pending_count",
                            count = store.sender_gate_queue.with(Vec::len).to_string()
                        ))
                    },
                    BadgeTone::Warning,
                    Some(UiIcon::ShieldAlert),
                )),
        )
        .child(ui_separator())
        .child(
            when(
                move || store.sender_gate_queue.with(Vec::is_empty),
                move || {
                    ui_empty_state(
                        UiIcon::ShieldCheck,
                        move || SharedString::from(t!("sender_gate.title")),
                        move || SharedString::from(t!("sender_gate.empty")),
                    )
                },
            )
            .otherwise(move || {
                scroll().flex_1().child(view().gap_3().child(each(
                    store.sender_gate_queue,
                    |item| item.email.clone(),
                    move |item, _| {
                        let email_allow = item.get_untracked().email;
                        let email_feed = email_allow.clone();
                        let email_block = email_allow.clone();
                        ui_card()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .min_w(px(0.0))
                                    .child(
                                        view()
                                            .min_w(px(0.0))
                                            .child(
                                                text(move || item.get().display_name)
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(move || theme().card_foreground),
                                            )
                                            .child(
                                                text(move || item.get().email)
                                                    .text_xs()
                                                    .text_color(move || theme().muted_foreground),
                                            ),
                                    ),
                            )
                            .child(
                                text(move || item.get().sample_subject)
                                    .text_sm()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().card_foreground),
                            )
                            .child(
                                text(move || item.get().sample_snippet)
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .flex_wrap()
                                    .gap_2()
                                    .min_w(px(0.0))
                                    .child(ui_button(
                                        move || SharedString::from(t!("sender_gate.allow")),
                                        ButtonVariant::Primary,
                                        ControlSize::Md,
                                        Some(UiIcon::UserCheck),
                                        move || {
                                            store.decide_sender_gate(
                                                &email_allow,
                                                SenderDecision::Allowed,
                                            );
                                        },
                                    ))
                                    .child(ui_button(
                                        move || {
                                            SharedString::from(t!("sender_gate.reading_stream"))
                                        },
                                        ButtonVariant::Secondary,
                                        ControlSize::Md,
                                        Some(UiIcon::BookOpen),
                                        move || {
                                            store.decide_sender_gate(
                                                &email_feed,
                                                SenderDecision::Feed,
                                            );
                                        },
                                    ))
                                    .child(ui_button(
                                        move || SharedString::from(t!("sender_gate.block")),
                                        ButtonVariant::Danger,
                                        ControlSize::Md,
                                        Some(UiIcon::UserX),
                                        move || {
                                            store.decide_sender_gate(
                                                &email_block,
                                                SenderDecision::Blocked,
                                            );
                                        },
                                    )),
                            )
                    },
                )))
            }),
        )
}

/// Confirmation dialog shown before permanently purging Trash or Spam conversations.
pub fn purge_confirm_dialog(store: AppStore) -> impl IntoElement {
    let close = move || store.purge_confirm_target.set(None);

    when(
        move || store.purge_confirm_target.with(Option::is_some),
        move || {
            let target = store
                .purge_confirm_target
                .get_untracked()
                .unwrap_or(DestructivePurgeTarget::Trash);
            let count = store.count_threads_in_mailbox(target.mailbox_role());
            dismissible_dialog(
                t!(target.confirm_title_key()),
                DialogPlacement::Centered { top: px(96.0) },
                close,
                dialog_card(
                    view()
                        .test_id("purge-confirm-dialog")
                        .w(px(420.0))
                        .child(dialog_close_button(close))
                        .child(dialog_header(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Trash, 16.0, move || theme().destructive))
                                .child(
                                    text(move || t!(target.confirm_title_key()))
                                        .role(AccessibilityRole::Header)
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().popover_foreground),
                                ),
                        ))
                        .child(ui_separator())
                        .child(
                            dialog_body()
                                .gap_3()
                                .child(
                                    text(t!(target.confirm_body_key(), count = count.to_string()))
                                        .text_sm()
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .justify_end()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("viewport.close")),
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            None,
                                            close,
                                        ))
                                        .child(
                                            ui_button(
                                                move || {
                                                    SharedString::from(
                                                        t!(target.button_label_key()),
                                                    )
                                                },
                                                ButtonVariant::Danger,
                                                ControlSize::Md,
                                                Some(UiIcon::Trash),
                                                move || store.confirm_purge_mailbox_permanently(),
                                            )
                                            .test_id("confirm-purge-btn"),
                                        ),
                                ),
                        ),
                ),
            )
        },
    )
}
