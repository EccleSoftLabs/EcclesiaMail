//! 120Hz virtualized conversation thread list built on `nsh_core::list`.
//!
//! Recycled cells keep zero per-row signals; all per-item state lives in [`AppStore`] keyed by
//! stable [`ThreadId`] so live top-of-inbox sync insertions never shift keyboard focus or archive
//! targets onto the wrong thread. Each row pairs a prominent `38px` circular sender avatar rail on
//! the left with a crisp aligned three-line stack on the right:
//! 1. Sender name (bold/bright when unread, calm regular when read) + inline gold star + count +
//!    flush-right `Day H:MM AM/PM` (`tabular_nums()`) timestamp.
//! 2. Single-line truncated Subject (bold when unread, medium when read).
//! 3. Muted single-line snippet + subtle outlined folder/mailbox pill flush right (cleanly
//!    replaced by hover/selected quick actions without colliding with the subject line).

use ecclesiamail_core::{GmailCategory, MailboxRole, ProviderBrand};
use nsh_base::theme;
use nsh_core::element::ImageSrc;
use nsh_core::geometry::Percentage;
use nsh_core::prelude::*;

use crate::find_in_message::DraggedThreadsPayload;
use crate::state::{AppStore, ListDensity, ThreadRow};
use crate::theme::{paper_light_bg, vip};
use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, icon, provider_logo_clipped, sidebar_color_adaptive,
    ui_avatar_tinted_rounded, ui_button, ui_context_menu, ui_empty_state, ui_icon_button_sized,
    ui_menu_item, ui_menu_separator, ui_submenu, ui_tooltip, with_row_motion,
};

/// Renders the virtualized thread list panel (`120Hz` recycling, `tabular_nums()` timestamps,
/// `thread_id`-anchored selection, `scroll_to_index` tracking, and focus-visible rows).
pub fn thread_list_view(store: AppStore) -> impl IntoElement {
    let list_ref = element_ref();

    // Keep the keyboard-selected row scrolled into view on `j`/`k` navigation.
    effect(move || {
        let Some(sel) = store.selected_thread_id.get() else {
            return;
        };
        let idx = store
            .threads
            .with_untracked(|rows| rows.iter().position(|r| r.thread_id == sel));
        if let Some(pos) = idx {
            list_ref.scroll_to_index(pos as u32, Percentage(0.5), px(0.0), !reduce_motion());
        }
    });

    let is_compact = computed(move || store.list_density.get() == ListDensity::Compact);
    let is_unified = computed(move || store.active_account_id.with(Option::is_none));
    // Single list-level hovered thread tracker (zero per-row signals inside recycled cells).
    let hovered_thread_id: Signal<Option<ecclesiamail_core::ThreadId>> = signal(None);

    list(
        move || store.threads.with(Vec::len),
        move |at| {
            let row = computed(move || store.threads.with(|rows| rows.get(at.index()).cloned()));
            let is_selected = computed(move || {
                let Some(sel) = store.selected_thread_id.get() else {
                    return false;
                };
                row.with(|r| r.as_ref().is_some_and(|item| item.thread_id == sel))
            });
            let is_hovered = computed(move || {
                let Some(hov) = hovered_thread_id.get() else {
                    return false;
                };
                row.with(|r| r.as_ref().is_some_and(|item| item.thread_id == hov))
            });
            let show_quick_actions = is_hovered;
            let is_multi = computed(move || {
                row.with(|r| {
                    r.as_ref().is_some_and(|item| {
                        store
                            .multi_selected
                            .with(|set| set.contains(&item.thread_id))
                    })
                })
            });
            let is_select_mode = computed(move || !store.multi_selected.with(|set| set.is_empty()));
            let is_unread =
                computed(move || row.with(|r| r.as_ref().is_some_and(|item| item.unread)));
            let is_flagged =
                computed(move || row.with(|r| r.as_ref().is_some_and(|item| item.flagged)));
            let is_pinned =
                computed(move || row.with(|r| r.as_ref().is_some_and(|item| item.is_pinned)));
            let is_important =
                computed(move || row.with(|r| r.as_ref().is_some_and(|item| item.is_important)));
            let is_any_selected = computed(move || is_selected.get() || is_multi.get());
            let avatar_key = computed(move || {
                (
                    is_compact.get(),
                    store.fetch_sender_icons.get(),
                    store.sender_icon_rev.get(),
                    row.with(|r| {
                        r.as_ref().map(|item| {
                            (
                                item.thread_id.clone(),
                                item.sender_email.clone(),
                                item.avatar_seed,
                            )
                        })
                    }),
                )
            });

            let select_this_row = move || {
                if let Some(item) = row.get_untracked() {
                    store.select_thread(item.thread_id);
                }
            };

            let row_surface = view()
                .mx(px(6.0))
                .my(px(2.0))
                .min_w(px(0.0))
                .relative()
                .rounded(px(10.0))
                .border_curve(BorderCurve::Continuous)
                .drag_value(move || {
                    let tid = row
                        .with(|r| r.as_ref().map(|item| item.thread_id.clone()))
                        .unwrap_or_else(|| ecclesiamail_core::ThreadId::new(""));
                    let multi: Vec<_> = store
                        .multi_selected
                        .with(|s| s.iter().cloned().collect());
                    DragValue::new(DraggedThreadsPayload::from_selection(tid, &multi))
                })
                .border_1()
                .border_color(move || theme().border.opacity(0.35))
                .bg(move || theme().card)
                .hover(|s| s.bg(move || theme().accent.opacity(0.45)))
                .style_when(is_pinned, |s| s.bg(move || theme().primary.opacity(0.06)))
                .style_when(is_selected, |s| {
                    s.bg(move || theme().primary.opacity(0.12))
                        .border_color(move || theme().primary.opacity(0.55))
                })
                .style_when(is_multi, |s| {
                    s.bg(move || theme().primary.opacity(0.20))
                        .border(px(1.5))
                        .border_color(move || theme().primary)
                })
                .on_mouse_enter(move |_: &MouseEvent| {
                    if let Some(item) = row.get_untracked() {
                        hovered_thread_id.set(Some(item.thread_id));
                    }
                })
                .on_mouse_leave(move |_: &MouseEvent| {
                    if let Some(item) = row.get_untracked()
                        && hovered_thread_id
                            .with_untracked(|cur| cur.as_ref() == Some(&item.thread_id))
                    {
                        hovered_thread_id.set(None);
                    }
                })
                .child(with_row_motion(
                    view()
                        .focusable(true)
                        .role(AccessibilityRole::Button)
                        .label(move || {
                            row.with(|r| {
                                r.as_ref()
                                    .map(|item| item.subject.clone())
                                    .unwrap_or_default()
                            })
                        })
                        .on_press(move |ev: &PressEvent| {
                            if let Some(item) = row.get_untracked() {
                                if ev.modifiers.ctrl
                                    || ev.modifiers.cmd
                                    || !store.multi_selected.with_untracked(|s| s.is_empty())
                                {
                                    store.toggle_multi_select(item.thread_id);
                                    return;
                                }
                                if item.mailbox == MailboxRole::Drafts
                                    || store.active_mailbox.get_untracked() == MailboxRole::Drafts
                                {
                                    store.select_thread(item.thread_id.clone());
                                    let _ = store.open_draft_thread(&item.thread_id);
                                    return;
                                }
                                store.select_thread(item.thread_id);
                                if store.window_width.get_untracked() < 900.0 {
                                    store.mobile_reader_open.set(true);
                                }
                            }
                        })
                        .w_full()
                        .min_w(px(0.0))
                        .flex_col()
                        .gap(px(4.0))
                        .ps(px(10.0))
                        .pe(px(10.0))
                        .py(px(8.0))
                        .style_when(is_compact, |s| s.py(px(6.0)).gap(px(2.0)))
                        .active(|s| s.bg(move || theme().accent.opacity(0.85)))
                        .focus_visible(|s| {
                            s.outline(px(2.0)).outline_color(move || theme().ring)
                        })
                        // Locked 2-line header row: 40px sender avatar (with top-left unread dot
                        // and 18px / 1.3px receiving-account badge in Unified Inbox) paired with
                        // Sender + AM/PM timestamp (Line 1) and Subject (Line 2).
                        .child(
                            view()
                                .w_full()
                                .min_w(px(0.0))
                                .flex_row()
                                .items_center()
                                .gap(px(7.0))
                                .child(
                                    view()
                                        .relative()
                                        .w(move || px(if is_compact.get() { 34.0 } else { 40.0 }))
                                        .h(move || px(if is_compact.get() { 34.0 } else { 40.0 }))
                                        .flex_shrink(0.0)
                                        .child(dynamic(move || {
                                            let (compact, _fetch_icons, _icon_rev, key_opt) =
                                                avatar_key.get();
                                            let avatar_sz = if compact { 34.0 } else { 40.0 };
                                            let radius = if compact { 8.5 } else { 10.0 };
                                            if let Some((ref tid, ref sender_email, _)) = key_opt
                                                && let Some(icon_uri) = store
                                                    .sender_icon_for_thread(tid, sender_email)
                                            {
                                                return view()
                                                    .w(px(avatar_sz))
                                                    .h(px(avatar_sz))
                                                    .rounded(px(radius))
                                                    .border_curve(BorderCurve::Continuous)
                                                    .overflow_hidden()
                                                    .bg(paper_light_bg)
                                                    .child(
                                                        image(ImageSrc::from(icon_uri))
                                                            .w(px(avatar_sz))
                                                            .h(px(avatar_sz))
                                                            .object_fit(ResizeMode::Contain)
                                                            .accessibility_elements_hidden(true),
                                                    )
                                                    .into_element();
                                            }
                                            ui_avatar_tinted_rounded(
                                                move || {
                                                    row.with(|r| {
                                                        r.as_ref()
                                                            .map(|item| {
                                                                initials_for(&item.sender_name)
                                                            })
                                                            .unwrap_or_else(|| {
                                                                SharedString::from("E")
                                                            })
                                                    })
                                                },
                                                move || {
                                                    row.with(|r| {
                                                        r.as_ref().map_or(0, |i| i.avatar_seed)
                                                    })
                                                },
                                                avatar_sz,
                                                radius,
                                            )
                                            .into_element()
                                        }))
                                        // Top-left unread dot inset cleanly over the sender avatar.
                                        .child(when(is_unread, move || {
                                            view()
                                                .absolute()
                                                .top(px(-2.0))
                                                .start(px(-2.0))
                                                .w(px(9.0))
                                                .h(px(9.0))
                                                .rounded_full()
                                                .bg(move || theme().primary)
                                                .border(px(2.0))
                                                .border_color(move || theme().card)
                                                .accessibility_elements_hidden(true)
                                        }))
                                        // Bottom-right receiving-account provider badge (Unified
                                        // Inbox only: 18px box with 1.3px inset ring).
                                        .child(when(
                                            move || {
                                                is_unified.get()
                                                    && row.with(|r| {
                                                        r.as_ref().is_some_and(|item| {
                                                            item.provider_brand
                                                                != ProviderBrand::LocalVault
                                                        })
                                                    })
                                            },
                                            move || {
                                                view()
                                                    .test_id("row-unified-account-badge")
                                                    .absolute()
                                                    .bottom(px(-3.0))
                                                    .end(px(-3.0))
                                                    .w(px(18.0))
                                                    .h(px(18.0))
                                                    .rounded(px(5.2))
                                                    .border_curve(BorderCurve::Continuous)
                                                    .border(px(1.3))
                                                    .border_color(move || theme().card)
                                                    .bg(move || theme().card)
                                                    .items_center()
                                                    .justify_center()
                                                    .tooltip(ui_tooltip(move || {
                                                        row.with(|r| {
                                                            r.as_ref()
                                                                .map(|item| {
                                                                    if item.account_email.is_empty()
                                                                    {
                                                                        SharedString::from(
                                                                            item.provider_brand
                                                                                .display_name(),
                                                                        )
                                                                    } else {
                                                                        item.account_email.clone()
                                                                    }
                                                                })
                                                                .unwrap_or_default()
                                                        })
                                                    }))
                                                    .child(dynamic(move || {
                                                        let brand = row.with(|r| {
                                                            r.as_ref().map_or(
                                                                ProviderBrand::LocalVault,
                                                                |i| i.provider_brand,
                                                            )
                                                        });
                                                        provider_logo_clipped(brand, 15.4, 3.9)
                                                            .into_element()
                                                    }))
                                            },
                                        )),
                                )
                                // Locked 2-line header stack: Line 1 (Sender + AM/PM) and Line 2
                                // (truncated Subject).
                                .child(
                                    view()
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .min_h(move || {
                                            px(if is_compact.get() { 34.0 } else { 40.0 })
                                        })
                                        .flex_col()
                                        .justify_center()
                                        .gap(px(2.0))
                                        .child(thread_row_line1(
                                            row,
                                            is_any_selected,
                                            is_multi,
                                            is_select_mode,
                                            is_unread,
                                            is_compact,
                                            show_quick_actions,
                                        ))
                                        .child(
                                            text(move || {
                                                row.with(|r| {
                                                    r.as_ref()
                                                        .map(|item| item.subject.clone())
                                                        .unwrap_or_default()
                                                })
                                            })
                                            .number_of_lines(1)
                                            .text_sm()
                                            .line_height(px(18.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .style_when(is_unread, |s| {
                                                s.font_weight(FontWeight::BOLD)
                                            })
                                            .text_color(move || {
                                                if is_any_selected.get() || is_unread.get() {
                                                    theme().foreground
                                                } else {
                                                    theme().foreground.opacity(0.84)
                                                }
                                            }),
                                        ),
                                ),
                        )
                        // Full-width Line 3 preview snippet + label/folder pill cleanly separated
                        // by 4px below the 2-line header.
                        .child(when(
                            move || !is_compact.get(),
                            move || thread_row_line3(store, row, show_quick_actions),
                        )),
                ))
                // Quick row actions anchored cleanly in the Line 3 pill slot (or Line 1 timestamp
                // slot in Compact density) as a non-nested sibling so subjects never clip.
                .child(when(show_quick_actions, move || {
                    view()
                        .test_id("row-quick-actions")
                        .absolute()
                        .end(px(10.0))
                        .style_when(move || !is_compact.get(), |s| s.top(px(50.0)))
                        .style_when(is_compact, |s| s.top(px(6.0)))
                        .flex_row()
                        .items_center()
                        .gap_0p5()
                        .px_1()
                        .py_0p5()
                        .rounded(px(6.0))
                        .bg(move || theme().card)
                        .border_1()
                        .border_color(move || theme().border.opacity(0.75))
                        .child(
                            ui_icon_button_sized(
                                UiIcon::Pin,
                                21.0,
                                move || {
                                    Some(SharedString::from(if is_pinned.get() {
                                        t!("triage.unpin")
                                    } else {
                                        t!("triage.pin_to_top")
                                    }))
                                },
                                ControlSize::Sm,
                                move || is_pinned.get(),
                                move || {
                                    if let Some(item) = row.get_untracked() {
                                        store.toggle_pin_thread(item.thread_id);
                                    }
                                },
                            )
                            .test_id("row-quick-pin-btn"),
                        )
                        .child(
                            ui_icon_button_sized(
                                UiIcon::Archive,
                                21.0,
                                move || Some(SharedString::from(t!("command.archive"))),
                                ControlSize::Sm,
                                || false,
                                move || {
                                    select_this_row();
                                    store.move_selected_thread(MailboxRole::Archive);
                                },
                            )
                            .test_id("row-quick-archive-btn"),
                        )
                        .child(
                            ui_icon_button_sized(
                                UiIcon::Clock,
                                21.0,
                                move || Some(SharedString::from(t!("triage.snooze"))),
                                ControlSize::Sm,
                                || false,
                                move || {
                                    select_this_row();
                                    store.open_snooze_picker();
                                },
                            )
                            .test_id("row-quick-snooze-btn"),
                        )
                        .child(
                            ui_icon_button_sized(
                                UiIcon::Star,
                                21.0,
                                move || Some(SharedString::from(t!("triage.quick_star"))),
                                ControlSize::Sm,
                                move || is_flagged.get(),
                                move || {
                                    select_this_row();
                                    store.toggle_star_selected();
                                },
                            )
                            .test_id("row-quick-star-btn"),
                        )
                        .child(
                            ui_icon_button_sized(
                                UiIcon::Trash,
                                21.0,
                                move || Some(SharedString::from(t!("command.delete"))),
                                ControlSize::Sm,
                                || false,
                                move || {
                                    select_this_row();
                                    store.move_selected_thread(MailboxRole::Trash);
                                },
                            )
                            .test_id("row-quick-trash-btn"),
                        )
                }));

            ui_context_menu(row_surface)
                .child(ui_menu_item(
                    move || SharedString::from(t!("command.reply")),
                    Some(UiIcon::Reply),
                    Some(SharedString::from("r")),
                    move || {
                        select_this_row();
                        store.open_composer(crate::state::ComposerOpenMode::Reply);
                    },
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("command.archive")),
                    Some(UiIcon::Archive),
                    Some(SharedString::from("e")),
                    move || {
                        select_this_row();
                        store.move_selected_thread(MailboxRole::Archive);
                    },
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("triage.snooze")),
                    Some(UiIcon::Clock),
                    Some(SharedString::from("h")),
                    move || {
                        select_this_row();
                        store.open_snooze_picker();
                    },
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("triage.move_to")),
                    Some(UiIcon::Folder),
                    Some(SharedString::from("v")),
                    move || {
                        select_this_row();
                        store.open_move_to();
                    },
                ))
                .child(when(
                    move || !store.sidebar_labels.with(Vec::is_empty),
                    move || {
                        ui_submenu(move || SharedString::from(t!("nav.labels"))).child(each(
                            store.sidebar_labels,
                            |l| l.name.clone(),
                            move |lbl_sig, _| {
                                let lbl_name_check = lbl_sig.get_untracked().name;
                                let lbl_name_toggle = lbl_name_check.clone();
                                let has_label = computed(move || {
                                    row.with(|r| {
                                        r.as_ref().is_some_and(|item| {
                                            store.thread_has_label(&item.thread_id, &lbl_name_check)
                                        })
                                    })
                                });
                                ui_menu_item(
                                    move || {
                                        let name = lbl_sig.get().name;
                                        if has_label.get() {
                                            SharedString::from(t!(
                                                "nav.label_applied",
                                                name = name.as_str()
                                            ))
                                        } else {
                                            SharedString::from(name)
                                        }
                                    },
                                    Some(UiIcon::Tag),
                                    None,
                                    move || {
                                        if let Some(item) = row.get_untracked() {
                                            store.toggle_thread_label(
                                                &item.thread_id,
                                                &lbl_name_toggle,
                                            );
                                        }
                                    },
                                )
                            },
                        ))
                    },
                ))
                .child(ui_menu_separator())
                .child(ui_menu_item(
                    move || {
                        SharedString::from(if is_pinned.get() {
                            t!("triage.unpin")
                        } else {
                            t!("triage.pin_to_top")
                        })
                    },
                    Some(UiIcon::Pin),
                    Some(SharedString::from("p")),
                    move || {
                        if let Some(item) = row.get_untracked() {
                            store.toggle_pin_thread(item.thread_id);
                        }
                    },
                ))
                .child(ui_menu_item(
                    move || {
                        SharedString::from(if is_important.get() {
                            t!("triage.remove_important")
                        } else {
                            t!("triage.mark_important")
                        })
                    },
                    Some(UiIcon::Bookmark),
                    None,
                    move || {
                        if let Some(item) = row.get_untracked() {
                            store.toggle_important_thread(item.thread_id);
                        }
                    },
                ))
                .child(ui_menu_item(
                    move || {
                        let currently_focused =
                            row.with(|r| r.as_ref().is_some_and(|i| i.is_focused));
                        SharedString::from(if currently_focused {
                            t!("triage.move_to_other")
                        } else {
                            t!("triage.move_to_focused")
                        })
                    },
                    Some(UiIcon::Filter),
                    None,
                    move || {
                        if let Some(item) = row.get_untracked() {
                            store.set_sender_focused_override(&item.sender_email, !item.is_focused);
                        }
                    },
                ))
                .child(
                    ui_submenu(move || SharedString::from(t!("triage.categorize_as"))).children(
                        GmailCategory::ALL.iter().map(|&cat| {
                            ui_menu_item(
                                move || SharedString::from(t!(cat.label_key())),
                                Some(UiIcon::Tag),
                                None,
                                move || {
                                    if let Some(item) = row.get_untracked() {
                                        store.set_sender_category_override(&item.sender_email, cat);
                                    }
                                },
                            )
                        }),
                    ),
                )
                .child(
                    ui_submenu(move || SharedString::from(t!("triage.sweep_sender")))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("triage.sweep_archive_all")),
                            Some(UiIcon::Archive),
                            None,
                            move || {
                                if let Some(item) = row.get_untracked() {
                                    store.sweep_sender(
                                        &item.sender_email,
                                        MailboxRole::Archive,
                                        false,
                                    );
                                }
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("triage.sweep_archive_rule")),
                            Some(UiIcon::Zap),
                            None,
                            move || {
                                if let Some(item) = row.get_untracked() {
                                    store.sweep_sender(
                                        &item.sender_email,
                                        MailboxRole::Archive,
                                        true,
                                    );
                                }
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("triage.sweep_trash_all")),
                            Some(UiIcon::Trash),
                            None,
                            move || {
                                if let Some(item) = row.get_untracked() {
                                    store.sweep_sender(
                                        &item.sender_email,
                                        MailboxRole::Trash,
                                        false,
                                    );
                                }
                            },
                        ))
                        .child(ui_menu_item(
                            move || SharedString::from(t!("triage.sweep_trash_rule")),
                            Some(UiIcon::Zap),
                            None,
                            move || {
                                if let Some(item) = row.get_untracked() {
                                    store.sweep_sender(
                                        &item.sender_email,
                                        MailboxRole::Trash,
                                        true,
                                    );
                                }
                            },
                        )),
                )
                .child(ui_menu_separator())
                .child(ui_menu_item(
                    move || SharedString::from(t!("command.star")),
                    Some(UiIcon::Star),
                    Some(SharedString::from("s")),
                    move || {
                        select_this_row();
                        store.toggle_star_selected();
                    },
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("command.mark_unread")),
                    Some(UiIcon::MailOpen),
                    None,
                    move || {
                        select_this_row();
                        store.toggle_read_selected();
                    },
                ))
                .child(ui_menu_separator())
                .child(ui_menu_item(
                    move || {
                        SharedString::from(if store.active_mailbox.get() == MailboxRole::Spam {
                            t!("triage.not_spam")
                        } else {
                            t!("triage.report_spam")
                        })
                    },
                    Some(UiIcon::AlertOctagon),
                    None,
                    move || {
                        select_this_row();
                        if store.active_mailbox.get_untracked() == MailboxRole::Spam {
                            store.mark_not_spam_selected();
                        } else {
                            store.report_spam_selected();
                        }
                    },
                ))
                .child(ui_menu_item(
                    move || SharedString::from(t!("command.delete")),
                    Some(UiIcon::Trash),
                    Some(SharedString::from("#")),
                    move || {
                        select_this_row();
                        store.move_selected_thread(MailboxRole::Trash);
                    },
                ))
        },
    )
    .keys(move || {
        store.threads.with(|rows| {
            rows.iter()
                .map(|r| r.thread_id.as_str().to_owned())
                .collect::<Vec<_>>()
        })
    })
    .estimated_item_size(px(90.0))
    .empty(
        when(
            move || {
                !store.search_query.with(String::is_empty)
                    || store.search_filter_unread.get()
                    || store.search_filter_has_attachment.get()
            },
            move || {
                view()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .child(ui_empty_state(
                        UiIcon::Search,
                        move || SharedString::from(t!("triage.no_search_results")),
                        move || SharedString::from(t!("triage.no_search_hint")),
                    ))
                    .child(ui_button(
                        move || SharedString::from(t!("triage.clear_search")),
                        ButtonVariant::Outline,
                        ControlSize::Md,
                        Some(UiIcon::Close),
                        move || {
                            batch(|| {
                                store.search_query.set(String::new());
                                store.search_filter_unread.set(false);
                                store.search_filter_has_attachment.set(false);
                            });
                        },
                    ))
            },
        )
        .otherwise(move || {
            ui_empty_state(
                UiIcon::Inbox,
                move || SharedString::from(t!("triage.empty_title")),
                move || SharedString::from(t!("triage.inbox_zero_calm")),
            )
        }),
    )
    .test_id("thread-list")
    .flex_1()
    .element_ref(&list_ref)
    .on_mouse_leave(move |_: &MouseEvent| hovered_thread_id.set(None))
}

fn thread_row_line1(
    row: Memo<Option<ThreadRow>>,
    is_selected: Memo<bool>,
    is_multi: Memo<bool>,
    is_select_mode: Memo<bool>,
    is_unread: Memo<bool>,
    is_compact: Memo<bool>,
    show_quick_actions: Memo<bool>,
) -> impl IntoElement {
    view()
        .w_full()
        .min_w(px(0.0))
        .flex_row()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_1p5()
                .child(
                    text(move || {
                        row.with(|r| {
                            r.as_ref()
                                .map(|item| item.sender_name.clone())
                                .unwrap_or_default()
                        })
                    })
                    .min_w(px(0.0))
                    .number_of_lines(1)
                    .text_sm()
                    .line_height(px(18.0))
                    .font_weight(FontWeight::NORMAL)
                    .style_when(is_unread, |s| s.font_weight(FontWeight::BOLD))
                    .text_color(move || {
                        if is_selected.get() || is_unread.get() {
                            theme().foreground
                        } else {
                            theme().foreground.opacity(0.80)
                        }
                    }),
                )
                // Pinned badge (Outlook-style Pin to Top).
                .child(when(
                    move || row.with(|r| r.as_ref().is_some_and(|item| item.is_pinned)),
                    move || icon(UiIcon::Pin, 16.0, move || theme().primary),
                ))
                // Important badge (Gmail-style Important marker).
                .child(when(
                    move || row.with(|r| r.as_ref().is_some_and(|item| item.is_important)),
                    move || icon(UiIcon::Bookmark, 16.0, vip),
                ))
                // Gold star inline right next to sender name when starred.
                .child(when(
                    move || row.with(|r| r.as_ref().is_some_and(|item| item.flagged)),
                    move || icon(UiIcon::StarFilled, 17.0, vip),
                ))
                .child(when(
                    move || row.with(|r| r.as_ref().is_some_and(|item| item.message_count > 1)),
                    move || {
                        text(move || {
                            row.with(|r| {
                                r.as_ref()
                                    .map(|item| item.message_count.to_string())
                                    .unwrap_or_default()
                            })
                        })
                        .flex_shrink(0.0)
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .tabular_nums()
                        .text_color(move || theme().muted_foreground)
                    },
                )),
        )
        .child(when(
            move || !(is_compact.get() && show_quick_actions.get()),
            move || {
                view()
                    .flex_row()
                    .flex_shrink(0.0)
                    .items_center()
                    .gap(px(5.0))
                    .child(when(
                        move || row.with(|r| r.as_ref().is_some_and(|item| item.has_attachments)),
                        move || icon(UiIcon::Paperclip, 15.0, move || theme().muted_foreground),
                    ))
                    .child(when(is_multi, move || {
                        view()
                            .test_id("row-multi-selected-badge")
                            .w(px(16.0))
                            .h(px(16.0))
                            .rounded(px(4.5))
                            .border_1()
                            .border_color(move || theme().primary)
                            .bg(move || theme().primary)
                            .items_center()
                            .justify_center()
                            .child(icon(UiIcon::Check, 11.0, move || {
                                theme().primary_foreground
                            }))
                    }))
                    .child(when(
                        move || is_select_mode.get() && !is_multi.get(),
                        move || {
                            view()
                                .test_id("row-multi-unselected-badge")
                                .w(px(16.0))
                                .h(px(16.0))
                                .rounded(px(4.5))
                                .border_1()
                                .border_color(move || theme().border)
                                .bg(move || theme().card)
                                .accessibility_elements_hidden(true)
                        },
                    ))
                    .child(
                        text(move || {
                            row.with(|r| {
                                r.as_ref()
                                    .map(|item| item.timestamp_label.clone())
                                    .unwrap_or_default()
                            })
                        })
                        .flex_shrink(0.0)
                        .whitespace_nowrap()
                        .text_xs()
                        .tabular_nums()
                        .text_color(move || theme().muted_foreground),
                    )
            },
        ))
}

fn thread_row_line3(
    store: AppStore,
    row: Memo<Option<ThreadRow>>,
    show_quick_actions: Memo<bool>,
) -> impl IntoElement {
    let row_labels = computed(move || {
        row.with(|r| {
            r.as_ref()
                .map(|item| item.labels.clone())
                .unwrap_or_default()
        })
    });
    view()
        .w_full()
        .min_w(px(0.0))
        .flex_row()
        .items_start()
        .justify_between()
        .gap_2()
        .child(
            text(move || {
                row.with(|r| {
                    r.as_ref()
                        .map(|item| item.snippet.clone())
                        .unwrap_or_default()
                })
            })
            .flex_1()
            .min_w(px(0.0))
            .number_of_lines(move || u32::from(store.thread_preview_lines.get().clamp(1, 3)))
            .text_xs()
            .line_height(px(16.5))
            .style_when(show_quick_actions, |s| s.pe(px(178.0)))
            .text_color(move || theme().muted_foreground),
        )
        .child(when(
            move || !show_quick_actions.get(),
            move || {
                view()
                    .flex_shrink(0.0)
                    .flex_row()
                    .items_center()
                    .gap_1()
                    .child(each(
                        row_labels,
                        |lbl| lbl.to_string(),
                        move |lbl_sig, _| {
                            let lbl_color = move || {
                                let name = lbl_sig.get();
                                let col = store.sidebar_labels.with(|list| {
                                    list.iter()
                                        .find(|l| l.name.eq_ignore_ascii_case(name.as_ref()))
                                        .map_or(ecclesiamail_core::SidebarColor::Blue, |l| l.color)
                                });
                                sidebar_color_adaptive(col)
                            };
                            view()
                                .flex_shrink(0.0)
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(4.0))
                                .border_1()
                                .border_color(move || lbl_color().opacity(0.40))
                                .bg(move || lbl_color().opacity(0.12))
                                .child(
                                    view()
                                        .w(px(6.0))
                                        .h(px(6.0))
                                        .rounded_full()
                                        .bg(lbl_color)
                                        .accessibility_elements_hidden(true),
                                )
                                .child(
                                    text(move || lbl_sig.get())
                                        .text_xs()
                                        .text_color(move || theme().foreground),
                                )
                        },
                    ))
                    .child(
                        view()
                            .flex_shrink(0.0)
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(4.0))
                            .border_1()
                            .border_color(move || theme().border.opacity(0.75))
                            .bg(move || theme().muted.opacity(0.35))
                            .child(
                                text(move || {
                                    row.with(|r| {
                                        r.as_ref().map(folder_pill_label).unwrap_or_default()
                                    })
                                })
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                            ),
                    )
            },
        ))
}

fn folder_pill_label(item: &ThreadRow) -> SharedString {
    if let Some(ref snooze) = item.snooze_label {
        return snooze.clone();
    }
    if let Some(ref folder) = item.folder_label {
        return folder.clone();
    }
    SharedString::from(match item.mailbox {
        MailboxRole::Inbox => t!("nav.inbox"),
        MailboxRole::Outbox => t!("nav.outbox"),
        MailboxRole::Sent => t!("nav.sent"),
        MailboxRole::Drafts => t!("nav.drafts"),
        MailboxRole::Archive => t!("nav.archive"),
        MailboxRole::Trash => t!("nav.trash"),
        MailboxRole::Spam => t!("nav.spam"),
        _ => t!("nav.inbox"),
    })
}

fn initials_for(name: &str) -> SharedString {
    let mut chars = name
        .split_whitespace()
        .filter_map(|part| part.chars().next())
        .take(2);
    let first = chars.next();
    let second = chars.next();
    match (first, second) {
        (Some(a), Some(b)) => format!("{}{}", a.to_uppercase(), b.to_uppercase()).into(),
        (Some(a), None) => a.to_uppercase().to_string().into(),
        _ => "E".into(),
    }
}
