//! Pure-Rust Dual-Mode Email Viewport coordinator combining stacked conversation history,
//! full collapsible message headers, quiet Privacy Shield, Mode A (`NativeGrid`), Mode B
//! (`EditorialReader`), inline quick reply, anchored URL safety hover pill, in-memory attachment
//! previewer, Print (`Ctrl+P`), and Show Original inspector (`Ctrl+U`).

pub mod attachment_preview;
pub mod editorial_view;
pub mod grid_view;
pub mod shield_banner;
pub mod url_hover;

use ecclesiamail_core::MailboxRole;
use ecclesiamail_sync::dossier::RelationshipCadence;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::{AppStore, ComposerOpenMode, ConversationMessage, ReaderMode, WorkspaceSection};
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, animate_structural_layout,
    dialog_card, dismissible_dialog, dynamic_icon, icon, opaque_canvas, ui_avatar_tinted, ui_badge,
    ui_button, ui_empty_state, ui_hover_card, ui_icon_button, ui_menu, ui_menu_item,
    ui_menu_separator, ui_separator, ui_tab, ui_tabs, ui_textarea, with_row_motion,
};

use self::attachment_preview::{attachment_preview_sheet, attachment_strip};
use self::editorial_view::editorial_reader_view;
use self::grid_view::render_native_email_doc;
use self::shield_banner::shield_banner_view;
use self::url_hover::url_hover_pill;

/// Renders the right-hand email reading pane on a strictly opaque reading canvas.
pub fn email_viewport(store: AppStore) -> impl IntoElement {
    let surface_override = move || {
        let tid = store.selected_thread_id.get()?;
        Some(store.effective_surface_mode(&tid) == ecclesiamail_renderer::SurfaceMode::Light)
    };

    opaque_canvas(
        view().flex_1().min_w(px(0.0)).overflow_hidden(),
        surface_override,
    )
    .test_id("email-viewport")
    .child(viewport_header(store))
    .child(ui_separator())
    .child(
        scroll()
            .flex_1()
            .min_h(px(0.0))
            .w_full()
            .min_w(px(0.0))
            .child(
                view()
                    .w_full()
                    .min_w(px(0.0))
                    .p_6()
                    .gap_4()
                    .child(dynamic(move || {
                        let _rev = store.image_revision.get();
                        let Some(tid) = store.selected_thread_id.get() else {
                            return ui_empty_state(
                                UiIcon::MailOpen,
                                move || SharedString::from(t!("triage.select_thread_hint")),
                                move || {
                                    SharedString::from(t!(
                                        "triage.shortcuts_hint",
                                        palette = key_label("mod+k")
                                    ))
                                },
                            )
                            .into_element();
                        };
                        // Subscribe to message-count changes on the selected thread so inline
                        // replies immediately appear in the stacked conversation view.
                        let _thread_sig = store.threads.with(|rows| {
                            rows.iter()
                                .find(|r| r.thread_id == tid)
                                .map(|r| (r.message_count, r.timestamp_ms))
                        });
                        let mode = store.reader_mode.get();
                        let surface = store.effective_surface_mode(&tid);
                        let blind_loaded = store.blind_images_loaded.with(|set| set.contains(&tid));
                        let unsubscribe_target = store.one_click_unsubscribe_target(&tid);

                        let rendered = store
                            .backend
                            .with(|opt| opt.as_ref().and_then(|b| b.render_thread(&tid, surface)));
                        let Some(rendered) = rendered else {
                            return ui_empty_state(
                                UiIcon::MailOpen,
                                move || SharedString::from(t!("viewport.empty_body")),
                                move || {
                                    SharedString::from(t!(
                                        "triage.shortcuts_hint",
                                        palette = key_label("mod+k")
                                    ))
                                },
                            )
                            .into_element();
                        };

                        let row_meta = store.threads.with_untracked(|rows| {
                            rows.iter().find(|r| r.thread_id == tid).cloned()
                        });
                        let conv = store.conversation_messages(&tid);
                        let subject_line = row_meta
                            .as_ref()
                            .map(|r| r.subject.to_string())
                            .unwrap_or_else(|| rendered.mime.subject.clone());

                        let mut subject_block = view().w_full().min_w(px(0.0)).gap_1().child(
                            text(subject_line)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD),
                        );
                        if conv.len() > 1 {
                            subject_block = subject_block.child(
                                text(t!(
                                    "viewport.conversation_messages",
                                    count = conv.len().to_string()
                                ))
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                            );
                        }

                        let mut body = view().w_full().min_w(px(0.0)).gap_4().child(subject_block);

                        // Render earlier conversation messages as collapsed-by-default cards.
                        if conv.len() > 1 {
                            let mut history = view().w_full().min_w(px(0.0)).gap_2();
                            for earlier in &conv[..conv.len() - 1] {
                                history = history.child(earlier_message_card(earlier));
                            }
                            body = body.child(history);
                        }

                        // Full metadata header for the latest message in the conversation.
                        let latest_meta = conv.last();
                        let sender_name = latest_meta
                            .map(|m| m.sender_name.to_string())
                            .or_else(|| row_meta.as_ref().map(|r| r.sender_name.to_string()))
                            .unwrap_or_else(|| {
                                rendered
                                    .mime
                                    .from
                                    .first()
                                    .and_then(|a| a.name.clone())
                                    .or_else(|| {
                                        rendered.mime.from.first().map(|a| a.address.clone())
                                    })
                                    .unwrap_or_default()
                            });
                        let sender_email = latest_meta
                            .map(|m| m.sender_email.to_string())
                            .or_else(|| row_meta.as_ref().map(|r| r.sender_email.to_string()))
                            .unwrap_or_else(|| {
                                rendered
                                    .mime
                                    .from
                                    .first()
                                    .map(|a| a.address.clone())
                                    .unwrap_or_default()
                            });
                        let date_label = latest_meta
                            .map(|m| m.date_label.to_string())
                            .or_else(|| row_meta.as_ref().map(|r| r.timestamp_label.to_string()))
                            .unwrap_or_default();
                        let to_recipients: Vec<String> = latest_meta
                            .map(|m| m.to_recipients.iter().map(ToString::to_string).collect())
                            .filter(|v: &Vec<String>| !v.is_empty())
                            .unwrap_or_else(|| {
                                rendered.mime.to.iter().map(|a| a.address.clone()).collect()
                            });
                        let cc_recipients: Vec<String> = latest_meta
                            .map(|m| m.cc_recipients.iter().map(ToString::to_string).collect())
                            .filter(|v: &Vec<String>| !v.is_empty())
                            .unwrap_or_else(|| {
                                rendered.mime.cc.iter().map(|a| a.address.clone()).collect()
                            });

                        body = body
                            .child(latest_message_header(
                                store,
                                sender_name,
                                sender_email,
                                date_label,
                                to_recipients,
                                cc_recipients,
                            ))
                            .child(shield_banner_view(
                                store,
                                tid.clone(),
                                &rendered.native_doc.shield,
                                &rendered.mime.auth_badges,
                                &rendered.native_doc.surface_hint,
                                surface,
                                blind_loaded,
                                unsubscribe_target,
                            ));

                        body = match mode {
                            ReaderMode::StructuredGrid => body.child(render_native_email_doc(
                                store,
                                tid.clone(),
                                &rendered.native_doc,
                                blind_loaded,
                            )),
                            ReaderMode::EditorialReader => body.child(editorial_reader_view(
                                store,
                                &rendered.editorial_doc,
                                surface,
                            )),
                        };

                        if !rendered.mime.attachments.is_empty() {
                            body = body.child(attachment_strip(store, &rendered.mime.attachments));
                        }

                        body = body.child(inline_quick_reply_box(store));

                        body.into_element()
                    })),
            ),
    )
    .child(
        view()
            .w_full()
            .min_w(px(0.0))
            .px_4()
            .pb_3()
            .child(url_hover_pill(store)),
    )
    .child(attachment_preview_sheet(store))
    .child(raw_source_modal(store))
}

fn viewport_header(store: AppStore) -> impl IntoElement {
    view()
        .w_full()
        .min_w(px(0.0))
        .px_4()
        .py_2()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_2()
        .bg(move || theme().background)
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .min_w(px(0.0))
                .gap_2()
                .child(when(
                    move || store.window_width.get() < 900.0,
                    move || {
                        ui_button(
                            move || SharedString::from(t!("viewport.back_to_list")),
                            ButtonVariant::Ghost,
                            ControlSize::Sm,
                            Some(UiIcon::ArrowLeft),
                            move || store.mobile_reader_open.set(false),
                        )
                        .test_id("viewport-back-btn")
                    },
                ))
                .child(when(
                    move || store.focus_mode.get(),
                    move || {
                        ui_button(
                            move || SharedString::from(t!("viewport.exit_focus")),
                            ButtonVariant::Outline,
                            ControlSize::Sm,
                            Some(UiIcon::Minimize),
                            move || store.toggle_focus_mode(),
                        )
                        .test_id("viewport-exit-focus-btn")
                    },
                ))
                .child(
                    ui_tabs()
                        .child(ui_tab(
                            move || SharedString::from(t!("viewport.mode_native")),
                            move || store.reader_mode.get() == ReaderMode::StructuredGrid,
                            move || store.reader_mode.set(ReaderMode::StructuredGrid),
                        ))
                        .child(ui_tab(
                            move || SharedString::from(t!("viewport.mode_editorial")),
                            move || store.reader_mode.get() == ReaderMode::EditorialReader,
                            move || store.reader_mode.set(ReaderMode::EditorialReader),
                        )),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .flex_wrap()
                .min_w(px(0.0))
                .gap_1p5()
                .child(ui_button(
                    move || SharedString::from(t!("command.reply")),
                    ButtonVariant::Secondary,
                    ControlSize::Sm,
                    Some(UiIcon::Reply),
                    move || store.open_composer(ComposerOpenMode::Reply),
                ))
                .child(ui_button(
                    move || SharedString::from(t!("command.reply_all")),
                    ButtonVariant::Ghost,
                    ControlSize::Sm,
                    Some(UiIcon::ReplyAll),
                    move || store.open_composer(ComposerOpenMode::ReplyAll),
                ))
                .child(ui_button(
                    move || SharedString::from(t!("command.forward")),
                    ButtonVariant::Ghost,
                    ControlSize::Sm,
                    Some(UiIcon::Forward),
                    move || store.open_composer(ComposerOpenMode::Forward),
                ))
                .child(
                    ui_icon_button(
                        UiIcon::Code,
                        move || Some(SharedString::from(t!("viewport.source_btn"))),
                        ControlSize::Sm,
                        move || store.raw_source_open.get(),
                        move || store.raw_source_open.update(|v| *v = !*v),
                    )
                    .test_id("viewport-raw-source-btn"),
                )
                .child(viewport_more_menu(store)),
        )
}

fn viewport_more_menu(store: AppStore) -> impl IntoElement {
    ui_menu(
        view()
            .test_id("viewport-more-btn")
            .min_h(px(26.0))
            .px_2()
            .flex_row()
            .items_center()
            .gap_1()
            .rounded(px(6.0))
            .border_curve(BorderCurve::Continuous)
            .label(move || SharedString::from(t!("viewport.more_actions")))
            .hover(|s| s.bg(move || theme().accent.opacity(0.75)))
            .active(|s| s.bg(move || theme().accent))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(icon(UiIcon::MoreHorizontal, 14.0, move || {
                theme().foreground
            }))
            .child(
                text(move || t!("viewport.more_actions"))
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(move || theme().foreground),
            ),
    )
    .child(ui_menu_item(
        move || SharedString::from(t!("viewport.print_btn")),
        Some(UiIcon::Printer),
        Some(SharedString::from(key_label("mod+p"))),
        move || store.print_active_thread(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("viewport.source_btn")),
        Some(UiIcon::Code),
        Some(SharedString::from(key_label("mod+u"))),
        move || store.raw_source_open.update(|v| *v = !*v),
    ))
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || SharedString::from(t!("viewport.open_dossier")),
        Some(UiIcon::Users),
        None,
        move || {
            animate_structural_layout();
            store.dossier_open.update(|v| *v = !*v);
        },
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("viewport.open_team_notes")),
        Some(UiIcon::MessageSquare),
        None,
        move || store.active_section.set(WorkspaceSection::TeamNotes),
    ))
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || SharedString::from(t!("triage.snooze")),
        Some(UiIcon::Clock),
        None,
        move || store.open_snooze_picker(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("triage.move_to")),
        Some(UiIcon::Folder),
        Some(SharedString::from("v")),
        move || store.open_move_to(),
    ))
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
            if store.active_mailbox.get_untracked() == MailboxRole::Spam {
                store.mark_not_spam_selected();
            } else {
                store.report_spam_selected();
            }
        },
    ))
    .child(ui_menu_separator())
    .child(ui_menu_item(
        move || {
            SharedString::from(if store.focus_mode.get() {
                t!("viewport.exit_focus")
            } else {
                t!("viewport.focus_mode")
            })
        },
        Some(UiIcon::Maximize),
        None,
        move || store.toggle_focus_mode(),
    ))
}

fn earlier_message_card(msg: &ConversationMessage) -> View {
    let expanded = signal(false);
    let seed = sender_avatar_seed(&msg.sender_email, &msg.sender_name);
    let initials = sender_initials(&msg.sender_name, &msg.sender_email);
    let sender_name = msg.sender_name.clone();
    let snippet = msg.snippet.clone();
    let date_label = msg.date_label.clone();
    let to_joined = msg
        .to_recipients
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    let cc_joined = msg
        .cc_recipients
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    let body_summary = msg.rendered_body_summary.clone();
    let date_detail = date_label.clone();
    let attachment_names = msg.attachments.clone();
    let a11y_label: SharedString = format!("{} - {}", msg.sender_name, msg.date_label).into();

    view()
        .w_full()
        .min_w(px(0.0))
        .rounded(px(8.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().card)
        .border_1()
        .border_color(move || theme().border)
        .child(with_row_motion(
            view()
                .focusable(true)
                .role(AccessibilityRole::Button)
                .label(a11y_label)
                .on_press(move || expanded.update(|v| *v = !*v))
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .py_2()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2p5()
                .rounded(px(8.0))
                .hover(|s| s.bg(move || theme().accent.opacity(0.45)))
                .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2p5()
                        .child(ui_avatar_tinted(initials, move || seed, 28.0))
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap_0p5()
                                .child(
                                    text(sender_name)
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(when(
                                    move || !expanded.get(),
                                    move || {
                                        text(snippet.clone())
                                            .number_of_lines(1)
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground)
                                    },
                                )),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(
                            text(date_label)
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(dynamic_icon(
                            move || {
                                if expanded.get() {
                                    UiIcon::ChevronDown
                                } else {
                                    UiIcon::ChevronRight
                                }
                            },
                            14.0,
                            move || theme().muted_foreground,
                        )),
                ),
        ))
        .child(when(expanded, move || {
            let to_line = to_joined.clone();
            let cc_line = cc_joined.clone();
            let date_str = date_detail.clone();
            let body_str = body_summary.clone();
            let atts = attachment_names.clone();
            view()
                .w_full()
                .min_w(px(0.0))
                .px_3()
                .pb_3()
                .gap_2()
                .child(ui_separator())
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .gap_0p5()
                        .children((!to_line.is_empty()).then(|| {
                            text(t!("viewport.to_line", recipients = to_line.as_str()))
                                .text_xs()
                                .text_color(move || theme().muted_foreground)
                        }))
                        .children((!cc_line.is_empty()).then(|| {
                            text(format!("{}: {cc_line}", t!("composer.cc")))
                                .text_xs()
                                .text_color(move || theme().muted_foreground)
                        }))
                        .child(
                            text(date_str)
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        ),
                )
                .child(
                    text(body_str)
                        .w_full()
                        .max_w(px(680.0))
                        .selectable(true)
                        .text_sm()
                        .line_height(px(21.0))
                        .text_color(move || theme().card_foreground),
                )
                .children((!atts.is_empty()).then(move || {
                    view().flex_row().flex_wrap().gap_1p5().children(
                        atts.into_iter().map(|fname| {
                            ui_badge(fname, BadgeTone::Neutral, Some(UiIcon::Paperclip))
                        }),
                    )
                }))
        }))
}

fn latest_message_header(
    store: AppStore,
    sender_name: String,
    sender_email: String,
    date_label: String,
    to_recipients: Vec<String>,
    cc_recipients: Vec<String>,
) -> View {
    let details_open = signal(false);
    let seed = sender_avatar_seed(&sender_email, &sender_name);
    let initials = sender_initials(&sender_name, &sender_email);
    let full_from = if sender_name.eq_ignore_ascii_case(&sender_email) || sender_name.is_empty() {
        sender_email.clone()
    } else {
        format!("{sender_name} <{sender_email}>")
    };
    let display_name: SharedString = if sender_name.is_empty() {
        sender_email.clone().into()
    } else {
        sender_name.into()
    };
    let email_for_card = sender_email.clone();
    let initials_for_card = initials.clone();
    let display_name_card = display_name.clone();
    let email_angle = t!("viewport.sender_address", email = sender_email);
    let to_joined = to_recipients.join(", ");
    let cc_joined = cc_recipients.join(", ");
    let date_detail = date_label.clone();

    let sender_trigger = ui_button(
        display_name,
        ButtonVariant::Ghost,
        ControlSize::Sm,
        None,
        move || {
            animate_structural_layout();
            store.dossier_open.set(true);
        },
    )
    .test_id("viewport-sender-card-trigger");

    let sender_with_card = ui_hover_card(sender_trigger).child(dynamic(move || {
        let dossier = store.build_dossier_for(&email_for_card);
        let cadence_key = match dossier.cadence {
            RelationshipCadence::Frequent => "dossier.cadence_daily",
            RelationshipCadence::Regular => "dossier.cadence_weekly",
            RelationshipCadence::Occasional => "dossier.cadence_occasional",
            _ => "dossier.cadence_first_contact",
        };
        let cadence_label = t!("dossier.cadence", cadence = t!(cadence_key));
        let summary_label = t!(
            "dossier.messages_summary",
            received = dossier.received_count.to_string(),
            sent = dossier.sent_count.to_string()
        );
        let recent_subjects: Vec<String> = dossier.recent_subjects.into_iter().take(3).collect();
        let attachment_count = dossier.shared_attachments.len();

        view()
            .test_id("sender-hover-card")
            .w(px(296.0))
            .p_3()
            .gap_2p5()
            .child(
                view()
                    .flex_row()
                    .items_center()
                    .gap_2p5()
                    .child(ui_avatar_tinted(
                        initials_for_card.clone(),
                        move || seed,
                        36.0,
                    ))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .gap_0p5()
                            .child(
                                text(display_name_card.clone())
                                    .number_of_lines(1)
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().popover_foreground),
                            )
                            .child(
                                text(email_for_card.clone())
                                    .number_of_lines(1)
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    ),
            )
            .child(
                view()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap_1p5()
                    .child(ui_badge(cadence_label, BadgeTone::Neutral, None))
                    .child(ui_badge(summary_label, BadgeTone::Neutral, None))
                    .children((attachment_count > 0).then(|| {
                        ui_badge(
                            t!(
                                "viewport.attachments_title",
                                count = attachment_count.to_string()
                            ),
                            BadgeTone::Neutral,
                            Some(UiIcon::Paperclip),
                        )
                    })),
            )
            .children((!recent_subjects.is_empty()).then(|| {
                view()
                    .gap_1()
                    .child(
                        text(move || t!("dossier.recent_subjects"))
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(move || theme().muted_foreground),
                    )
                    .children(recent_subjects.into_iter().map(|subj| {
                        text(subj)
                            .number_of_lines(1)
                            .text_xs()
                            .text_color(move || theme().popover_foreground)
                    }))
            }))
            .child(ui_separator())
            .child(ui_button(
                move || SharedString::from(t!("viewport.open_dossier")),
                ButtonVariant::Secondary,
                ControlSize::Sm,
                Some(UiIcon::Users),
                move || {
                    animate_structural_layout();
                    store.dossier_open.set(true);
                },
            ))
            .into_element()
    }));

    view()
        .w_full()
        .min_w(px(0.0))
        .gap_2()
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .gap_2p5()
                        .child(ui_avatar_tinted(initials, move || seed, 34.0))
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .flex_row()
                                .items_center()
                                .flex_wrap()
                                .gap_1p5()
                                .child(sender_with_card)
                                .child(
                                    text(email_angle)
                                        .min_w(px(0.0))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(date_label)
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if details_open.get() {
                                        t!("viewport.hide_details")
                                    } else {
                                        t!("viewport.show_details")
                                    })
                                },
                                ButtonVariant::Ghost,
                                ControlSize::Sm,
                                None,
                                move || details_open.update(|v| *v = !*v),
                            )
                            .test_id("viewport-header-details-btn"),
                        ),
                ),
        )
        .child(when(details_open, move || {
            let from_str = full_from.clone();
            let to_str = to_joined.clone();
            let cc_str = cc_joined.clone();
            let date_str = date_detail.clone();
            view()
                .w_full()
                .min_w(px(0.0))
                .ps(px(44.0))
                .py_1()
                .gap_1()
                .child(
                    text(t!("viewport.from_line", sender = from_str.as_str()))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .children((!to_str.is_empty()).then(|| {
                    text(t!("viewport.to_line", recipients = to_str.as_str()))
                        .text_xs()
                        .text_color(move || theme().muted_foreground)
                }))
                .children((!cc_str.is_empty()).then(|| {
                    text(format!("{}: {cc_str}", t!("composer.cc")))
                        .text_xs()
                        .text_color(move || theme().muted_foreground)
                }))
                .children((!date_str.is_empty()).then(|| {
                    text(date_str)
                        .text_xs()
                        .tabular_nums()
                        .text_color(move || theme().muted_foreground)
                }))
        }))
}

fn inline_quick_reply_box(store: AppStore) -> View {
    let quick_chips: [&'static str; 3] = [
        "composer.smart_reply_thanks",
        "composer.smart_reply_review",
        "composer.smart_reply_sounds_good",
    ];

    view()
        .w_full()
        .min_w(px(0.0))
        .pt_2()
        .gap_3()
        .child(ui_separator())
        .child(
            view()
                .test_id("inline-reply-box")
                .w_full()
                .min_w(px(0.0))
                .p_4()
                .gap_3()
                .rounded(px(10.0))
                .border_curve(BorderCurve::Continuous)
                .bg(move || theme().card)
                .border_1()
                .border_color(move || theme().border)
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .flex_wrap()
                        .gap_1p5()
                        .children(quick_chips.iter().map(|&key| {
                            ui_button(
                                move || SharedString::from(t!(key)),
                                ButtonVariant::Outline,
                                ControlSize::Sm,
                                None,
                                move || store.inline_reply_text.set(t!(key)),
                            )
                        })),
                )
                .child(
                    ui_textarea(
                        store.inline_reply_text,
                        move || SharedString::from(t!("viewport.inline_reply_placeholder")),
                        72.0,
                    )
                    .test_id("inline-reply-input"),
                )
                .child(
                    view()
                        .w_full()
                        .min_w(px(0.0))
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap_2()
                        .child(ui_button(
                            move || SharedString::from(t!("composer.pop_out")),
                            ButtonVariant::Ghost,
                            ControlSize::Sm,
                            Some(UiIcon::Maximize),
                            move || {
                                let existing = store.inline_reply_text.get_untracked();
                                store.open_composer(ComposerOpenMode::Reply);
                                if !existing.trim().is_empty() {
                                    store.draft_body.set(existing);
                                    store.inline_reply_text.set(String::new());
                                }
                            },
                        ))
                        .child(
                            ui_button(
                                move || SharedString::from(t!("viewport.inline_reply_send")),
                                ButtonVariant::Primary,
                                ControlSize::Sm,
                                Some(UiIcon::Send),
                                move || {
                                    let text = store.inline_reply_text.get_untracked();
                                    store.send_inline_reply(&text);
                                },
                            )
                            .test_id("inline-reply-send-btn"),
                        ),
                ),
        )
}

fn sender_initials(name: &str, email: &str) -> SharedString {
    let source = if name.trim().is_empty() { email } else { name };
    let mut chars = source
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.chars().next())
        .take(2)
        .map(|c| c.to_ascii_uppercase())
        .collect::<String>();
    if chars.is_empty() {
        chars.push('?');
    }
    chars.into()
}

fn sender_avatar_seed(email: &str, name: &str) -> u64 {
    let key = if !email.trim().is_empty() {
        email
    } else {
        name
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.trim().bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn raw_source_modal(store: AppStore) -> impl IntoElement {
    when(
        move || store.raw_source_open.get(),
        move || {
            let close = move || store.raw_source_open.set(false);
            dismissible_dialog(
                t!("viewport.source_title"),
                DialogPlacement::Centered { top: px(40.0) },
                close,
                dialog_card(
                    view()
                        .test_id("raw-source-modal")
                        .w(px(720.0))
                        .max_w(relative(1.0))
                        .max_h(px(560.0))
                        .p_5()
                        .gap_3()
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(icon(UiIcon::Code, 16.0, move || theme().primary))
                                        .child(
                                            text(move || t!("viewport.source_title"))
                                                .role(AccessibilityRole::Header)
                                                .text_base()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().popover_foreground),
                                        ),
                                )
                                .child(ui_icon_button(
                                    UiIcon::Close,
                                    move || Some(SharedString::from(t!("viewport.close"))),
                                    ControlSize::Sm,
                                    || false,
                                    close,
                                )),
                        )
                        .child(ui_separator())
                        .child(
                            scroll().h(px(420.0)).child(
                                text(move || {
                                    store
                                        .raw_source_for_selected()
                                        .unwrap_or_else(|| t!("viewport.empty_body"))
                                })
                                .selectable(true)
                                .font_family("JetBrains Mono, Consolas, monospace")
                                .text_xs()
                                .text_color(move || theme().foreground),
                            ),
                        ),
                ),
            )
        },
    )
}
