//! Pure-Rust Dual-Mode Email Viewport coordinator combining stacked conversation history,
//! full collapsible message headers, quiet Privacy Shield, Mode A (`NativeGrid`), Mode B
//! (`EditorialReader`), inline quick reply, anchored URL safety hover pill, in-memory attachment
//! previewer, Print (`Ctrl+P`), and Show Original inspector (`Ctrl+U`).

pub mod attachment_preview;
pub mod editorial_view;
pub mod grid_view;
pub mod shield_banner;
pub mod url_hover;

use std::collections::BTreeSet;

use ecclesiamail_core::{MailboxRole, ProviderBrand, ReadingWidthMode, ThreadId};
use ecclesiamail_renderer::{SurfaceHint, SurfaceMode};
use ecclesiamail_sync::dossier::RelationshipCadence;
use nsh_base::{EditorLineNumbers, editor as nsh_code_editor, theme};
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;

use crate::crypto_bridge::MessageCryptoStatus;
use crate::find_in_message::find_in_message_bar;
use crate::state::{
    AppStore, ComposerOpenMode, ConversationMessage, ReaderMode, ThreadStyle, WorkspaceSection,
};
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, animate_structural_layout,
    dialog_body, dialog_card, dialog_close_button, dialog_header, dismissible_dialog, dynamic_icon,
    icon, opaque_canvas, provider_logo, ui_avatar_tinted, ui_badge, ui_button,
    ui_button_icon_sized, ui_empty_state, ui_hover_card, ui_icon_button, ui_icon_button_sized,
    ui_menu, ui_menu_item, ui_menu_separator, ui_separator, ui_tab, ui_tabs, ui_textarea,
    ui_tooltip, with_row_motion,
};

use self::attachment_preview::{attachment_preview_sheet, attachment_strip};
use self::editorial_view::editorial_reader_view;
use self::grid_view::render_native_email_doc_with_width;
use self::shield_banner::{shield_details_drawer_view, trust_header_dock_view};
use self::url_hover::url_hover_pill;

/// Renders the right-hand email reading pane on a strictly opaque reading canvas.
pub fn email_viewport(store: AppStore) -> impl IntoElement {
    let selected_thread_sig = computed(move || -> Option<(ThreadId, usize, i64, bool)> {
        let tid = store.selected_thread_id.get()?;
        store.threads.with(|rows| {
            rows.iter().find(|r| r.thread_id == tid).map(|r| {
                (
                    r.thread_id.clone(),
                    r.message_count,
                    r.timestamp_ms,
                    r.is_pinned,
                )
            })
        })
    });
    let theme_appearance = computed(move || store.theme_choice.with(|c| c.appearance));
    let selected_surface_override = computed(move || {
        let tid = store.selected_thread_id.get()?;
        store.surface_overrides.with(|map| map.get(&tid).copied())
    });
    let effective_surface = computed(move || -> Option<SurfaceMode> {
        let tid = store.selected_thread_id.get()?;
        if let Some(overridden) = selected_surface_override.get() {
            return Some(overridden);
        }
        if theme_appearance.get() == Appearance::Light {
            return Some(SurfaceMode::Light);
        }
        let preserve_light = store.backend.with(|opt| {
            opt.as_ref()
                .and_then(|b| b.render_thread(&tid, SurfaceMode::Dark))
                .is_some_and(|r| {
                    matches!(r.native_doc.surface_hint, SurfaceHint::PreserveLight { .. })
                })
        });
        Some(if preserve_light {
            SurfaceMode::Light
        } else {
            SurfaceMode::Dark
        })
    });
    let selected_blind_loaded = computed(move || {
        store
            .selected_thread_id
            .get()
            .is_some_and(|tid| store.blind_images_loaded.with(|set| set.contains(&tid)))
    });

    let surface_override = move || {
        effective_surface
            .get()
            .map(|mode| mode == SurfaceMode::Light)
    };

    opaque_canvas(
        view().flex_1().min_w(px(0.0)).overflow_hidden(),
        surface_override,
    )
    .test_id("email-viewport")
    .child(viewport_header(store))
    .child(ui_separator())
    .child(
        view()
            .w_full()
            .px_4()
            .pt_1p5()
            .items_end()
            .child(find_in_message_bar(store.find_in_message, move || {
                store
                    .selected_thread_id
                    .get()
                    .map(|tid| store.searchable_text_for_thread(&tid))
                    .unwrap_or_default()
            })),
    )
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
                        // Subscribe only to metadata changes on the selected thread so starring,
                        // archiving, syncing, or filtering unrelated threads never rebuilds the
                        // active reading pane.
                        let _thread_sig = selected_thread_sig.get();
                        let mode = store.reader_mode.get();
                        let thread_style = store.thread_style.get();
                        let reading_max_w = store.effective_reading_max_width_px();
                        let surface = effective_surface.get().unwrap_or(SurfaceMode::Dark);
                        let blind_loaded = selected_blind_loaded.get();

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
                        let unsubscribe_target = rendered
                            .mime
                            .list_unsubscribe
                            .as_ref()
                            .filter(|lu| lu.one_click_post)
                            .and_then(|lu| lu.https_urls.first().cloned());

                        let row_meta = store.threads.with_untracked(|rows| {
                            rows.iter().find(|r| r.thread_id == tid).cloned()
                        });
                        let conv = store.conversation_messages(&tid);
                        let subject_line = row_meta
                            .as_ref()
                            .map(|r| r.subject.to_string())
                            .unwrap_or_else(|| rendered.mime.subject.clone());

                        let mut subject_left = view().flex_1().min_w(px(0.0)).gap_1().child(
                            text(subject_line)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD),
                        );
                        let row_brand = row_meta
                            .as_ref()
                            .map_or(ProviderBrand::LocalVault, |r| r.provider_brand);
                        let row_account_email = row_meta
                            .as_ref()
                            .map(|r| r.account_email.clone())
                            .unwrap_or_default();
                        let row_is_pinned = row_meta.as_ref().is_some_and(|r| r.is_pinned);
                        let bimi_badge = store.bimi_badge_for_thread(&tid);
                        let crypto_report = store.crypto_report_for_thread(&tid);
                        let has_crypto_badge = crypto_report
                            .as_ref()
                            .is_some_and(|r| !matches!(r.status, MessageCryptoStatus::Unsigned));
                        if conv.len() > 1
                            || row_brand != ProviderBrand::LocalVault
                            || row_is_pinned
                            || bimi_badge.is_some()
                            || has_crypto_badge
                        {
                            let mut meta_bar = view().flex_row().flex_wrap().items_center().gap_2();
                            if let Some(badge) = bimi_badge {
                                let uri = badge.to_data_uri_shared();
                                let label = if badge.vmc_verified {
                                    t!(
                                        "bimi.verified_vmc_badge",
                                        brand = badge.brand_label.as_str()
                                    )
                                } else {
                                    t!(
                                        "bimi.verified_brand_badge",
                                        brand = badge.brand_label.as_str()
                                    )
                                };
                                meta_bar = meta_bar.child(
                                    view()
                                        .test_id("viewport-bimi-badge")
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(999.0))
                                        .bg(move || theme().muted.opacity(0.65))
                                        .child(
                                            image(ImageSrc::from(uri))
                                                .w(px(15.0))
                                                .h(px(15.0))
                                                .rounded_sm()
                                                .object_fit(ResizeMode::Contain)
                                                .accessibility_elements_hidden(true),
                                        )
                                        .child(
                                            text(label)
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(move || theme().foreground),
                                        ),
                                );
                            }
                            if let Some(report) = crypto_report
                                .filter(|r| !matches!(r.status, MessageCryptoStatus::Unsigned))
                            {
                                let tone = match report.status {
                                    MessageCryptoStatus::VerifiedEncrypted
                                    | MessageCryptoStatus::VerifiedSigned => BadgeTone::Encrypted,
                                    MessageCryptoStatus::EncryptedOnly => BadgeTone::Primary,
                                    MessageCryptoStatus::UntrustedSignature => BadgeTone::Warning,
                                    MessageCryptoStatus::DecryptionFailed(_) => BadgeTone::Danger,
                                    MessageCryptoStatus::Unsigned => BadgeTone::Neutral,
                                };
                                let label_key = report.status.label_key();
                                let proto_key = report.protocol.map(|p| p.label_key());
                                let detail_tip = report.detail.clone();
                                let badge = ui_badge(
                                    move || {
                                        let proto_suffix = proto_key
                                            .map(|k| format!(" ({})", t!(k)))
                                            .unwrap_or_default();
                                        SharedString::from(format!(
                                            "{}{}",
                                            t!(label_key),
                                            proto_suffix
                                        ))
                                    },
                                    tone,
                                    Some(UiIcon::Lock),
                                )
                                .test_id("viewport-crypto-badge");
                                if let Some(tip) = detail_tip {
                                    meta_bar = meta_bar.child(
                                        view()
                                            .tooltip(ui_tooltip(move || {
                                                SharedString::from(tip.clone())
                                            }))
                                            .child(badge),
                                    );
                                } else {
                                    meta_bar = meta_bar.child(badge);
                                }
                            }
                            if row_brand != ProviderBrand::LocalVault {
                                meta_bar = meta_bar.child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(999.0))
                                        .bg(move || theme().muted.opacity(0.65))
                                        .child(provider_logo(row_brand, 14.0))
                                        .child(
                                            text(if row_account_email.is_empty() {
                                                SharedString::from(row_brand.display_name())
                                            } else {
                                                row_account_email
                                            })
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground),
                                        ),
                                );
                            }
                            if row_is_pinned {
                                meta_bar = meta_bar.child(ui_badge(
                                    move || SharedString::from(t!("triage.pinned_badge")),
                                    BadgeTone::Primary,
                                    Some(UiIcon::Pin),
                                ));
                            }
                            if conv.len() > 1 {
                                meta_bar = meta_bar.child(
                                    text(t!(
                                        "viewport.conversation_messages",
                                        count = conv.len().to_string()
                                    ))
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                                );
                            }
                            subject_left = subject_left.child(meta_bar);
                        }

                        // Option A Inline Header Dock sits right-aligned on the subject/account row.
                        let trust_dock = trust_header_dock_view(
                            store,
                            tid.clone(),
                            &rendered.native_doc.shield,
                            &rendered.mime.auth_badges,
                            surface,
                            blind_loaded,
                            rendered.native_doc.view_in_browser_url.clone(),
                            unsubscribe_target,
                        );
                        let subject_block = view()
                            .w_full()
                            .min_w(px(0.0))
                            .flex_row()
                            .items_start()
                            .justify_between()
                            .gap_3()
                            .child(subject_left)
                            .child(trust_dock);

                        // Full metadata for the latest message in the conversation.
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

                        let latest_body_view: AnyElement = match mode {
                            ReaderMode::StructuredGrid => render_native_email_doc_with_width(
                                store,
                                tid.clone(),
                                &rendered.native_doc,
                                blind_loaded,
                                reading_max_w,
                            )
                            .into_element(),
                            ReaderMode::EditorialReader => {
                                editorial_reader_view(store, &rendered.editorial_doc, surface)
                                    .into_element()
                            }
                        };

                        if thread_style == ThreadStyle::Conversational {
                            let mut body = view()
                                .test_id("viewport-conversational-stream")
                                .w_full()
                                .min_w(px(0.0))
                                .gap_3p5()
                                .child(subject_block)
                                .child(shield_details_drawer_view(
                                    store,
                                    &rendered.native_doc.shield,
                                    &rendered.mime.auth_badges,
                                    &rendered.native_doc.surface_hint,
                                    blind_loaded,
                                ));

                            let participant_count = count_thread_participants(
                                &conv,
                                &sender_email,
                                &to_recipients,
                                &cc_recipients,
                            );
                            let show_bubble_headers = participant_count >= 3;

                            let mut stream = view().w_full().min_w(px(0.0)).gap_1();
                            let mut prev_day: Option<String> = None;
                            let mut prev_sender: Option<String> = None;

                            if conv.len() > 1 {
                                for earlier in &conv[..conv.len() - 1] {
                                    let day = earlier.date_group.to_string();
                                    let sender_key = earlier.sender_email.to_ascii_lowercase();
                                    let day_changed = prev_day.as_deref() != Some(day.as_str());
                                    if day_changed && !day.is_empty() {
                                        stream = stream.child(date_divider_pill(day.clone()));
                                    }
                                    let tight_follow = !day_changed
                                        && prev_sender.as_deref() == Some(sender_key.as_str());
                                    stream = stream.child(
                                        view()
                                            .w_full()
                                            .min_w(px(0.0))
                                            .pt(if day_changed || tight_follow {
                                                px(2.0)
                                            } else {
                                                px(8.0)
                                            })
                                            .child(conversational_earlier_bubble(
                                                store,
                                                earlier,
                                                show_bubble_headers,
                                            )),
                                    );
                                    prev_day = Some(day);
                                    prev_sender = Some(sender_key);
                                }
                            }

                            let latest_day = latest_meta
                                .map(|m| m.date_group.to_string())
                                .unwrap_or_default();
                            let latest_is_outbound = latest_meta.is_some_and(|m| m.is_outbound);
                            let latest_sender_key = sender_email.to_ascii_lowercase();
                            let latest_day_changed =
                                prev_day.as_deref() != Some(latest_day.as_str());
                            if latest_day_changed && !latest_day.is_empty() {
                                stream = stream.child(date_divider_pill(latest_day));
                            }
                            let latest_tight = !latest_day_changed
                                && prev_sender.as_deref() == Some(latest_sender_key.as_str());

                            stream = stream.child(
                                view()
                                    .w_full()
                                    .min_w(px(0.0))
                                    .pt(if latest_day_changed || latest_tight {
                                        px(2.0)
                                    } else {
                                        px(8.0)
                                    })
                                    .child(conversational_latest_bubble(
                                        store,
                                        sender_name,
                                        sender_email,
                                        date_label,
                                        to_recipients,
                                        cc_recipients,
                                        latest_is_outbound,
                                        show_bubble_headers,
                                        latest_body_view,
                                        (!rendered.mime.attachments.is_empty()).then(|| {
                                            attachment_strip(store, &rendered.mime.attachments)
                                                .into_element()
                                        }),
                                    )),
                            );

                            body = body.child(stream).child(inline_quick_reply_box(store));
                            return body.into_element();
                        }

                        let mut body = view()
                            .test_id("viewport-stacked-stream")
                            .w_full()
                            .min_w(px(0.0))
                            .gap_4()
                            .child(subject_block);

                        // Render earlier conversation messages as collapsed-by-default cards.
                        if conv.len() > 1 {
                            let mut history = view().w_full().min_w(px(0.0)).gap_2();
                            for earlier in &conv[..conv.len() - 1] {
                                history = history.child(earlier_message_card(store, earlier));
                            }
                            body = body.child(history);
                        }

                        body = body
                            .child(latest_message_header(
                                store,
                                sender_name,
                                sender_email,
                                date_label,
                                to_recipients,
                                cc_recipients,
                            ))
                            .child(shield_details_drawer_view(
                                store,
                                &rendered.native_doc.shield,
                                &rendered.mime.auth_badges,
                                &rendered.native_doc.surface_hint,
                                blind_loaded,
                            ))
                            .child(latest_body_view);

                        if !rendered.mime.attachments.is_empty() {
                            body = body.child(attachment_strip(store, &rendered.mime.attachments));
                        }

                        body = body.child(inline_quick_reply_box(store));

                        body.into_element()
                    })),
            ),
    )
    .child(url_hover_pill(store))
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
                            ControlSize::Md,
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
                            ControlSize::Md,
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
                .child(ui_button_icon_sized(
                    move || SharedString::from(t!("command.reply")),
                    ButtonVariant::Secondary,
                    ControlSize::Md,
                    Some(UiIcon::Reply),
                    20.0,
                    move || store.open_composer(ComposerOpenMode::Reply),
                ))
                .child(ui_button_icon_sized(
                    move || SharedString::from(t!("command.reply_all")),
                    ButtonVariant::Ghost,
                    ControlSize::Md,
                    Some(UiIcon::ReplyAll),
                    20.0,
                    move || store.open_composer(ComposerOpenMode::ReplyAll),
                ))
                .child(ui_button_icon_sized(
                    move || SharedString::from(t!("command.forward")),
                    ButtonVariant::Ghost,
                    ControlSize::Md,
                    Some(UiIcon::Forward),
                    20.0,
                    move || store.open_composer(ComposerOpenMode::Forward),
                ))
                .child(
                    ui_icon_button_sized(
                        UiIcon::Search,
                        20.0,
                        move || Some(SharedString::from(t!("command.find_in_message"))),
                        ControlSize::Md,
                        move || store.find_in_message.with(|f| f.open),
                        move || store.open_find_in_message(),
                    )
                    .test_id("viewport-find-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::ExternalLink,
                        20.0,
                        move || Some(SharedString::from(t!("command.popout_reader"))),
                        ControlSize::Md,
                        || false,
                        move || {
                            if let Some(tid) = store.selected_thread_id.get_untracked() {
                                store.open_popout_reader(tid);
                            }
                        },
                    )
                    .test_id("viewport-popout-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Code,
                        20.0,
                        move || Some(SharedString::from(t!("viewport.source_btn"))),
                        ControlSize::Md,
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
            .min_h(px(32.0))
            .px_2()
            .flex_row()
            .items_center()
            .gap_1p5()
            .rounded(px(6.0))
            .border_curve(BorderCurve::Continuous)
            .label(move || SharedString::from(t!("viewport.more_actions")))
            .hover(|s| s.bg(move || theme().accent.opacity(0.75)))
            .active(|s| s.bg(move || theme().accent))
            .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
            .child(icon(UiIcon::MoreHorizontal, 28.0, move || {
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
        move || SharedString::from(t!("command.find_in_message")),
        Some(UiIcon::Search),
        Some(SharedString::from(key_label("mod+f"))),
        move || store.open_find_in_message(),
    ))
    .child(ui_menu_item(
        move || SharedString::from(t!("command.popout_reader")),
        Some(UiIcon::ExternalLink),
        None,
        move || {
            if let Some(tid) = store.selected_thread_id.get_untracked() {
                store.open_popout_reader(tid);
            }
        },
    ))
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

fn earlier_message_card(store: AppStore, msg: &ConversationMessage) -> View {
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
                        .child(
                            view()
                                .w_full()
                                .min_w(px(0.0))
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(view().flex_1().min_w(px(0.0)).children(
                                    (!to_line.is_empty()).then(|| {
                                        text(t!("viewport.to_line", recipients = to_line.as_str()))
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground)
                                    }),
                                ))
                                .child(
                                    text(date_str)
                                        .flex_shrink(0.0)
                                        .text_xs()
                                        .tabular_nums()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .children((!cc_line.is_empty()).then(|| {
                            text(format!("{}: {cc_line}", t!("composer.cc")))
                                .text_xs()
                                .text_color(move || theme().muted_foreground)
                        })),
                )
                .child(
                    text(body_str)
                        .w_full()
                        .max_w(move || -> Length {
                            if store.reading_width.get() == ReadingWidthMode::Full {
                                relative(1.0).into()
                            } else {
                                px(store.effective_reading_max_width_px().unwrap_or(680.0)).into()
                            }
                        })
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
                .child(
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
                                .children((!to_str.is_empty()).then(|| {
                                    text(t!("viewport.to_line", recipients = to_str.as_str()))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground)
                                })),
                        )
                        .children((!date_str.is_empty()).then(|| {
                            text(date_str)
                                .flex_shrink(0.0)
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground)
                        })),
                )
                .children((!cc_str.is_empty()).then(|| {
                    text(format!("{}: {cc_str}", t!("composer.cc")))
                        .text_xs()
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
                            ControlSize::Md,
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
                                ControlSize::Md,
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

fn canonical_participant_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr = if let (Some(start), Some(end)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && end > start + 1
    {
        &trimmed[start + 1..end]
    } else {
        trimmed
    };
    let normalized = addr.trim().to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

fn count_thread_participants(
    conv: &[ConversationMessage],
    latest_sender_email: &str,
    latest_to: &[String],
    latest_cc: &[String],
) -> usize {
    let mut set = BTreeSet::new();
    for msg in conv {
        if let Some(addr) = canonical_participant_key(msg.sender_email.as_ref()) {
            set.insert(addr);
        }
        for r in &msg.to_recipients {
            if let Some(addr) = canonical_participant_key(r.as_ref()) {
                set.insert(addr);
            }
        }
        for r in &msg.cc_recipients {
            if let Some(addr) = canonical_participant_key(r.as_ref()) {
                set.insert(addr);
            }
        }
    }
    if let Some(addr) = canonical_participant_key(latest_sender_email) {
        set.insert(addr);
    }
    for r in latest_to.iter().chain(latest_cc.iter()) {
        if let Some(addr) = canonical_participant_key(r) {
            set.insert(addr);
        }
    }
    set.len()
}

fn sender_tooltip_text(sender_name: &str, sender_email: &str) -> SharedString {
    if sender_name.trim().is_empty() {
        SharedString::from(t!("viewport.from_line", sender = sender_email))
    } else if sender_email.trim().is_empty() || sender_name.eq_ignore_ascii_case(sender_email) {
        SharedString::from(t!("viewport.from_line", sender = sender_name))
    } else {
        let combined = format!("{sender_name} <{sender_email}>");
        SharedString::from(t!("viewport.from_line", sender = combined.as_str()))
    }
}

fn outbound_bubble_bg() -> AdaptiveColor {
    let card = theme().card;
    let primary = theme().primary;
    AdaptiveColor::new(
        card.light.mix_oklab(primary.light, 0.11),
        card.dark.mix_oklab(primary.dark, 0.18),
    )
}

fn outbound_bubble_border() -> AdaptiveColor {
    let border = theme().border;
    let primary = theme().primary;
    AdaptiveColor::new(
        border.light.mix_oklab(primary.light, 0.34),
        border.dark.mix_oklab(primary.dark, 0.42),
    )
}

fn bubble_shell(is_outbound: bool) -> View {
    let base = view()
        .max_w(relative(0.84))
        .min_w(px(240.0))
        .border_1()
        .rounded_ss(px(16.0))
        .rounded_se(px(16.0));
    if is_outbound {
        base.self_end()
            .rounded_es(px(16.0))
            .rounded_ee(px(0.0))
            .bg(outbound_bubble_bg)
            .border_color(outbound_bubble_border)
    } else {
        base.self_start()
            .rounded_ee(px(16.0))
            .rounded_es(px(0.0))
            .bg(move || theme().card)
            .border_color(move || theme().border)
    }
}

fn date_divider_pill(label: String) -> View {
    view()
        .w_full()
        .py_1p5()
        .items_center()
        .justify_center()
        .child(
            view()
                .px_3()
                .py_0p5()
                .rounded_full()
                .bg(move || theme().muted.opacity(0.85))
                .child(
                    text(label)
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || theme().muted_foreground),
                ),
        )
}

fn conversational_earlier_bubble(
    store: AppStore,
    msg: &ConversationMessage,
    show_header: bool,
) -> View {
    let expanded = signal(false);
    let is_outbound = msg.is_outbound;
    let seed = sender_avatar_seed(&msg.sender_email, &msg.sender_name);
    let initials = sender_initials(&msg.sender_name, &msg.sender_email);
    let sender_name = msg.sender_name.clone();
    let snippet = msg.snippet.clone();
    let date_label = msg.date_label.clone();
    let date_open = date_label.clone();
    let hover_tip = sender_tooltip_text(msg.sender_name.as_ref(), msg.sender_email.as_ref());
    let hover_tip_open = hover_tip.clone();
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
    let attachment_names = msg.attachments.clone();
    let a11y_label: SharedString = format!("{} - {}", msg.sender_name, msg.date_label).into();

    let header_row = when(
        move || !expanded.get() || show_header,
        move || {
            let sender_name = sender_name.clone();
            let snippet = snippet.clone();
            let date_label = date_label.clone();
            let initials = initials.clone();
            let a11y_label = a11y_label.clone();
            let hover_tip = hover_tip.clone();
            with_row_motion(
                view()
                    .focusable(true)
                    .role(AccessibilityRole::Button)
                    .label(a11y_label)
                    .tooltip(ui_tooltip(move || hover_tip.clone()))
                    .on_press(move || expanded.update(|v| *v = !*v))
                    .w_full()
                    .min_w(px(0.0))
                    .px_3()
                    .py_2()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .rounded_ss(px(15.0))
                    .rounded_se(px(15.0))
                    .hover(|s| s.bg(move || theme().accent.opacity(0.32)))
                    .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .children(
                                show_header.then(|| ui_avatar_tinted(initials, move || seed, 22.0)),
                            )
                            .children(show_header.then(|| {
                                text(sender_name)
                                    .flex_shrink(0.0)
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || {
                                        if is_outbound {
                                            theme().primary
                                        } else {
                                            theme().card_foreground
                                        }
                                    })
                            }))
                            .child(when(
                                move || !expanded.get(),
                                move || {
                                    text(snippet.clone())
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .number_of_lines(1)
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground)
                                },
                            )),
                    )
                    .child(
                        view()
                            .flex_shrink(0.0)
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .child(when(
                                move || !expanded.get(),
                                move || {
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            text(date_label.clone())
                                                .text_xs()
                                                .tabular_nums()
                                                .text_color(move || theme().muted_foreground),
                                        )
                                        .children(is_outbound.then(|| {
                                            icon(UiIcon::Check, 15.0, move || theme().primary)
                                        }))
                                },
                            ))
                            .child(when(expanded, move || {
                                text(move || t!("viewport.collapse"))
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground)
                            }))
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
            )
        },
    );

    view().w_full().min_w(px(0.0)).child(
        bubble_shell(is_outbound)
            .test_id(if show_header {
                "conv-bubble-group"
            } else {
                "conv-bubble-direct"
            })
            .child(header_row)
            .child(when(expanded, move || {
                let to_line = to_joined.clone();
                let cc_line = cc_joined.clone();
                let date_str = date_open.clone();
                let body_str = body_summary.clone();
                let atts = attachment_names.clone();
                let tip = hover_tip_open.clone();

                let meta_bar = view()
                    .w_full()
                    .min_w(px(0.0))
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .tooltip(ui_tooltip(move || tip.clone()))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .children((!to_line.is_empty()).then(|| {
                                text(t!("viewport.to_line", recipients = to_line.as_str()))
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground)
                            })),
                    )
                    .child(
                        view()
                            .flex_shrink(0.0)
                            .flex_row()
                            .items_center()
                            .gap_1()
                            .child(
                                text(date_str)
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                            )
                            .children(
                                is_outbound
                                    .then(|| icon(UiIcon::Check, 15.0, move || theme().primary)),
                            )
                            .children((!show_header).then(|| {
                                ui_icon_button(
                                    UiIcon::ChevronDown,
                                    move || Some(SharedString::from(t!("viewport.collapse"))),
                                    ControlSize::Sm,
                                    || false,
                                    move || expanded.set(false),
                                )
                            })),
                    );

                view()
                    .w_full()
                    .min_w(px(0.0))
                    .px_3()
                    .pt(if show_header { px(0.0) } else { px(8.0) })
                    .pb_3()
                    .gap_2()
                    .children(show_header.then(ui_separator))
                    .child(meta_bar)
                    .children((!cc_line.is_empty()).then(|| {
                        text(format!("{}: {cc_line}", t!("composer.cc")))
                            .text_xs()
                            .text_color(move || theme().muted_foreground)
                    }))
                    .child(
                        text(body_str)
                            .w_full()
                            .max_w(move || -> Length {
                                if store.reading_width.get() == ReadingWidthMode::Full {
                                    relative(1.0).into()
                                } else {
                                    px(store.effective_reading_max_width_px().unwrap_or(680.0))
                                        .into()
                                }
                            })
                            .selectable(true)
                            .text_sm()
                            .line_height(px(21.0))
                            .text_color(move || theme().card_foreground),
                    )
                    .children((!atts.is_empty()).then(move || {
                        view()
                            .flex_row()
                            .flex_wrap()
                            .gap_1p5()
                            .children(atts.into_iter().map(|fname| {
                                ui_badge(fname, BadgeTone::Neutral, Some(UiIcon::Paperclip))
                            }))
                    }))
            })),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "conversational latest bubble composes full message metadata and body element"
)]
fn conversational_latest_bubble(
    store: AppStore,
    sender_name: String,
    sender_email: String,
    date_label: String,
    to_recipients: Vec<String>,
    cc_recipients: Vec<String>,
    is_outbound: bool,
    show_header: bool,
    body_element: AnyElement,
    attachments_element: Option<AnyElement>,
) -> View {
    let details_open = signal(false);
    let seed = sender_avatar_seed(&sender_email, &sender_name);
    let initials = sender_initials(&sender_name, &sender_email);
    let display_name: SharedString = if sender_name.is_empty() {
        sender_email.clone().into()
    } else {
        sender_name.clone().into()
    };
    let full_from = if sender_name.eq_ignore_ascii_case(&sender_email) || sender_name.is_empty() {
        sender_email.clone()
    } else {
        format!("{sender_name} <{sender_email}>")
    };
    let hover_tip = sender_tooltip_text(&sender_name, &sender_email);
    let hover_tip_meta = hover_tip.clone();
    let to_joined = to_recipients.join(", ");
    let cc_joined = cc_recipients.join(", ");
    let date_meta = date_label.clone();

    let mut bubble = bubble_shell(is_outbound)
        .test_id(if show_header {
            "conv-latest-bubble-group"
        } else {
            "conv-latest-bubble-direct"
        })
        .p_3p5()
        .gap_2p5();

    if show_header {
        bubble = bubble
            .child(
                view()
                    .w_full()
                    .min_w(px(0.0))
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .tooltip(ui_tooltip(move || hover_tip.clone()))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(ui_avatar_tinted(initials, move || seed, 24.0))
                            .child(
                                ui_button(
                                    display_name,
                                    ButtonVariant::Ghost,
                                    ControlSize::Sm,
                                    None,
                                    move || {
                                        animate_structural_layout();
                                        store.dossier_open.set(true);
                                    },
                                )
                                .test_id("viewport-sender-card-trigger"),
                            ),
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
            )
            .child(ui_separator());
    }

    bubble = bubble
        .child(
            view()
                .w_full()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .tooltip(ui_tooltip(move || hover_tip_meta.clone()))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .children((!to_joined.is_empty()).then(|| {
                            text(t!("viewport.to_line", recipients = to_joined.as_str()))
                                .text_xs()
                                .text_color(move || theme().muted_foreground)
                        })),
                )
                .child(
                    view()
                        .flex_shrink(0.0)
                        .flex_row()
                        .items_center()
                        .gap_1p5()
                        .child(
                            text(date_meta)
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                        )
                        .children(
                            is_outbound.then(|| icon(UiIcon::Check, 15.0, move || theme().primary)),
                        )
                        .children((!show_header).then(|| {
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
                            .test_id("viewport-header-details-btn")
                        })),
                ),
        )
        .child(when(details_open, move || {
            let from_str = full_from.clone();
            let cc_str = cc_joined.clone();
            view()
                .w_full()
                .min_w(px(0.0))
                .py_1()
                .gap_1()
                .child(
                    text(t!("viewport.from_line", sender = from_str.as_str()))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                )
                .children((!cc_str.is_empty()).then(|| {
                    text(format!("{}: {cc_str}", t!("composer.cc")))
                        .text_xs()
                        .text_color(move || theme().muted_foreground)
                }))
        }))
        .child(body_element)
        .children(attachments_element);

    view().w_full().min_w(px(0.0)).child(bubble)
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
                        .child(dialog_close_button(close))
                        .child(dialog_header(
                            view()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(icon(UiIcon::Code, 19.0, move || theme().primary))
                                .child(
                                    text(move || t!("viewport.source_title"))
                                        .role(AccessibilityRole::Header)
                                        .text_base()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(move || theme().popover_foreground),
                                ),
                        ))
                        .child(ui_separator())
                        .child(
                            view()
                                .w_full()
                                .h(px(420.0))
                                .p_2()
                                .bg(move || theme().background)
                                .child(
                                    nsh_code_editor()
                                        .w_full()
                                        .flex_1()
                                        .read_only(true)
                                        .line_numbers(EditorLineNumbers::Lines)
                                        .soft_wrap(true)
                                        .folding(false)
                                        .active_line(false)
                                        .indent_guides(false)
                                        .font_family(Some(SharedString::from(
                                            "JetBrains Mono, Consolas, monospace",
                                        )))
                                        .font_size(px(12.0))
                                        .line_height(px(18.0))
                                        .value(move || {
                                            Some(SharedString::from(
                                                store
                                                    .raw_source_for_selected()
                                                    .unwrap_or_else(|| t!("viewport.empty_body")),
                                            ))
                                        }),
                                ),
                        ),
                ),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecclesiamail_core::MessageId;

    fn sample_msg(
        sender: &'static str,
        to: &[&'static str],
        cc: &[&'static str],
    ) -> ConversationMessage {
        ConversationMessage {
            message_id: MessageId::new("m1"),
            sender_name: SharedString::from(sender),
            sender_email: SharedString::from(sender),
            to_recipients: to.iter().map(|s| SharedString::from(*s)).collect(),
            cc_recipients: cc.iter().map(|s| SharedString::from(*s)).collect(),
            date_label: SharedString::from("8:21 AM"),
            date_ms: 0,
            date_group: SharedString::from("Today"),
            is_outbound: false,
            snippet: SharedString::from("Hello"),
            is_latest: false,
            rendered_body_summary: SharedString::from("Hello"),
            attachments: Vec::new(),
            raw_index: 0,
        }
    }

    #[test]
    fn participant_count_distinguishes_direct_two_person_from_group_threads() {
        let direct = vec![
            sample_msg(
                "alerts@example.org",
                &["Local Inbox <me@ecclesiamail.local>"],
                &[],
            ),
            sample_msg(
                "me@ecclesiamail.local",
                &["Billing Notice <alerts@example.org>"],
                &[],
            ),
        ];
        assert_eq!(
            count_thread_participants(
                &direct,
                "me@ecclesiamail.local",
                &["Billing Notice <alerts@example.org>".to_owned()],
                &[]
            ),
            2
        );

        let group = vec![
            sample_msg(
                "alerts@example.org",
                &["me@ecclesiamail.local", "security@ecclesiamail.local"],
                &[],
            ),
            sample_msg(
                "security@ecclesiamail.local",
                &["me@ecclesiamail.local", "alerts@example.org"],
                &[],
            ),
        ];
        assert_eq!(
            count_thread_participants(
                &group,
                "me@ecclesiamail.local",
                &["security@ecclesiamail.local".to_owned()],
                &["alerts@example.org".to_owned()]
            ),
            3
        );
    }
}
