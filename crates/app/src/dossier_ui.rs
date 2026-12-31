//! Lazy Sender **Contact Dossier** drawer and searchable Contacts Directory wired directly to
//! [`ecclesiamail_sync::dossier::build_contact_dossier`] with RTL-safe logical borders and
//! localized cadence labels (zero raw `{:?}` enum Debug output).

use ecclesiamail_sync::dossier::RelationshipCadence;
use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DIALOG_BODY_PAD_X, DIALOG_CLOSE_DIAMETER,
    DIALOG_CORNER_GAP, UiIcon, dialog_close_inline_button, ui_avatar, ui_badge, ui_button, ui_card,
    ui_input, ui_nav_row, ui_section_header, ui_separator,
};

fn localized_cadence(cadence: RelationshipCadence) -> String {
    match cadence {
        RelationshipCadence::Frequent => t!("dossier.cadence_daily"),
        RelationshipCadence::Regular => t!("dossier.cadence_weekly"),
        RelationshipCadence::Occasional => t!("dossier.cadence_occasional"),
        _ => t!("dossier.cadence_first_contact"),
    }
}

/// Renders the slide-in Contact Dossier inspector drawer beside the reading pane.
pub fn dossier_drawer(store: AppStore) -> impl IntoElement {
    view()
        .test_id("contact-dossier-drawer")
        .w(px(288.0))
        .h_full()
        .bg(move || theme().sidebar)
        .border_s(px(1.0))
        .border_s_color(move || theme().border)
        .child(
            view()
                .min_h(px(DIALOG_CLOSE_DIAMETER + DIALOG_CORNER_GAP * 2.0))
                .ps(px(DIALOG_BODY_PAD_X))
                .pe(px(DIALOG_CORNER_GAP))
                .py(px(DIALOG_CORNER_GAP))
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    text(move || t!("dossier.title"))
                        .role(AccessibilityRole::Header)
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().sidebar_foreground),
                )
                .child(dialog_close_inline_button(move || {
                    store.dossier_open.set(false)
                })),
        )
        .child(ui_separator())
        .child(scroll().flex_1().child(dossier_body(store, None)))
}

/// Renders the full-width lazy Contacts Directory & Dossier workspace section.
pub fn contacts_section_view(store: AppStore) -> impl IntoElement {
    let contact_filter = signal(String::new());
    let selected_email = signal(None::<String>);

    let filtered_contacts = computed(move || {
        let needle = contact_filter.get().trim().to_ascii_lowercase();
        store
            .list_vault_contacts()
            .into_iter()
            .filter(|(email, name)| {
                needle.is_empty()
                    || email.to_ascii_lowercase().contains(&needle)
                    || name.to_ascii_lowercase().contains(&needle)
            })
            .collect::<Vec<_>>()
    });

    view()
        .test_id("contacts-view")
        .flex_1()
        .flex_row()
        .bg(move || theme().background)
        .child(
            view()
                .w(px(260.0))
                .h_full()
                .p_4()
                .gap_3()
                .bg(move || theme().sidebar)
                .border_e(px(1.0))
                .border_e_color(move || theme().border)
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            text(move || t!("nav.contacts"))
                                .role(AccessibilityRole::Header)
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().sidebar_foreground),
                        )
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if store.dav_syncing.get() {
                                        t!("dav.syncing_btn")
                                    } else {
                                        t!("dav.sync_carddav_btn")
                                    })
                                },
                                ButtonVariant::Outline,
                                ControlSize::Sm,
                                Some(UiIcon::Refresh),
                                move || store.sync_dav_accounts_now(),
                            )
                            .disabled(move || store.dav_syncing.get())
                            .test_id("contacts-sync-carddav-btn"),
                        ),
                )
                .child(
                    ui_input(
                        contact_filter,
                        move || SharedString::from(t!("dossier.directory_search")),
                        ControlSize::Sm,
                    )
                    .test_id("contacts-search-input"),
                )
                .child(scroll().flex_1().child(view().gap_1().child(each(
                    filtered_contacts,
                    |(email, _)| email.clone(),
                    move |entry, _| {
                        let email = entry.get_untracked().0;
                        let email_sel = email.clone();
                        let email_click = email;
                        let is_selected = computed(move || {
                            selected_email.with(|opt| opt.as_deref() == Some(email_sel.as_str()))
                        });
                        ui_nav_row(
                            UiIcon::Users,
                            move || SharedString::from(entry.get().1),
                            move || is_selected.get(),
                            || None,
                            move || selected_email.set(Some(email_click.clone())),
                        )
                    },
                )))),
        )
        .child(
            view()
                .flex_1()
                .p_6()
                .gap_4()
                .child(
                    text(move || t!("dossier.title"))
                        .role(AccessibilityRole::Header)
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().foreground),
                )
                .child(ui_separator())
                .child(
                    scroll()
                        .flex_1()
                        .child(dossier_body(store, Some(selected_email))),
                ),
        )
}

fn dossier_body(
    store: AppStore,
    explicit_email: Option<Signal<Option<String>>>,
) -> impl IntoElement {
    dynamic(move || {
        let sender_email = explicit_email
            .and_then(|sig| sig.get())
            .or_else(|| {
                store.selected_thread_id.get().and_then(|tid| {
                    store.threads.with_untracked(|rows| {
                        rows.iter()
                            .find(|r| r.thread_id == tid)
                            .map(|r| r.sender_email.to_string())
                    })
                })
            })
            .unwrap_or_else(|| "security@ecclesiamail.local".to_owned());

        let dossier = store.build_dossier_for(&sender_email);
        let name = dossier
            .display_name
            .clone()
            .unwrap_or_else(|| dossier.email.clone());
        let initials: String = name
            .split_whitespace()
            .filter_map(|p| p.chars().next())
            .take(2)
            .collect();
        let cadence_str = localized_cadence(dossier.cadence);

        view()
            .p_4()
            .gap_4()
            .child(
                ui_card()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .gap_3()
                            .child(ui_avatar(initials, 36.0))
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .child(
                                        text(name)
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(move || theme().card_foreground),
                                    )
                                    .child(
                                        text(dossier.email)
                                            .text_xs()
                                            .text_color(move || theme().muted_foreground),
                                    ),
                            ),
                    )
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .gap_2()
                            .child(ui_badge(
                                t!("dossier.cadence", cadence = cadence_str),
                                BadgeTone::Neutral,
                                Some(UiIcon::Clock),
                            ))
                            .child(ui_badge(
                                t!(
                                    "dossier.messages_summary",
                                    received = dossier.received_count.to_string(),
                                    sent = dossier.sent_count.to_string()
                                ),
                                BadgeTone::Neutral,
                                Some(UiIcon::Mail),
                            )),
                    ),
            )
            .child(
                ui_card()
                    .child(ui_section_header(move || {
                        SharedString::from(t!("dossier.recent_subjects"))
                    }))
                    .children(dossier.recent_subjects.into_iter().map(|subj| {
                        text(subj)
                            .text_xs()
                            .text_color(move || theme().card_foreground)
                    })),
            )
            .child(
                ui_card()
                    .child(ui_section_header(move || {
                        SharedString::from(t!("dossier.shared_attachments"))
                    }))
                    .children(dossier.shared_attachments.into_iter().map(|att| {
                        text(format!("{} ({} B)", att.filename, att.size_bytes))
                            .text_xs()
                            .tabular_nums()
                            .text_color(move || theme().card_foreground)
                    })),
            )
            .child(
                ui_card()
                    .child(ui_section_header(move || {
                        SharedString::from(t!("dossier.shared_events"))
                    }))
                    .children(dossier.shared_events.into_iter().map(|ev| {
                        text(ev.summary)
                            .text_xs()
                            .text_color(move || theme().card_foreground)
                    })),
            )
            .into_element()
    })
}
