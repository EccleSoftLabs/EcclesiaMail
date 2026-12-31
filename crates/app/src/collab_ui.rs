//! Lazy Live Shared Drafting (`ecclesiamail_sync::collab::SharedDraftSession`) and isolated
//! Internal Team Notes ("Internal Only - Never Sent").

use nsh_base::theme;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, icon, ui_badge, ui_button, ui_card, ui_input,
    ui_section_header, ui_separator, ui_textarea,
};

/// Renders the lazy-mounted Live Shared Drafting and Internal Team Notes view.
pub fn collab_view(store: AppStore) -> impl IntoElement {
    let note_draft = signal(String::new());
    let delta_addition = signal(String::new());

    view()
        .test_id("collab-view")
        .flex_1()
        .bg(move || theme().background)
        .p_6()
        .gap_4()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(icon(UiIcon::MessageSquare, 18.0, move || theme().primary))
                        .child(
                            text(move || t!("collab.title"))
                                .role(AccessibilityRole::Header)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        ),
                )
                .child(
                    ui_badge(
                        move || SharedString::from(t!("collab.internal_badge")),
                        BadgeTone::Encrypted,
                        Some(UiIcon::Lock),
                    )
                    .test_id("internal-only-badge"),
                ),
        )
        .child(ui_separator())
        .child(
            scroll().flex_1().child(
                view()
                    .gap_4()
                    .child(
                        ui_card()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .child(ui_section_header(move || {
                                        SharedString::from(t!("collab.shared_draft_title"))
                                    }))
                                    .child(ui_badge(
                                        move || {
                                            SharedString::from(t!(
                                                "collab.synced_status",
                                                epoch = store.shared_draft_epoch.get().to_string()
                                            ))
                                        },
                                        BadgeTone::Success,
                                        Some(UiIcon::Check),
                                    )),
                            )
                            .child(
                                text(move || store.shared_draft_text.get())
                                    .selectable(true)
                                    .text_sm()
                                    .text_color(move || theme().card_foreground),
                            )
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        ui_input(
                                            delta_addition,
                                            move || {
                                                SharedString::from(t!("collab.note_placeholder"))
                                            },
                                            ControlSize::Md,
                                        )
                                        .test_id("collab-delta-input")
                                        .flex_1(),
                                    )
                                    .child(ui_button(
                                        move || SharedString::from(t!("collab.sync_delta")),
                                        ButtonVariant::Primary,
                                        ControlSize::Md,
                                        Some(UiIcon::Refresh),
                                        move || {
                                            let add = delta_addition.get_untracked();
                                            let text_to_add = if add.trim().is_empty() {
                                                " [peer edit synced]".to_owned()
                                            } else {
                                                format!(" {add}")
                                            };
                                            store.sync_shared_draft_delta(&text_to_add);
                                            delta_addition.set(String::new());
                                        },
                                    )),
                            ),
                    )
                    .child(
                        ui_card()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .child(ui_section_header(move || {
                                        SharedString::from(t!("collab.notes_title"))
                                    }))
                                    .child(ui_badge(
                                        move || SharedString::from(t!("collab.internal_badge")),
                                        BadgeTone::Warning,
                                        Some(UiIcon::Shield),
                                    )),
                            )
                            .child(
                                ui_textarea(
                                    note_draft,
                                    move || SharedString::from(t!("collab.note_placeholder")),
                                    72.0,
                                )
                                .test_id("team-note-input"),
                            )
                            .child(
                                view().flex_row().justify_end().child(
                                    ui_button(
                                        move || SharedString::from(t!("collab.add_note")),
                                        ButtonVariant::Primary,
                                        ControlSize::Md,
                                        Some(UiIcon::Plus),
                                        move || {
                                            let content = note_draft.get_untracked();
                                            store.add_team_note(&content);
                                            note_draft.set(String::new());
                                        },
                                    )
                                    .test_id("add-team-note-btn"),
                                ),
                            )
                            .child(each(
                                store.team_notes,
                                |n| n.note_id.clone(),
                                move |note, _| {
                                    view()
                                        .p_3()
                                        .gap_1()
                                        .rounded(px(8.0))
                                        .bg(move || theme().muted)
                                        .child(
                                            text(move || note.get().author_email)
                                                .text_xs()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().muted_foreground),
                                        )
                                        .child(
                                            text(move || note.get().content)
                                                .selectable(true)
                                                .text_sm()
                                                .text_color(move || theme().foreground),
                                        )
                                },
                            )),
                    ),
            ),
        )
}
