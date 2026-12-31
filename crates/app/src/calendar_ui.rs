//! Lazy Bi-Directional Calendar Agenda, reactive one-click `.ics` RSVP (`ecclesiamail_sync::ics`),
//! `.ics` file import, and `/meet` Availability Booking Links (`ecclesiamail_sync::availability`).

use chrono::Local;
use ecclesiamail_sync::ics::RsvpStatus;
use nsh_base::theme;
use nsh_core::file_dialog::FileFilter;
use nsh_core::prelude::*;

use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, UiIcon, icon, ui_badge_reactive, ui_button, ui_card,
    ui_section_header, ui_separator,
};

/// Renders the lazy-mounted Calendar Agenda and `/meet` Availability Booking view.
pub fn calendar_view(store: AppStore) -> impl IntoElement {
    view()
        .test_id("calendar-view")
        .flex_1()
        .bg(move || theme().background)
        .p_6()
        .gap_4()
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
                        .child(icon(UiIcon::Calendar, 18.0, move || theme().primary))
                        .child(
                            text(move || t!("calendar.title"))
                                .role(AccessibilityRole::Header)
                                .text_lg()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(move || theme().foreground),
                        ),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            ui_button(
                                move || {
                                    SharedString::from(if store.dav_syncing.get() {
                                        t!("dav.syncing_btn")
                                    } else {
                                        t!("dav.sync_caldav_btn")
                                    })
                                },
                                ButtonVariant::Secondary,
                                ControlSize::Sm,
                                Some(UiIcon::Refresh),
                                move || store.sync_dav_accounts_now(),
                            )
                            .disabled(move || store.dav_syncing.get())
                            .test_id("calendar-sync-dav-btn"),
                        )
                        .child(ui_button(
                            move || SharedString::from(t!("calendar.import_ics")),
                            ButtonVariant::Outline,
                            ControlSize::Sm,
                            Some(UiIcon::Download),
                            move || {
                                spawn(async move {
                                    if let Ok(paths) = file_dialog()
                                        .filter(FileFilter::new("Calendar Invite", ["ics"]))
                                        .open_files()
                                        .await
                                    {
                                        for path in paths {
                                            let _ = store.import_ics_file(&path);
                                        }
                                    }
                                });
                            },
                        ))
                        .child(
                            ui_button(
                                move || SharedString::from(t!("calendar.generate_link")),
                                ButtonVariant::Primary,
                                ControlSize::Sm,
                                Some(UiIcon::Link),
                                move || {
                                    let _ = store.generate_availability_booking_link();
                                },
                            )
                            .test_id("calendar-generate-meet-btn"),
                        ),
                ),
        )
        .child(ui_separator())
        .child(
            scroll().flex_1().child(
                view()
                    .gap_4()
                    .child(when(
                        move || store.booking_link_preview.with(Option::is_some),
                        move || {
                            ui_card()
                                .child(ui_section_header(move || {
                                    SharedString::from(t!("calendar.booking_title"))
                                }))
                                .child(
                                    text(move || {
                                        store.booking_link_preview.get().unwrap_or_default()
                                    })
                                    .selectable(true)
                                    .text_sm()
                                    .text_color(move || theme().primary),
                                )
                        },
                    ))
                    .child(ui_section_header(move || {
                        SharedString::from(t!("calendar.agenda_title"))
                    }))
                    .child(each(
                        store.calendar_events,
                        |ev| ev.uid.clone(),
                        move |ev, _| {
                            let uid_acc = ev.get_untracked().uid;
                            let uid_tent = uid_acc.clone();
                            let uid_dec = uid_acc.clone();
                            let status = move || {
                                ev.with(|e| {
                                    e.attendees
                                        .first()
                                        .map_or(RsvpStatus::NeedsAction, |a| a.status)
                                })
                            };
                            ui_card()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(
                                            text(move || ev.get().summary)
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().card_foreground),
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
                                .child(
                                    text(move || {
                                        let e = ev.get();
                                        let loc = e.location.unwrap_or_default();
                                        let start_local = e.start_utc.with_timezone(&Local);
                                        let end_local = e.end_utc.with_timezone(&Local);
                                        if loc.trim().is_empty() {
                                            format!(
                                                "{} - {}",
                                                start_local.format("%Y-%m-%d %-I:%M %p"),
                                                end_local.format("%-I:%M %p")
                                            )
                                        } else {
                                            format!(
                                                "{} - {} ({loc})",
                                                start_local.format("%Y-%m-%d %-I:%M %p"),
                                                end_local.format("%-I:%M %p")
                                            )
                                        }
                                    })
                                    .text_xs()
                                    .tabular_nums()
                                    .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            ui_button(
                                                move || {
                                                    SharedString::from(t!("calendar.rsvp_accepted"))
                                                },
                                                ButtonVariant::Secondary,
                                                ControlSize::Sm,
                                                Some(UiIcon::Check),
                                                move || {
                                                    store.set_event_rsvp(
                                                        &uid_acc,
                                                        RsvpStatus::Accepted,
                                                    );
                                                },
                                            )
                                            .test_id("rsvp-accept-btn"),
                                        )
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!("calendar.rsvp_tentative"))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Sm,
                                            Some(UiIcon::Clock),
                                            move || {
                                                store.set_event_rsvp(
                                                    &uid_tent,
                                                    RsvpStatus::Tentative,
                                                );
                                            },
                                        ))
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!("calendar.rsvp_declined"))
                                            },
                                            ButtonVariant::Ghost,
                                            ControlSize::Sm,
                                            Some(UiIcon::Close),
                                            move || {
                                                store
                                                    .set_event_rsvp(&uid_dec, RsvpStatus::Declined);
                                            },
                                        )),
                                )
                        },
                    )),
            ),
        )
}
