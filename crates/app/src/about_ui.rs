//! Dedicated **About** workspace page with hero overview, project link cards, runtime & data
//! directory tools, release history, license/notices viewers, and live in-app NSH updater
//! workflow, built exclusively from `nsh-ui` components and EcclesiaMail's OKLCH design tokens.

use std::time::Duration;

use nsh_base::theme;
use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;
use nsh_ui::{
    AlertVariant, ButtonVariant as NshButtonVariant, Size as NshSize, button as nsh_ui_button,
    card, card_content, card_description, card_header, card_title, description_details,
    description_item, description_list, description_term,
};

use crate::app_icon::preview_data_uri;
use crate::state::AppStore;
use crate::ui::{
    BadgeTone, ButtonVariant, ControlSize, DialogPlacement, UiIcon, dialog_body, dialog_card,
    dialog_close_button, dialog_header, dismissible_dialog, icon, ui_alert, ui_badge, ui_button,
    ui_card, ui_inline_arrow, ui_progress, ui_section_header, ui_separator, ui_spinner,
};
use crate::updater::{
    AboutCheckOutcome, AboutUpdateCheck, CURRENT_RELEASE_DATE, CURRENT_VERSION,
    GITHUB_DISCUSSIONS_URL, GITHUB_ISSUES_URL, GITHUB_RELEASES_URL, GITHUB_REPO_URL,
    KUBAI_ICONS_URL, NSH_UI_WEBSITE_URL, NSH_WEBSITE_URL, UpdatePhase, build_platform_label,
    follow_about_check, format_byte_size, format_release_date, is_offering_phase, open_browser_url,
};

const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
const THIRD_PARTY_NOTICES_TEXT: &str = include_str!("../../../THIRD_PARTY_NOTICES.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AboutDialog {
    WhatsNew,
    License,
    Notices,
}

fn open_external_url(url: &'static str) {
    open_browser_url(url);
}

fn open_directory_in_shell(dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(dir);
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(dir).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

fn open_logs_directory(store: AppStore) {
    open_directory_in_shell(&store.support_dir_path().join("logs"));
}

fn open_data_directory(store: AppStore) {
    open_directory_in_shell(&store.support_dir_path());
}

/// Renders the dedicated **About** workspace page (`WorkspaceSection::About`) with hero overview,
/// live NSH in-app update actions, project link cards, runtime description list, diagnostics copy,
/// log directory shortcut, and in-app License & Third-Party Notices viewers.
pub fn about_view(store: AppStore) -> impl IntoElement {
    let active_dialog = signal(None::<AboutDialog>);
    let asked_check = signal(AboutUpdateCheck::Idle);

    // Follow an About-initiated manual update check through completion and emit one concise toast.
    effect(move || {
        let snap = store.update_state.get();
        let current_asked = asked_check.get_untracked();
        let (next_asked, outcome) =
            follow_about_check(current_asked, snap.phase, snap.checks_ended);
        if next_asked != current_asked {
            asked_check.set(next_asked);
        }
        match outcome {
            Some(AboutCheckOutcome::UpToDate) => {
                store
                    .toasts
                    .push(t!("updates.status_up_to_date"), Duration::from_secs(3));
            }
            Some(AboutCheckOutcome::Found) => {
                let ver = snap.available_version.unwrap_or_default();
                store.toasts.push(
                    t!("updates.found_toast", version = ver.as_ref()),
                    Duration::from_secs(5),
                );
            }
            Some(AboutCheckOutcome::Failed) => {
                let reason = snap
                    .error
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| t!("updates.status_error"));
                store.toasts.push(reason, Duration::from_secs(6));
            }
            None => {}
        }
    });

    let narrow = computed(move || store.window_width.get() < 960.0);

    view()
        .test_id("about-view")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .relative()
        .bg(move || theme().background)
        .child(
            scroll().flex_1().min_h(px(0.0)).child(
                view().w_full().items_center().px_6().py_6().child(
                    view()
                        .w_full()
                        .max_w(px(780.0))
                        .min_w(px(0.0))
                        .gap_5()
                        .child(about_hero_card(store, active_dialog, asked_check, narrow))
                        .child(update_status_panel(store))
                        .child(project_links_grid(narrow))
                        .child(runtime_details_card(store, narrow))
                        .child(
                            view()
                                .gap_3()
                                .child(ui_section_header(move || {
                                    SharedString::from(t!("about.support_heading"))
                                }))
                                .child(support_cards(store, active_dialog)),
                        ),
                ),
            ),
        )
        .child(when(
            move || active_dialog.with(Option::is_some),
            move || about_text_dialog(store, active_dialog),
        ))
}

fn about_hero_card(
    store: AppStore,
    active_dialog: Signal<Option<AboutDialog>>,
    asked_check: Signal<AboutUpdateCheck>,
    narrow: Memo<bool>,
) -> impl IntoElement {
    let platform_label = build_platform_label();
    let release_date = format_release_date(CURRENT_RELEASE_DATE)
        .unwrap_or_else(|| CURRENT_RELEASE_DATE.to_owned());

    card().test_id("about-hero-card").child(
        card_content().child(
            view()
                .gap_4()
                .child(
                    view()
                        .flex_row()
                        .style_when(narrow, |s| s.flex_col().items_stretch())
                        .items_center()
                        .gap_5()
                        .child(
                            view()
                                .w(px(76.0))
                                .h(px(76.0))
                                .flex_shrink(0.0)
                                .items_center()
                                .justify_center()
                                .rounded(px(16.0))
                                .border_curve(BorderCurve::Continuous)
                                .bg(move || theme().muted.opacity(0.65))
                                .border_1()
                                .border_color(move || theme().border)
                                .child(
                                    image(move || {
                                        ImageSrc::from(SharedString::from(preview_data_uri(
                                            store.app_icon.get(),
                                        )))
                                    })
                                    .w(px(56.0))
                                    .h(px(56.0))
                                    .object_fit(ResizeMode::Contain)
                                    .accessibility_elements_hidden(true),
                                ),
                        )
                        .child(
                            view()
                                .flex_1()
                                .min_w(px(0.0))
                                .gap_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            text(move || t!("app.name"))
                                                .role(AccessibilityRole::Header)
                                                .text_2xl()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().card_foreground),
                                        )
                                        .child(ui_badge(
                                            move || {
                                                SharedString::from(t!(
                                                    "about.version_badge",
                                                    version = CURRENT_VERSION
                                                ))
                                            },
                                            BadgeTone::Neutral,
                                            None,
                                        ))
                                        .child(
                                            text(move || {
                                                t!(
                                                    "updates.released_on",
                                                    date = release_date.as_str()
                                                )
                                            })
                                            .text_xs()
                                            .tabular_nums()
                                            .text_color(move || theme().muted_foreground),
                                        )
                                        .child(
                                            text(move || {
                                                t!(
                                                    "about.build_platform",
                                                    platform = platform_label.as_str()
                                                )
                                            })
                                            .text_xs()
                                            .tabular_nums()
                                            .text_color(move || theme().muted_foreground),
                                        ),
                                )
                                .child(
                                    text(move || t!("app.tagline"))
                                        .text_sm()
                                        .text_color(move || theme().card_foreground),
                                )
                                .child(
                                    text(move || t!("about.vault_status"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                )
                                .child(
                                    text(move || t!("about.copyright"))
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground),
                                ),
                        )
                        .child(
                            view()
                                .flex_shrink(0.0)
                                .gap_2()
                                .style_when(narrow, |s| s.flex_row().flex_wrap())
                                .child(
                                    ui_button(
                                        move || SharedString::from(t!("about.whats_new")),
                                        ButtonVariant::Outline,
                                        ControlSize::Md,
                                        Some(UiIcon::Sparkles),
                                        move || active_dialog.set(Some(AboutDialog::WhatsNew)),
                                    )
                                    .test_id("about-whats-new-btn"),
                                )
                                .child(about_update_action_button(store, asked_check))
                                .child(
                                    ui_button(
                                        move || SharedString::from(t!("nav.settings")),
                                        ButtonVariant::Ghost,
                                        ControlSize::Md,
                                        Some(UiIcon::Settings),
                                        move || store.open_settings(),
                                    )
                                    .test_id("about-open-settings-btn"),
                                ),
                        ),
                )
                .child(hero_inline_update_strip(store)),
        ),
    )
}

fn hero_inline_update_strip(store: AppStore) -> impl IntoElement {
    when(
        move || {
            store.update_state.with(|s| {
                matches!(
                    s.phase,
                    UpdatePhase::Checking | UpdatePhase::UpToDate | UpdatePhase::ScheduledOnQuit
                )
            })
        },
        move || {
            dynamic(move || {
                let snap = store.update_state.get();
                match snap.phase {
                    UpdatePhase::Checking => view()
                        .pt_2()
                        .border_t(px(1.0))
                        .border_t_color(move || theme().border)
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(ui_spinner(ControlSize::Sm))
                        .child(
                            text(move || t!("updates.checking_github"))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .into_element(),
                    UpdatePhase::UpToDate => {
                        let when_label = snap
                            .checked_at_label
                            .unwrap_or_else(|| SharedString::from(t!("sync.just_now")));
                        view()
                            .pt_2()
                            .border_t(px(1.0))
                            .border_t_color(move || theme().border)
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(ui_badge(
                                move || SharedString::from(t!("updates.status_up_to_date")),
                                BadgeTone::Success,
                                Some(UiIcon::Check),
                            ))
                            .child(
                                text(move || {
                                    t!(
                                        "updates.up_to_date_detail",
                                        version = CURRENT_VERSION,
                                        when = when_label.as_ref()
                                    )
                                })
                                .text_xs()
                                .tabular_nums()
                                .text_color(move || theme().muted_foreground),
                            )
                            .into_element()
                    }
                    UpdatePhase::ScheduledOnQuit => {
                        let ver = snap
                            .available_version
                            .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                        view()
                            .pt_2()
                            .border_t(px(1.0))
                            .border_t_color(move || theme().border)
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                text(move || {
                                    t!("updates.scheduled_on_quit_detail", version = ver.as_ref())
                                })
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                            )
                            .child(ui_button(
                                move || SharedString::from(t!("updates.install_relaunch_now")),
                                ButtonVariant::Primary,
                                ControlSize::Md,
                                Some(UiIcon::Package),
                                move || store.install_ready_update(),
                            ))
                            .into_element()
                    }
                    _ => view().into_element(),
                }
            })
        },
    )
}

fn about_update_action_button(
    store: AppStore,
    asked_check: Signal<AboutUpdateCheck>,
) -> impl IntoElement {
    dynamic(move || {
        let snap = store.update_state.get();
        match snap.phase {
            UpdatePhase::Checking => nsh_ui_button()
                .test_id("about-check-update-btn")
                .variant(NshButtonVariant::Outline)
                .size(NshSize::Md)
                .disabled(true)
                .child(ui_spinner(ControlSize::Sm))
                .child(text(move || t!("updates.checking")))
                .into_element(),
            UpdatePhase::Downloading => {
                let ver = snap
                    .available_version
                    .clone()
                    .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                ui_button(
                    move || {
                        SharedString::from(t!(
                            "updates.hero_downloading_btn",
                            version = ver.as_ref()
                        ))
                    },
                    ButtonVariant::Secondary,
                    ControlSize::Md,
                    Some(UiIcon::Download),
                    move || store.open_update_dialog(),
                )
                .test_id("about-check-update-btn")
                .into_element()
            }
            UpdatePhase::Ready | UpdatePhase::ScheduledOnQuit => {
                let ver = snap
                    .available_version
                    .clone()
                    .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                ui_button(
                    move || {
                        SharedString::from(t!("updates.hero_install_btn", version = ver.as_ref()))
                    },
                    ButtonVariant::Primary,
                    ControlSize::Md,
                    Some(UiIcon::Package),
                    move || store.open_update_dialog(),
                )
                .test_id("about-install-update-btn")
                .into_element()
            }
            UpdatePhase::Available => {
                let ver = snap
                    .available_version
                    .clone()
                    .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                ui_button(
                    move || {
                        SharedString::from(t!("updates.hero_update_btn", version = ver.as_ref()))
                    },
                    ButtonVariant::Primary,
                    ControlSize::Md,
                    Some(UiIcon::Download),
                    move || store.open_update_dialog(),
                )
                .test_id("about-download-update-btn")
                .into_element()
            }
            _ => ui_button(
                move || SharedString::from(t!("updates.check_now")),
                ButtonVariant::Outline,
                ControlSize::Md,
                Some(UiIcon::Refresh),
                move || {
                    let current = store.update_state.get_untracked();
                    if is_offering_phase(current.phase) {
                        store.open_update_dialog();
                        return;
                    }
                    asked_check.set(AboutUpdateCheck::Asked {
                        ended: current.checks_ended,
                    });
                    store.check_for_updates(true);
                },
            )
            .test_id("about-check-update-btn")
            .into_element(),
        }
    })
}

fn update_status_panel(store: AppStore) -> impl IntoElement {
    when(
        move || store.update_state.with(|s| s.phase != UpdatePhase::Idle),
        move || {
            dynamic(move || {
                let snap = store.update_state.get();
                match snap.phase {
                    UpdatePhase::Idle => view().into_element(),
                    UpdatePhase::Checking => card()
                        .test_id("about-update-card")
                        .child(
                            card_content().child(
                                view()
                                    .gap_3()
                                    .child(
                                        view()
                                            .flex_row()
                                            .items_center()
                                            .gap_2()
                                            .child(ui_spinner(ControlSize::Sm))
                                            .child(
                                                text(move || t!("updates.checking_github"))
                                                    .text_sm()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(move || theme().card_foreground),
                                            ),
                                    )
                                    .child(ui_progress(0.0_f32, true, move || {
                                        Some(SharedString::from(t!("updates.checking")))
                                    })),
                            ),
                        )
                        .into_element(),
                    UpdatePhase::UpToDate => ui_alert(
                        AlertVariant::Success,
                        move || SharedString::from(t!("updates.status_up_to_date")),
                        move || {
                            let snap = store.update_state.get();
                            let when = snap
                                .checked_at_label
                                .unwrap_or_else(|| SharedString::from(t!("sync.just_now")));
                            SharedString::from(t!(
                                "updates.up_to_date_detail",
                                version = CURRENT_VERSION,
                                when = when.as_ref()
                            ))
                        },
                    )
                    .test_id("about-update-card")
                    .into_element(),
                    UpdatePhase::ScheduledOnQuit => {
                        let ver = snap
                            .available_version
                            .clone()
                            .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                        let ver_detail = ver.clone();
                        card()
                            .test_id("about-update-card")
                            .child(
                                card_header()
                                    .child(card_title().child(text(move || {
                                        t!(
                                            "updates.scheduled_on_quit_title",
                                            version = ver.as_ref()
                                        )
                                    })))
                                    .child(card_description().child(text(move || {
                                        t!(
                                            "updates.scheduled_on_quit_detail",
                                            version = ver_detail.as_ref()
                                        )
                                    }))),
                            )
                            .child(card_content().child(
                                view().flex_row().flex_wrap().items_center().gap_2().child(
                                    ui_button(
                                        move || {
                                            SharedString::from(t!("updates.install_relaunch_now"))
                                        },
                                        ButtonVariant::Primary,
                                        ControlSize::Md,
                                        Some(UiIcon::Package),
                                        move || store.install_ready_update(),
                                    ),
                                ),
                            ))
                            .into_element()
                    }
                    UpdatePhase::Available
                    | UpdatePhase::Downloading
                    | UpdatePhase::Ready
                    | UpdatePhase::Installing => {
                        let ver = snap
                            .available_version
                            .clone()
                            .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                        let ver_for_skip = ver.clone();
                        let ver_transition = ver.clone();
                        let release_url = snap.release_url.to_string();
                        let progress_pct = snap.progress_percent().unwrap_or(0.0);
                        let is_downloading = snap.phase == UpdatePhase::Downloading;
                        let is_ready = snap.phase == UpdatePhase::Ready;
                        let is_installing = snap.phase == UpdatePhase::Installing;
                        let in_place_staged = snap.in_place_staged;
                        let size_opt = snap.total_bytes.filter(|&b| b > 0);
                        let size_label = size_opt.map(format_byte_size);
                        let asset_label = snap.asset_name.clone();
                        let progress_text = if is_downloading {
                            match size_opt {
                                Some(total) => t!(
                                    "updates.download_progress_pct",
                                    version = ver.as_ref(),
                                    received = format_byte_size(snap.received_bytes),
                                    total = format_byte_size(total),
                                    percent = format!("{progress_pct:.0}")
                                ),
                                None => t!(
                                    "updates.download_progress_version",
                                    version = ver.as_ref(),
                                    received = format_byte_size(snap.received_bytes)
                                ),
                            }
                        } else if is_ready {
                            match size_label.as_deref() {
                                Some(sz) => t!(
                                    "updates.ready_verified_size",
                                    version = ver.as_ref(),
                                    size = sz
                                ),
                                None => t!("updates.ready_verified", version = ver.as_ref()),
                            }
                        } else if is_installing {
                            t!("updates.installing")
                        } else {
                            match (size_label.as_deref(), asset_label.as_deref()) {
                                (Some(sz), Some(file)) => {
                                    t!("updates.file_size_with_name", size = sz, file = file)
                                }
                                (Some(sz), None) => t!("updates.file_size_label", size = sz),
                                (None, _) => t!("updates.available_detail", version = ver.as_ref()),
                            }
                        };
                        let download_btn_label = match size_label.as_deref() {
                            Some(sz) => t!("updates.download_action_size", size = sz),
                            None => t!("updates.download_action"),
                        };
                        let notes_preview = snap.release_notes.clone();
                        let release_date = snap.release_date.clone();

                        card()
                            .test_id("about-update-card")
                            .child(
                                card_header()
                                    .child(
                                        view()
                                            .flex_row()
                                            .flex_wrap()
                                            .items_center()
                                            .gap_2()
                                            .child(card_title().child(text(move || {
                                                t!(
                                                    "updates.available_title",
                                                    version = ver.as_ref()
                                                )
                                            })))
                                            .child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .gap_1()
                                                    .child(
                                                        text(format!("v{CURRENT_VERSION}"))
                                                            .text_xs()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .tabular_nums()
                                                            .text_color(move || theme().primary),
                                                    )
                                                    .child(ui_inline_arrow(14.0, move || {
                                                        theme().primary
                                                    }))
                                                    .child(
                                                        text(format!(
                                                            "v{}",
                                                            ver_transition.as_ref()
                                                        ))
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .tabular_nums()
                                                        .text_color(move || theme().primary),
                                                    ),
                                            )
                                            .children(release_date.map(|date| {
                                                ui_badge(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "updates.released_on",
                                                            date = date.as_ref()
                                                        ))
                                                    },
                                                    BadgeTone::Primary,
                                                    None,
                                                )
                                            }))
                                            .children(size_label.clone().map(|sz| {
                                                ui_badge(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "updates.size_badge",
                                                            size = sz.as_str()
                                                        ))
                                                    },
                                                    BadgeTone::Neutral,
                                                    None,
                                                )
                                            })),
                                    )
                                    .child(
                                        card_description()
                                            .child(text(progress_text).tabular_nums()),
                                    ),
                            )
                            .child(
                                card_content().child(
                                    view()
                                        .gap_3()
                                        .children(is_downloading.then(|| {
                                            ui_progress(
                                                progress_pct,
                                                snap.total_bytes.is_none(),
                                                move || {
                                                    Some(SharedString::from(t!(
                                                        "updates.downloading"
                                                    )))
                                                },
                                            )
                                        }))
                                        .children(notes_preview.map(|notes| {
                                            view()
                                                .p_3()
                                                .rounded(px(8.0))
                                                .bg(move || theme().muted.opacity(0.55))
                                                .child(
                                                    text(notes)
                                                        .text_xs()
                                                        .text_color(move || theme().foreground),
                                                )
                                        }))
                                        .child(
                                            view()
                                                .flex_row()
                                                .flex_wrap()
                                                .items_center()
                                                .gap_2()
                                                .children(
                                                    (snap.phase == UpdatePhase::Available
                                                        && snap.can_install_in_app
                                                        && snap.download_url.is_some())
                                                    .then(|| {
                                                        let lbl = download_btn_label.clone();
                                                        ui_button(
                                                            move || SharedString::from(lbl.clone()),
                                                            ButtonVariant::Primary,
                                                            ControlSize::Md,
                                                            Some(UiIcon::Download),
                                                            move || {
                                                                store.download_available_update()
                                                            },
                                                        )
                                                    }),
                                                )
                                                .children(is_downloading.then(|| {
                                                    ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "updates.cancel_download"
                                                            ))
                                                        },
                                                        ButtonVariant::Outline,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Close),
                                                        move || store.cancel_update_download(),
                                                    )
                                                }))
                                                .children(is_ready.then(|| {
                                                    ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "updates.install_relaunch"
                                                            ))
                                                        },
                                                        ButtonVariant::Primary,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Package),
                                                        move || store.install_ready_update(),
                                                    )
                                                }))
                                                .children((is_ready && in_place_staged).then(
                                                    || {
                                                        ui_button(
                                                            move || {
                                                                SharedString::from(t!(
                                                                    "updates.install_on_quit"
                                                                ))
                                                            },
                                                            ButtonVariant::Outline,
                                                            ControlSize::Md,
                                                            None,
                                                            move || store.install_update_on_quit(),
                                                        )
                                                    },
                                                ))
                                                .child(ui_button(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "updates.open_release"
                                                        ))
                                                    },
                                                    ButtonVariant::Outline,
                                                    ControlSize::Md,
                                                    Some(UiIcon::ExternalLink),
                                                    move || {
                                                        open_browser_url(release_url.clone());
                                                    },
                                                ))
                                                .children(
                                                    (!is_downloading && !is_installing).then(
                                                        || {
                                                            let skip_v = ver_for_skip.clone();
                                                            ui_button(
                                                                move || {
                                                                    SharedString::from(t!(
                                                                        "updates.skip_version"
                                                                    ))
                                                                },
                                                                ButtonVariant::Ghost,
                                                                ControlSize::Md,
                                                                None,
                                                                move || {
                                                                    store.skip_update_version(
                                                                        skip_v.as_ref(),
                                                                    );
                                                                },
                                                            )
                                                        },
                                                    ),
                                                ),
                                        ),
                                ),
                            )
                            .into_element()
                    }
                    UpdatePhase::Error => ui_alert(
                        AlertVariant::Destructive,
                        move || SharedString::from(t!("updates.status_error")),
                        move || {
                            store
                                .update_state
                                .get()
                                .error
                                .unwrap_or_else(|| SharedString::from(t!("updates.error_hint")))
                        },
                    )
                    .test_id("about-update-card")
                    .into_element(),
                }
            })
        },
    )
}

/// Renders the centered **Software Update** modal dialog displaying version transition, exact
/// download file size, release notes, cancellable streaming progress, **Install on quit**, and
/// **Install & relaunch**.
pub fn update_release_dialog(store: AppStore) -> AnyElement {
    let close = move || store.close_update_dialog();

    dismissible_dialog(
        t!("updates.dialog_title"),
        DialogPlacement::Centered { top: px(56.0) },
        close,
        dialog_card(
            view()
                .test_id("software-update-dialog")
                .w(px(540.0))
                .max_h(px(560.0))
                .min_h(px(0.0))
                .child(dialog_close_button(close))
                .child(dialog_header(
                    text(move || t!("updates.dialog_title"))
                        .role(AccessibilityRole::Header)
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().popover_foreground),
                ))
                .child(ui_separator())
                .child(dialog_body().child(dynamic(move || {
                    let snap = store.update_state.get();
                    match snap.phase {
                        UpdatePhase::Checking => view()
                            .gap_3()
                            .py_2()
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(ui_spinner(ControlSize::Sm))
                                    .child(
                                        text(move || t!("updates.checking_github"))
                                            .text_sm()
                                            .text_color(move || theme().popover_foreground),
                                    ),
                            )
                            .child(ui_progress(0.0_f32, true, move || {
                                Some(SharedString::from(t!("updates.checking")))
                            }))
                            .into_element(),
                        UpdatePhase::Available => {
                            let ver = snap
                                .available_version
                                .clone()
                                .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                            let ver_skip = ver.clone();
                            let size_opt = snap.total_bytes.filter(|&b| b > 0);
                            let size_str = size_opt.map(format_byte_size);
                            let release_date = snap.release_date.clone();
                            let asset_name = snap.asset_name.clone();
                            let notes = snap
                                .release_notes
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| t!("updates.notes_fallback"));
                            let release_url = snap.release_url.to_string();
                            let fallback_dl_url = snap
                                .download_url
                                .as_ref()
                                .map(|u| u.to_string())
                                .unwrap_or_else(|| release_url.clone());
                            let can_install =
                                snap.can_install_in_app && snap.download_url.is_some();
                            let dl_label = match size_str.as_deref() {
                                Some(sz) => t!("updates.download_action_size", size = sz),
                                None => t!("updates.download_action"),
                            };
                            let file_meta = match (size_str.as_deref(), asset_name.as_deref()) {
                                (Some(sz), Some(file)) => {
                                    Some(t!("updates.file_size_with_name", size = sz, file = file))
                                }
                                (Some(sz), None) => Some(t!("updates.file_size_label", size = sz)),
                                (None, Some(file)) => Some(file.to_owned()),
                                (None, None) => None,
                            };

                            view()
                                .gap_3()
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            view()
                                                .flex_row()
                                                .items_center()
                                                .gap_1p5()
                                                .child(
                                                    text(format!("v{CURRENT_VERSION}"))
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .tabular_nums()
                                                        .text_color(move || theme().primary),
                                                )
                                                .child(ui_inline_arrow(15.0, move || {
                                                    theme().primary
                                                }))
                                                .child(
                                                    text(move || format!("v{}", ver.as_ref()))
                                                        .text_sm()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .tabular_nums()
                                                        .text_color(move || theme().primary),
                                                ),
                                        )
                                        .children(release_date.map(|date| {
                                            ui_badge(
                                                move || {
                                                    SharedString::from(t!(
                                                        "updates.released_on",
                                                        date = date.as_ref()
                                                    ))
                                                },
                                                BadgeTone::Primary,
                                                None,
                                            )
                                        }))
                                        .children(size_str.clone().map(|sz| {
                                            ui_badge(
                                                move || {
                                                    SharedString::from(t!(
                                                        "updates.size_badge",
                                                        size = sz.as_str()
                                                    ))
                                                },
                                                BadgeTone::Neutral,
                                                None,
                                            )
                                        })),
                                )
                                .children(file_meta.map(|meta| {
                                    text(meta)
                                        .text_xs()
                                        .tabular_nums()
                                        .text_color(move || theme().muted_foreground)
                                }))
                                .child(
                                    view()
                                        .w_full()
                                        .max_h(px(200.0))
                                        .p_3()
                                        .rounded(px(8.0))
                                        .bg(move || theme().muted.opacity(0.55))
                                        .border_1()
                                        .border_color(move || theme().border)
                                        .child(
                                            scroll().w_full().max_h(px(176.0)).child(
                                                text(notes)
                                                    .selectable(true)
                                                    .text_xs()
                                                    .text_color(move || theme().popover_foreground),
                                            ),
                                        ),
                                )
                                .child(
                                    view()
                                        .w_full()
                                        .pt_1()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("updates.skip_version")),
                                            ButtonVariant::Ghost,
                                            ControlSize::Md,
                                            None,
                                            move || store.skip_update_version(ver_skip.as_ref()),
                                        ))
                                        .child(
                                            view()
                                                .flex_row()
                                                .flex_wrap()
                                                .items_center()
                                                .gap_2()
                                                .child(ui_button(
                                                    move || {
                                                        SharedString::from(t!(
                                                            "updates.open_release"
                                                        ))
                                                    },
                                                    ButtonVariant::Outline,
                                                    ControlSize::Md,
                                                    Some(UiIcon::ExternalLink),
                                                    move || {
                                                        open_browser_url(release_url.clone());
                                                    },
                                                ))
                                                .child(if can_install {
                                                    let lbl = dl_label.clone();
                                                    ui_button(
                                                        move || SharedString::from(lbl.clone()),
                                                        ButtonVariant::Primary,
                                                        ControlSize::Md,
                                                        Some(UiIcon::Download),
                                                        move || store.download_available_update(),
                                                    )
                                                    .test_id("update-dialog-download-btn")
                                                    .into_element()
                                                } else {
                                                    ui_button(
                                                        move || {
                                                            SharedString::from(t!(
                                                                "updates.download_github"
                                                            ))
                                                        },
                                                        ButtonVariant::Primary,
                                                        ControlSize::Md,
                                                        Some(UiIcon::ExternalLink),
                                                        move || {
                                                            open_browser_url(
                                                                fallback_dl_url.clone(),
                                                            );
                                                        },
                                                    )
                                                    .test_id("update-dialog-download-btn")
                                                    .into_element()
                                                }),
                                        ),
                                )
                                .into_element()
                        }
                        UpdatePhase::Downloading => {
                            let ver = snap
                                .available_version
                                .clone()
                                .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                            let pct = snap.progress_percent().unwrap_or(0.0);
                            let total_opt = snap.total_bytes.filter(|&b| b > 0);
                            let progress_line = match total_opt {
                                Some(total) => t!(
                                    "updates.download_progress_pct",
                                    version = ver.as_ref(),
                                    received = format_byte_size(snap.received_bytes),
                                    total = format_byte_size(total),
                                    percent = format!("{pct:.0}")
                                ),
                                None => t!(
                                    "updates.download_progress_version",
                                    version = ver.as_ref(),
                                    received = format_byte_size(snap.received_bytes)
                                ),
                            };
                            let file_name = snap.asset_name.clone();

                            view()
                                .gap_3()
                                .child(
                                    text(progress_line)
                                        .text_sm()
                                        .font_weight(FontWeight::MEDIUM)
                                        .tabular_nums()
                                        .text_color(move || theme().popover_foreground),
                                )
                                .children(file_name.map(|name| {
                                    text(name)
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground)
                                }))
                                .child(ui_progress(pct, total_opt.is_none(), move || {
                                    Some(SharedString::from(t!("updates.downloading")))
                                }))
                                .child(
                                    view().w_full().flex_row().justify_end().child(
                                        ui_button(
                                            move || {
                                                SharedString::from(t!("updates.cancel_download"))
                                            },
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            Some(UiIcon::Close),
                                            move || store.cancel_update_download(),
                                        )
                                        .test_id("update-dialog-cancel-btn"),
                                    ),
                                )
                                .into_element()
                        }
                        UpdatePhase::Ready => {
                            let ver = snap
                                .available_version
                                .clone()
                                .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                            let ready_line = match snap.total_bytes.filter(|&b| b > 0) {
                                Some(total) => t!(
                                    "updates.ready_verified_size",
                                    version = ver.as_ref(),
                                    size = format_byte_size(total)
                                ),
                                None => t!("updates.ready_verified", version = ver.as_ref()),
                            };
                            let staged = snap.in_place_staged;

                            view()
                                .gap_3()
                                .child(ui_alert(
                                    AlertVariant::Success,
                                    move || SharedString::from(t!("updates.ready_detail")),
                                    move || SharedString::from(ready_line.clone()),
                                ))
                                .child(
                                    view()
                                        .w_full()
                                        .flex_row()
                                        .flex_wrap()
                                        .justify_end()
                                        .gap_2()
                                        .children(staged.then(|| {
                                            ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "updates.install_on_quit"
                                                    ))
                                                },
                                                ButtonVariant::Outline,
                                                ControlSize::Md,
                                                None,
                                                move || store.install_update_on_quit(),
                                            )
                                            .test_id("update-dialog-install-quit-btn")
                                        }))
                                        .child(
                                            ui_button(
                                                move || {
                                                    SharedString::from(t!(
                                                        "updates.install_relaunch"
                                                    ))
                                                },
                                                ButtonVariant::Primary,
                                                ControlSize::Md,
                                                Some(UiIcon::Package),
                                                move || store.install_ready_update(),
                                            )
                                            .test_id("update-dialog-install-btn"),
                                        ),
                                )
                                .into_element()
                        }
                        UpdatePhase::ScheduledOnQuit => {
                            let ver = snap
                                .available_version
                                .clone()
                                .unwrap_or_else(|| SharedString::from(CURRENT_VERSION));
                            view()
                                .gap_3()
                                .child(
                                    text(move || {
                                        t!(
                                            "updates.scheduled_on_quit_detail",
                                            version = ver.as_ref()
                                        )
                                    })
                                    .text_sm()
                                    .text_color(move || theme().popover_foreground),
                                )
                                .child(
                                    view()
                                        .w_full()
                                        .flex_row()
                                        .flex_wrap()
                                        .justify_end()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("viewport.close")),
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            None,
                                            close,
                                        ))
                                        .child(ui_button(
                                            move || {
                                                SharedString::from(t!(
                                                    "updates.install_relaunch_now"
                                                ))
                                            },
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            Some(UiIcon::Package),
                                            move || store.install_ready_update(),
                                        )),
                                )
                                .into_element()
                        }
                        UpdatePhase::Installing => view()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .py_2()
                            .child(ui_spinner(ControlSize::Sm))
                            .child(
                                text(move || t!("updates.installing"))
                                    .text_sm()
                                    .text_color(move || theme().popover_foreground),
                            )
                            .into_element(),
                        UpdatePhase::UpToDate => view()
                            .gap_3()
                            .child(ui_alert(
                                AlertVariant::Success,
                                move || SharedString::from(t!("updates.status_up_to_date")),
                                move || {
                                    let when = snap
                                        .checked_at_label
                                        .clone()
                                        .unwrap_or_else(|| SharedString::from(t!("sync.just_now")));
                                    SharedString::from(t!(
                                        "updates.up_to_date_detail",
                                        version = CURRENT_VERSION,
                                        when = when.as_ref()
                                    ))
                                },
                            ))
                            .child(view().w_full().flex_row().justify_end().child(ui_button(
                                move || SharedString::from(t!("viewport.close")),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                None,
                                close,
                            )))
                            .into_element(),
                        UpdatePhase::Error => {
                            let release_url = snap.release_url.to_string();
                            let err_msg = snap
                                .error
                                .map(|e| e.to_string())
                                .unwrap_or_else(|| t!("updates.error_hint"));
                            view()
                                .gap_3()
                                .child(ui_alert(
                                    AlertVariant::Destructive,
                                    move || SharedString::from(t!("updates.status_error")),
                                    move || SharedString::from(err_msg.clone()),
                                ))
                                .child(
                                    view()
                                        .w_full()
                                        .flex_row()
                                        .flex_wrap()
                                        .justify_end()
                                        .gap_2()
                                        .child(ui_button(
                                            move || SharedString::from(t!("updates.open_release")),
                                            ButtonVariant::Outline,
                                            ControlSize::Md,
                                            Some(UiIcon::ExternalLink),
                                            move || {
                                                open_browser_url(release_url.clone());
                                            },
                                        ))
                                        .child(ui_button(
                                            move || SharedString::from(t!("updates.try_again")),
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            Some(UiIcon::Refresh),
                                            move || store.check_for_updates(true),
                                        )),
                                )
                                .into_element()
                        }
                        UpdatePhase::Idle => view()
                            .gap_3()
                            .child(
                                text(move || t!("updates.subtitle"))
                                    .text_sm()
                                    .text_color(move || theme().popover_foreground),
                            )
                            .child(view().w_full().flex_row().justify_end().child(ui_button(
                                move || SharedString::from(t!("updates.check_now")),
                                ButtonVariant::Primary,
                                ControlSize::Md,
                                Some(UiIcon::Refresh),
                                move || store.check_for_updates(true),
                            )))
                            .into_element(),
                    }
                }))),
        ),
    )
}

fn project_links_grid(narrow: Memo<bool>) -> impl IntoElement {
    view()
        .grid()
        .grid_template_columns(move || {
            SharedString::from(if narrow.get() {
                "minmax(0, 1fr)"
            } else {
                "minmax(0, 1fr) minmax(0, 1fr)"
            })
        })
        .gap_3()
        .child(project_link_card(
            "about-link-repository",
            UiIcon::GitBranch,
            "about.link_repo_title",
            "github.com/EccleSoftLabs/EcclesiaMail",
            GITHUB_REPO_URL,
            &[
                ("about.link_releases", UiIcon::Package, GITHUB_RELEASES_URL),
                (
                    "about.link_issues",
                    UiIcon::AlertTriangle,
                    GITHUB_ISSUES_URL,
                ),
                (
                    "about.link_discussions",
                    UiIcon::MessageSquare,
                    GITHUB_DISCUSSIONS_URL,
                ),
            ],
        ))
        .child(project_link_card(
            "about-link-platform",
            UiIcon::Sparkles,
            "about.link_stack_title",
            "nsh.dev / ui.nsh.dev / icons.kubai.design",
            NSH_WEBSITE_URL,
            &[
                ("about.link_nsh", UiIcon::ExternalLink, NSH_WEBSITE_URL),
                ("about.link_nsh_ui", UiIcon::LayoutGrid, NSH_UI_WEBSITE_URL),
                ("about.link_kubai", UiIcon::Star, KUBAI_ICONS_URL),
            ],
        ))
}

fn project_link_card(
    test_id_name: &'static str,
    card_icon: UiIcon,
    title_key: &'static str,
    address: &'static str,
    primary_url: &'static str,
    sub_links: &'static [(&'static str, UiIcon, &'static str)],
) -> impl IntoElement {
    let base = view()
        .test_id(test_id_name)
        .w_full()
        .min_w(px(0.0))
        .overflow_hidden()
        .rounded(px(14.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().card)
        .border_1()
        .border_color(move || theme().border)
        .shadow_sm()
        .hover(|s| {
            s.bg(move || theme().accent.opacity(0.35))
                .border_color(move || theme().primary.opacity(0.45))
        });
    let base = if reduce_motion() {
        base
    } else {
        base.transition_colors().duration(150.0)
    };

    base.child(
        // Subtle primary accent line crowning each project card.
        view()
            .ms(px(16.0))
            .w(px(36.0))
            .h(px(2.0))
            .rounded_full()
            .bg(move || theme().primary),
    )
    .child(
        nsh_ui_button()
            .variant(NshButtonVariant::Ghost)
            .size(NshSize::Lg)
            .role(Some(AccessibilityRole::Link))
            .accessibility_label(move || Some(SharedString::from(t!(title_key))))
            .on_press(move |_: &nsh_ui::PressEvent| open_external_url(primary_url))
            .w_full()
            .h(Length::Auto)
            .min_h(px(64.0))
            .px_4()
            .py_3()
            .justify_between()
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.0))
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .child(
                        view()
                            .w(px(38.0))
                            .h(px(38.0))
                            .flex_shrink(0.0)
                            .items_center()
                            .justify_center()
                            .rounded(px(10.0))
                            .bg(move || theme().muted)
                            .child(icon(card_icon, 21.0, move || theme().primary)),
                    )
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .items_start()
                            .gap_0p5()
                            .child(
                                text(move || t!(title_key))
                                    .number_of_lines(1)
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(move || theme().card_foreground),
                            )
                            .child(
                                text(move || t!("about.link_address", address = address))
                                    .number_of_lines(1)
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            ),
                    ),
            )
            .child(icon(UiIcon::ExternalLink, 17.0, move || {
                theme().muted_foreground
            })),
    )
    .child(ui_separator())
    .child(
        view()
            .flex_row()
            .flex_wrap()
            .gap_1()
            .px_2()
            .py_1p5()
            .children(sub_links.iter().map(|&(label_key, ic, url)| {
                ui_button(
                    move || SharedString::from(t!(label_key)),
                    ButtonVariant::Ghost,
                    ControlSize::Md,
                    Some(ic),
                    move || open_external_url(url),
                )
            })),
    )
}

fn runtime_details_card(store: AppStore, narrow: Memo<bool>) -> impl IntoElement {
    let platform = build_platform_label();
    let released_date = format_release_date(CURRENT_RELEASE_DATE)
        .unwrap_or_else(|| CURRENT_RELEASE_DATE.to_owned());
    let data_dir_display = store.support_dir_path().display().to_string();
    const STACK_BADGES: [&str; 6] = [
        "Rust 2024",
        "Native Shell 0.12.0",
        "nsh-ui 0.3.0",
        "Kubai Icons",
        "SQLCipher",
        "Tantivy",
    ];

    card()
        .test_id("about-runtime-card")
        .child(
            card_header()
                .child(card_title().child(text(move || t!("about.runtime_title"))))
                .child(card_description().child(text(move || t!("about.runtime_desc")))),
        )
        .child(
            card_content().child(
                view()
                    .gap_4()
                    .child(
                        description_list()
                            .columns(move || if narrow.get() { 1_u32 } else { 2_u32 })
                            .size(NshSize::Sm)
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_version"))),
                                    )
                                    .child(
                                        description_details().child(
                                            text(move || {
                                                t!("about.version_badge", version = CURRENT_VERSION)
                                            })
                                            .tabular_nums(),
                                        ),
                                    ),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_released"))),
                                    )
                                    .child(
                                        description_details()
                                            .child(text(released_date).tabular_nums()),
                                    ),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_platform"))),
                                    )
                                    .child(description_details().child(text(move || {
                                        t!("about.build_platform", platform = platform.as_str())
                                    }))),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_engine"))),
                                    )
                                    .child(
                                        description_details()
                                            .child(text(move || t!("about.meta_engine_value"))),
                                    ),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("look.style_label"))),
                                    )
                                    .child(description_details().child(text(move || {
                                        t!(store.theme_choice.get().look.style.label_key())
                                    }))),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_icons"))),
                                    )
                                    .child(description_details().child(text(move || {
                                        t!(store.ui_icon_pack.get().label_key())
                                    }))),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_channel"))),
                                    )
                                    .child(description_details().child(text(move || {
                                        t!(store.update_channel.get().label_key())
                                    }))),
                            )
                            .child(
                                description_item()
                                    .child(
                                        description_term()
                                            .child(text(move || t!("about.meta_license"))),
                                    )
                                    .child(
                                        description_details()
                                            .child(text(move || t!("about.meta_license_value"))),
                                    ),
                            ),
                    )
                    .child(ui_separator())
                    .child(
                        view()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(200.0))
                                    .gap_0p5()
                                    .child(
                                        text(move || t!("about.meta_data_dir"))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(move || theme().muted_foreground),
                                    )
                                    .child(
                                        text(data_dir_display)
                                            .selectable(true)
                                            .text_xs()
                                            .font_family("JetBrains Mono, Consolas, monospace")
                                            .text_color(move || theme().card_foreground),
                                    ),
                            )
                            .child(
                                ui_button(
                                    move || SharedString::from(t!("about.reveal_data_folder")),
                                    ButtonVariant::Outline,
                                    ControlSize::Md,
                                    Some(UiIcon::FolderOpen),
                                    move || open_data_directory(store),
                                )
                                .test_id("about-reveal-data-btn"),
                            ),
                    )
                    .child(ui_separator())
                    .child(
                        view()
                            .gap_2()
                            .child(
                                text(move || t!("about.built_with_title"))
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(view().flex_row().flex_wrap().gap_1p5().children(
                                STACK_BADGES.iter().map(|&label| {
                                    ui_badge(
                                        move || SharedString::from(label),
                                        BadgeTone::Neutral,
                                        None,
                                    )
                                }),
                            )),
                    ),
            ),
        )
}

fn support_cards(store: AppStore, active_dialog: Signal<Option<AboutDialog>>) -> impl IntoElement {
    ui_card()
        .child(support_row(
            UiIcon::Copy,
            "about.diagnostics_title",
            "about.diagnostics_desc",
            ui_button(
                move || SharedString::from(t!("about.diagnostics_copy")),
                ButtonVariant::Outline,
                ControlSize::Md,
                Some(UiIcon::Copy),
                move || {
                    let summary = store.redacted_diagnostics_summary();
                    spawn(async move {
                        let _ = set_clipboard_text(summary).await;
                    });
                    store
                        .toasts
                        .push(t!("about.diagnostics_copied"), Duration::from_secs(3));
                },
            )
            .test_id("about-copy-diagnostics-btn"),
        ))
        .child(ui_separator())
        .child(support_row(
            UiIcon::FolderOpen,
            "about.logs_title",
            "about.logs_desc",
            ui_button(
                move || SharedString::from(t!("about.logs_open")),
                ButtonVariant::Outline,
                ControlSize::Md,
                Some(UiIcon::FolderOpen),
                move || open_logs_directory(store),
            )
            .test_id("about-open-logs-btn"),
        ))
        .child(ui_separator())
        .child(support_row(
            UiIcon::Sparkles,
            "about.onboarding_title",
            "about.onboarding_desc",
            ui_button(
                move || SharedString::from(t!("about.onboarding_open")),
                ButtonVariant::Outline,
                ControlSize::Md,
                None,
                move || store.open_onboarding(),
            )
            .test_id("about-open-onboarding-btn"),
        ))
        .child(ui_separator())
        .child(support_row(
            UiIcon::FileText,
            "about.license_title",
            "about.license_desc",
            ui_button(
                move || SharedString::from(t!("about.view_doc")),
                ButtonVariant::Outline,
                ControlSize::Md,
                None,
                move || active_dialog.set(Some(AboutDialog::License)),
            )
            .test_id("about-license-btn"),
        ))
        .child(ui_separator())
        .child(support_row(
            UiIcon::Info,
            "about.notices_title",
            "about.notices_desc",
            ui_button(
                move || SharedString::from(t!("about.view_doc")),
                ButtonVariant::Outline,
                ControlSize::Md,
                None,
                move || active_dialog.set(Some(AboutDialog::Notices)),
            )
            .test_id("about-notices-btn"),
        ))
}

fn support_row(
    row_icon: UiIcon,
    title_key: &'static str,
    desc_key: &'static str,
    action: impl IntoElement,
) -> View {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_4()
        .child(
            view()
                .flex_1()
                .min_w(px(0.0))
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    view()
                        .w(px(32.0))
                        .h(px(32.0))
                        .flex_shrink(0.0)
                        .items_center()
                        .justify_center()
                        .rounded(px(8.0))
                        .bg(move || theme().muted)
                        .child(icon(row_icon, 19.0, move || theme().muted_foreground)),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.0))
                        .gap_0p5()
                        .child(
                            text(move || t!(title_key))
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(move || theme().card_foreground),
                        )
                        .child(
                            text(move || t!(desc_key))
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        ),
                ),
        )
        .child(action)
}

fn whats_new_release_card(
    title_key: &'static str,
    date_key: &'static str,
    latest: bool,
    item_keys: &'static [&'static str],
) -> View {
    view()
        .p_3()
        .gap_2()
        .rounded(px(12.0))
        .border_curve(BorderCurve::Continuous)
        .bg(move || theme().muted.opacity(0.42))
        .border_1()
        .border_color(move || {
            if latest {
                theme().primary.opacity(0.45)
            } else {
                theme().border
            }
        })
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text(move || t!(title_key))
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .tabular_nums()
                        .text_color(move || theme().popover_foreground),
                )
                .child(ui_badge(
                    move || SharedString::from(t!(date_key)),
                    if latest {
                        BadgeTone::Primary
                    } else {
                        BadgeTone::Neutral
                    },
                    None,
                )),
        )
        .child(view().gap_1p5().children(item_keys.iter().map(|&key| {
            view()
                .flex_row()
                .items_start()
                .gap_2()
                .child(
                    view()
                        .w(px(5.0))
                        .h(px(5.0))
                        .mt(px(6.0))
                        .flex_shrink(0.0)
                        .rounded_full()
                        .bg(move || theme().primary)
                        .accessibility_elements_hidden(true),
                )
                .child(dynamic(move || {
                    let raw = t!(key);
                    let sep = if raw.contains(" \u{2192} ") {
                        Some(" \u{2192} ")
                    } else if raw.contains(" \u{2190} ") {
                        Some(" \u{2190} ")
                    } else {
                        None
                    };
                    if let Some(delim) = sep {
                        let mut row = view()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1();
                        for (idx, part) in raw.split(delim).enumerate() {
                            if idx > 0 {
                                row = row.child(ui_inline_arrow(12.0, move || theme().primary));
                            }
                            row = row.child(
                                text(part.to_owned())
                                    .text_xs()
                                    .text_color(move || theme().popover_foreground),
                            );
                        }
                        row.into_element()
                    } else {
                        text(raw)
                            .flex_1()
                            .min_w(px(0.0))
                            .text_xs()
                            .text_color(move || theme().popover_foreground)
                            .into_element()
                    }
                }))
        })))
}

fn about_text_dialog(store: AppStore, active_dialog: Signal<Option<AboutDialog>>) -> AnyElement {
    let close = move || active_dialog.set(None);
    let kind = active_dialog
        .get_untracked()
        .unwrap_or(AboutDialog::WhatsNew);
    let title = match kind {
        AboutDialog::WhatsNew => t!("about.whats_new"),
        AboutDialog::License => t!("about.license_title"),
        AboutDialog::Notices => t!("about.notices_title"),
    };
    let snap = store.update_state.get_untracked();
    let remote_notes = if matches!(kind, AboutDialog::WhatsNew) {
        snap.available_version
            .zip(snap.release_notes)
            .map(|(v, n)| (v, snap.release_date, n))
    } else {
        None
    };
    let body = match kind {
        AboutDialog::WhatsNew => String::new(),
        AboutDialog::License => LICENSE_TEXT.to_owned(),
        AboutDialog::Notices => THIRD_PARTY_NOTICES_TEXT.to_owned(),
    };

    dismissible_dialog(
        title.clone(),
        DialogPlacement::Centered { top: px(40.0) },
        close,
        dialog_card(
            view()
                .test_id("about-doc-dialog")
                .w(px(640.0))
                .h(move || {
                    let wh = window().height.0;
                    px(if wh > 200.0 {
                        (wh - 100.0).clamp(320.0, 540.0)
                    } else {
                        520.0
                    })
                })
                .max_h(px(540.0))
                .min_h(px(0.0))
                .child(dialog_close_button(close))
                .child(dialog_header(
                    text(title)
                        .role(AccessibilityRole::Header)
                        .text_base()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(move || theme().popover_foreground),
                ))
                .child(ui_separator())
                .child(if matches!(kind, AboutDialog::WhatsNew) {
                    scroll()
                        .w_full()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(
                            dialog_body()
                                .gap_3()
                                .children(remote_notes.map(|(ver, rel_date, notes)| {
                                    view()
                                        .p_3()
                                        .gap_2()
                                        .rounded(px(12.0))
                                        .border_curve(BorderCurve::Continuous)
                                        .bg(move || theme().primary.opacity(0.08))
                                        .border_1()
                                        .border_color(move || theme().primary.opacity(0.45))
                                        .child(
                                            view()
                                                .flex_row()
                                                .flex_wrap()
                                                .items_center()
                                                .justify_between()
                                                .gap_2()
                                                .child(
                                                    text(move || {
                                                        t!(
                                                            "updates.available_title",
                                                            version = ver.as_ref()
                                                        )
                                                    })
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(move || theme().primary),
                                                )
                                                .children(rel_date.map(|d| {
                                                    ui_badge(
                                                        move || d.clone(),
                                                        BadgeTone::Primary,
                                                        None,
                                                    )
                                                })),
                                        )
                                        .child(
                                            text(notes)
                                                .selectable(true)
                                                .text_xs()
                                                .text_color(move || theme().popover_foreground),
                                        )
                                }))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0106_title",
                                    "about.whats_new_v0106_date",
                                    true,
                                    &[
                                        "about.whats_new_v0106_item_1",
                                        "about.whats_new_v0106_item_2",
                                        "about.whats_new_v0106_item_3",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0105_title",
                                    "about.whats_new_v0105_date",
                                    false,
                                    &[
                                        "about.whats_new_v0105_item_1",
                                        "about.whats_new_v0105_item_2",
                                        "about.whats_new_v0105_item_3",
                                        "about.whats_new_v0105_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0104_title",
                                    "about.whats_new_v0104_date",
                                    false,
                                    &[
                                        "about.whats_new_v0104_item_1",
                                        "about.whats_new_v0104_item_2",
                                        "about.whats_new_v0104_item_3",
                                        "about.whats_new_v0104_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0103_title",
                                    "about.whats_new_v0103_date",
                                    false,
                                    &[
                                        "about.whats_new_v0103_item_1",
                                        "about.whats_new_v0103_item_2",
                                        "about.whats_new_v0103_item_3",
                                        "about.whats_new_v0103_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0102_title",
                                    "about.whats_new_v0102_date",
                                    false,
                                    &[
                                        "about.whats_new_v0102_item_1",
                                        "about.whats_new_v0102_item_2",
                                        "about.whats_new_v0102_item_3",
                                        "about.whats_new_v0102_item_4",
                                        "about.whats_new_v0102_item_5",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0101_title",
                                    "about.whats_new_v0101_date",
                                    false,
                                    &[
                                        "about.whats_new_v0101_item_1",
                                        "about.whats_new_v0101_item_2",
                                        "about.whats_new_v0101_item_3",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v0100_title",
                                    "about.whats_new_v0100_date",
                                    false,
                                    &[
                                        "about.whats_new_v0100_item_1",
                                        "about.whats_new_v0100_item_2",
                                        "about.whats_new_v0100_item_3",
                                        "about.whats_new_v0100_item_4",
                                        "about.whats_new_v0100_item_5",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v090_title",
                                    "about.whats_new_v090_date",
                                    false,
                                    &[
                                        "about.whats_new_v090_item_1",
                                        "about.whats_new_v090_item_2",
                                        "about.whats_new_v090_item_3",
                                        "about.whats_new_v090_item_4",
                                        "about.whats_new_v090_item_5",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v080_title",
                                    "about.whats_new_v080_date",
                                    false,
                                    &[
                                        "about.whats_new_v080_item_1",
                                        "about.whats_new_v080_item_2",
                                        "about.whats_new_v080_item_3",
                                        "about.whats_new_v080_item_4",
                                        "about.whats_new_v080_item_5",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v070_title",
                                    "about.whats_new_v070_date",
                                    false,
                                    &[
                                        "about.whats_new_v070_item_1",
                                        "about.whats_new_v070_item_2",
                                        "about.whats_new_v070_item_3",
                                        "about.whats_new_v070_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v060_title",
                                    "about.whats_new_v060_date",
                                    false,
                                    &[
                                        "about.whats_new_v060_item_1",
                                        "about.whats_new_v060_item_2",
                                        "about.whats_new_v060_item_3",
                                        "about.whats_new_v060_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v050_title",
                                    "about.whats_new_v050_date",
                                    false,
                                    &[
                                        "about.whats_new_v050_item_1",
                                        "about.whats_new_v050_item_2",
                                        "about.whats_new_v050_item_3",
                                        "about.whats_new_v050_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v040_title",
                                    "about.whats_new_v040_date",
                                    false,
                                    &[
                                        "about.whats_new_v040_item_1",
                                        "about.whats_new_v040_item_2",
                                        "about.whats_new_v040_item_3",
                                        "about.whats_new_v040_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v031_title",
                                    "about.whats_new_v031_date",
                                    false,
                                    &["about.whats_new_v031_item_1"],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v030_title",
                                    "about.whats_new_v030_date",
                                    false,
                                    &[
                                        "about.whats_new_v030_item_1",
                                        "about.whats_new_v030_item_2",
                                        "about.whats_new_v030_item_3",
                                        "about.whats_new_v030_item_4",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v021_title",
                                    "about.whats_new_v021_date",
                                    false,
                                    &[
                                        "about.whats_new_v021_item_1",
                                        "about.whats_new_v021_item_2",
                                        "about.whats_new_v021_item_3",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v020_title",
                                    "about.whats_new_v020_date",
                                    false,
                                    &[
                                        "about.whats_new_v020_item_1",
                                        "about.whats_new_v020_item_2",
                                        "about.whats_new_v020_item_3",
                                    ],
                                ))
                                .child(whats_new_release_card(
                                    "about.whats_new_v010_title",
                                    "about.whats_new_v010_date",
                                    false,
                                    &[
                                        "about.whats_new_v010_item_1",
                                        "about.whats_new_v010_item_2",
                                        "about.whats_new_v010_item_3",
                                        "about.whats_new_v010_item_4",
                                    ],
                                )),
                        )
                        .into_element()
                } else {
                    scroll()
                        .w_full()
                        .flex_1()
                        .min_h(px(0.0))
                        .child(
                            dialog_body().child(
                                text(body)
                                    .selectable(true)
                                    .text_xs()
                                    .font_family("JetBrains Mono, Consolas, monospace")
                                    .text_color(move || theme().popover_foreground),
                            ),
                        )
                        .into_element()
                })
                .children(matches!(kind, AboutDialog::WhatsNew).then(|| {
                    view().w_full().child(ui_separator()).child(
                        view()
                            .px(px(crate::ui::DIALOG_BODY_PAD_X))
                            .py(px(crate::ui::DIALOG_BODY_PAD_Y))
                            .flex_row()
                            .items_center()
                            .justify_end()
                            .gap_2()
                            .child(ui_button(
                                move || SharedString::from(t!("about.whats_new_full_changelog")),
                                ButtonVariant::Outline,
                                ControlSize::Md,
                                Some(UiIcon::ExternalLink),
                                move || open_external_url(GITHUB_RELEASES_URL),
                            )),
                    )
                })),
        ),
    )
}
