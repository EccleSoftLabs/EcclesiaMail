//! Responsive Pure-Rust NSH workspace shell combining a single themed desktop title bar,
//! OS-calibrated navigation rail with multi-account switching, custom folders, and quiet sync
//! status, responsive breakpoints (three-pane >= 1280px, drawer two-pane 900..1280px, single-pane
//! < 900px), resizable reading pane splits, Focus mode, lazy secondary workspaces, and overlay
//! hosts.

pub mod app_menu;

use ecclesiamail_core::{MailboxRole, ProviderKind};
use nsh_base::theme;
use nsh_core::element::desktop::{
    current_window as desktop_current_window, title_bar as desktop_title_bar_insets,
};
use nsh_core::prelude::*;

use crate::about_ui::{about_view, update_release_dialog};
use crate::calendar_ui::calendar_view;
use crate::collab_ui::collab_view;
use crate::composer::{composer_modal, undo_send_live_banner};
use crate::dossier_ui::{contacts_section_view, dossier_drawer};
use crate::i18n::current_direction;
use crate::onboarding::onboarding_modal;
use crate::rules_ui::rules_view;
use crate::settings_window::settings_window_host;
use crate::shell::app_menu::{sync_native_application_menu, titlebar_app_menu};
use crate::state::{
    AppStore, ComposerOpenMode, ReadingPaneLayout, SidebarMode, SyncStatus, VaultLockState,
    WorkspaceSection,
};
use crate::theme::{success, warning};
use crate::triage::keymap::bind_workspace_shortcuts;
use crate::triage::palette::{command_palette_modal, theme_picker_modal};
use crate::triage::{sender_gate_view, triage_column};
use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, animate_structural_layout, icon, shell_rail_surface,
    ui_alert, ui_button, ui_card, ui_icon_button, ui_icon_button_sized, ui_input, ui_nav_icon_row,
    ui_nav_row, ui_section_header, ui_separator, ui_tooltip,
};
use crate::updater::{UpdatePhase, format_byte_size};
use crate::viewport::email_viewport;
use crate::viewport::url_hover::phishing_confirm_modal;
use crate::views_extra::{
    attachments_view, move_to_modal, reading_list_view, shortcuts_help_modal, snooze_picker_modal,
    today_view, unsubscribe_view,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MailLayoutMode {
    Focus,
    SinglePaneList,
    SinglePaneReader,
    SplitRight,
    SplitBottom,
    ListOnly,
}

/// Renders the complete responsive EcclesiaMail workspace shell.
///
/// Hidden modals and secondary views (`Onboarding`, `Composer`, `Settings`, `CommandPalette`,
/// `ThemePicker`, `ShortcutsHelp`, `MoveTo`, `SnoozePicker`, `Today`, `ReadingList`,
/// `Attachments`, `Unsubscribe`, `SenderGate`, `Calendar`, `Contacts`, `Rules`, `TeamNotes`,
/// `Dossier`, `RawSource`) are mounted strictly lazily behind `when(...)` / `dynamic(...)` so
/// cold start stays fast and idle RAM stays low.
pub fn workspace_shell(store: AppStore) -> impl IntoElement {
    let search_ref = component_ref::<nsh_ui::Input>();
    store.register_search_ref(search_ref);
    bind_workspace_shortcuts(store, search_ref);
    sync_native_application_menu(store);

    // Sync viewport width into `store.window_width` on non-desktop / headless viewports where
    // `WindowRef::state()` is unavailable.
    let last_env_width = stored(0.0_f32);
    effect(move || {
        let w = window().width.0;
        if w > 0.0 {
            let changed = last_env_width.with(|prev| {
                let diff = (*prev - w).abs() > 0.5;
                if diff {
                    *prev = w;
                }
                diff
            });
            if changed && (!os().is_desktop() || desktop_current_window().state().is_none()) {
                store.window_width.set(w);
            }
        }
    });

    let is_compact = move || store.window_width.get() < 1280.0;
    let backup_banner_dismissed = signal(false);

    // Automatically dismiss the compact overlay drawer when expanding past 1280px.
    effect(move || {
        if store.window_width.get() >= 1280.0 && store.sidebar_drawer_open.get_untracked() {
            store.sidebar_drawer_open.set(false);
        }
    });

    let mail_layout = computed(move || {
        if store.focus_mode.get() {
            return MailLayoutMode::Focus;
        }
        if store.window_width.get() < 900.0 {
            if store.mobile_reader_open.get() {
                return MailLayoutMode::SinglePaneReader;
            }
            return MailLayoutMode::SinglePaneList;
        }
        match store.reading_pane_layout.get() {
            ReadingPaneLayout::Right => MailLayoutMode::SplitRight,
            ReadingPaneLayout::Bottom => MailLayoutMode::SplitBottom,
            ReadingPaneLayout::Hidden => MailLayoutMode::ListOnly,
        }
    });

    let on_toast_action = move |action_id: &str| match action_id {
        "undo" | "recall_send" => store.undo_last(),
        _ => {}
    };
    let is_vault_locked =
        computed(move || !matches!(store.vault_lock_state.get(), VaultLockState::Unlocked));

    view()
        .flex_1()
        .min_h(px(0.0))
        .relative()
        .direction(current_direction)
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(custom_title_bar(store))
        .child(ui_separator())
        .child(when(is_vault_locked, move || {
            vault_locked_recovery_screen(store)
        }))
        .child(when(
            move || !is_vault_locked.get(),
            move || {
                view()
                    .flex_1()
                    .min_h(px(0.0))
                    .child(undo_send_live_banner(store))
                    .child(when(
                        move || {
                            !store.has_connected_external_account()
                                && !store.welcome_dismissed.get()
                        },
                        move || first_run_welcome_strip(store),
                    ))
                    .child(when(
                        move || {
                            store.has_connected_external_account()
                                && !store.recovery_key_backed_up.get()
                                && !backup_banner_dismissed.get()
                        },
                        move || backup_reminder_strip(store, backup_banner_dismissed),
                    ))
                    .child(
                        view()
                            .flex_1()
                            .min_h(px(0.0))
                            .relative()
                            .flex_row()
                            .child(when(
                                move || {
                                    !is_compact()
                                        && !store.focus_mode.get()
                                        && store.sidebar_mode.get() == SidebarMode::Expanded
                                },
                                move || navigation_rail(store),
                            ))
                            .child(when(
                                move || {
                                    !is_compact()
                                        && !store.focus_mode.get()
                                        && store.sidebar_mode.get() == SidebarMode::Compact
                                },
                                move || compact_navigation_rail(store),
                            ))
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .min_h(px(0.0))
                                    .flex_row()
                                    .child(dynamic(move || {
                                        let section = store.active_section.get();
                                        untracked(|| match section {
                                            WorkspaceSection::Mail => {
                                                mail_workspace(store, search_ref, mail_layout)
                                                    .into_element()
                                            }
                                            WorkspaceSection::Today => {
                                                today_view(store).into_element()
                                            }
                                            WorkspaceSection::ReadingList => {
                                                reading_list_view(store).into_element()
                                            }
                                            WorkspaceSection::Attachments => {
                                                attachments_view(store).into_element()
                                            }
                                            WorkspaceSection::Unsubscribe => {
                                                unsubscribe_view(store).into_element()
                                            }
                                            WorkspaceSection::SenderGate => {
                                                sender_gate_view(store).into_element()
                                            }
                                            WorkspaceSection::Calendar => {
                                                calendar_view(store).into_element()
                                            }
                                            WorkspaceSection::Contacts => {
                                                contacts_section_view(store).into_element()
                                            }
                                            WorkspaceSection::Rules => {
                                                rules_view(store).into_element()
                                            }
                                            WorkspaceSection::TeamNotes => {
                                                collab_view(store).into_element()
                                            }
                                            WorkspaceSection::About => {
                                                about_view(store).into_element()
                                            }
                                        })
                                    })),
                            )
                            .child(when(
                                move || is_compact() && store.sidebar_drawer_open.get(),
                                move || {
                                    view()
                                        .test_id("sidebar-drawer-overlay")
                                        .absolute()
                                        .inset_0()
                                        .flex_row()
                                        .child(
                                            view()
                                                .h_full()
                                                .min_h(px(0.0))
                                                .shadow_lg()
                                                .child(navigation_rail(store)),
                                        )
                                        .child(
                                            view()
                                                .test_id("sidebar-drawer-backdrop")
                                                .flex_1()
                                                .h_full()
                                                .bg(move || theme().background.opacity(0.35))
                                                .on_press(move || {
                                                    store.sidebar_drawer_open.set(false)
                                                }),
                                        )
                                },
                            )),
                    )
            },
        ))
        // Strictly lazy overlay hosts (zero startup construction cost when closed).
        .child(when(
            move || store.palette_open.get(),
            move || command_palette_modal(store),
        ))
        .child(when(
            move || store.theme_picker_open.get(),
            move || theme_picker_modal(store),
        ))
        .child(when(
            move || store.shortcuts_help_open.get(),
            move || shortcuts_help_modal(store),
        ))
        .child(when(
            move || store.move_to_open.get(),
            move || move_to_modal(store),
        ))
        .child(when(
            move || store.snooze_picker_open.get(),
            move || snooze_picker_modal(store),
        ))
        .child(when(
            move || store.composer_open.get(),
            move || composer_modal(store),
        ))
        .child(when(
            move || store.onboarding_open.get(),
            move || onboarding_modal(store),
        ))
        .child(when(
            move || store.settings_open.get(),
            move || settings_window_host(store),
        ))
        .child(when(
            move || store.update_dialog_open.get(),
            move || update_release_dialog(store),
        ))
        .child(phishing_confirm_modal(store))
        .child(store.toasts.view(on_toast_action))
}

fn vault_locked_recovery_screen(store: AppStore) -> impl IntoElement {
    let key_input = signal(String::new());
    let unlock_error = signal(None::<String>);

    let submit_unlock = move || {
        let raw = key_input.get_untracked();
        match store.unlock_vault_with_recovery_key(&raw) {
            Ok(()) => {
                unlock_error.set(None);
                key_input.set(String::new());
            }
            Err(reason) => {
                unlock_error.set(Some(t!("vault_locked.invalid_key", reason = reason)));
            }
        }
    };

    view()
        .test_id("vault-locked-screen")
        .flex_1()
        .min_h(px(0.0))
        .p_6()
        .items_center()
        .justify_center()
        .child(
            ui_card()
                .w(px(520.0))
                .max_w(relative(1.0))
                .child(ui_alert(
                    nsh_ui::AlertVariant::Destructive,
                    move || SharedString::from(t!("vault_locked.title")),
                    move || SharedString::from(t!("vault_locked.subtitle")),
                ))
                .child(dynamic(move || match store.vault_lock_state.get() {
                    VaultLockState::Locked {
                        support_dir,
                        reason,
                        has_recovery_wrap,
                    } => {
                        let vault_path = support_dir.join("vault").display().to_string();
                        view()
                            .gap_3()
                            .child(
                                text(format!("{}: {}", t!("vault_locked.reason_label"), reason))
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(if has_recovery_wrap {
                                nsh_ui::field()
                                    .invalid(move || unlock_error.with(Option::is_some))
                                    .child(nsh_ui::field_label().child(text(move || {
                                        SharedString::from(t!("vault_locked.key_label"))
                                    })))
                                    .child(
                                        ui_input(
                                            key_input,
                                            move || {
                                                SharedString::from(t!(
                                                    "vault_locked.key_placeholder"
                                                ))
                                            },
                                            ControlSize::Md,
                                        )
                                        .accessibility_label(move || {
                                            Some(SharedString::from(t!("vault_locked.key_label")))
                                        })
                                        .test_id("vault-recovery-key-input"),
                                    )
                                    .child(nsh_ui::field_description().child(text(move || {
                                        SharedString::from(t!("vault_locked.key_help"))
                                    })))
                                    .child(nsh_ui::field_error().errors(move || {
                                        unlock_error
                                            .get()
                                            .into_iter()
                                            .collect::<nsh_ui::FieldErrors>()
                                    }))
                                    .into_element()
                            } else {
                                text(t!("vault_locked.no_wrap_notice", path = vault_path))
                                    .text_sm()
                                    .text_color(move || theme().muted_foreground)
                                    .into_element()
                            })
                            .child(when(
                                move || has_recovery_wrap,
                                move || {
                                    view().flex_row().justify_end().child(
                                        ui_button(
                                            move || {
                                                SharedString::from(t!("vault_locked.unlock_btn"))
                                            },
                                            ButtonVariant::Primary,
                                            ControlSize::Md,
                                            Some(UiIcon::Key),
                                            submit_unlock,
                                        )
                                        .test_id("vault-recovery-unlock-btn"),
                                    )
                                },
                            ))
                            .into_element()
                    }
                    VaultLockState::Unlocked => view().into_element(),
                })),
        )
}

fn mail_workspace(
    store: AppStore,
    search_ref: ComponentRef<nsh_ui::Input>,
    mail_layout: Memo<MailLayoutMode>,
) -> View {
    let bottom_list_height = signal(280.0_f32);

    view()
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .child(dynamic(move || {
            let mode = mail_layout.get();
            untracked(|| match mode {
                MailLayoutMode::Focus => view()
                    .test_id("focus-mode-workspace")
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .child(
                        view()
                            .w_full()
                            .px_4()
                            .py_1p5()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .bg(move || theme().muted.opacity(0.55))
                            .border_b(px(1.0))
                            .border_b_color(move || theme().border)
                            .child(
                                view()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(icon(UiIcon::EyeOff, 14.0, move || {
                                        theme().muted_foreground
                                    }))
                                    .child(
                                        text(move || t!("viewport.focus_mode"))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(move || theme().muted_foreground),
                                    ),
                            )
                            .child(
                                ui_button(
                                    move || SharedString::from(t!("viewport.exit_focus")),
                                    ButtonVariant::Outline,
                                    ControlSize::Sm,
                                    Some(UiIcon::Columns),
                                    move || store.toggle_focus_mode(),
                                )
                                .test_id("exit-focus-mode-btn"),
                            ),
                    )
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .min_h(px(0.0))
                            .flex_row()
                            .child(email_viewport(store))
                            .child(when(
                                move || store.dossier_open.get(),
                                move || dossier_drawer(store),
                            )),
                    )
                    .into_element(),
                MailLayoutMode::SinglePaneList => view()
                    .test_id("single-pane-list")
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .child(triage_column(store, search_ref))
                    .into_element(),
                MailLayoutMode::SinglePaneReader => view()
                    .test_id("single-pane-reader")
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .flex_row()
                    .child(email_viewport(store))
                    .child(when(
                        move || store.dossier_open.get(),
                        move || dossier_drawer(store),
                    ))
                    .into_element(),
                MailLayoutMode::SplitRight => view()
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .flex_row()
                    .child(
                        view()
                            .w(move || px(store.list_pane_width.get()))
                            .min_w(px(260.0))
                            .max_w(px(520.0))
                            .h_full()
                            .min_h(px(0.0))
                            .flex_shrink(0.0)
                            .overflow_hidden()
                            .child(triage_column(store, search_ref)),
                    )
                    .child(vertical_pane_divider(store))
                    .child(email_viewport(store))
                    .child(when(
                        move || store.dossier_open.get(),
                        move || dossier_drawer(store),
                    ))
                    .into_element(),
                MailLayoutMode::SplitBottom => view()
                    .test_id("split-bottom-workspace")
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .child(
                        view()
                            .w_full()
                            .h(move || px(bottom_list_height.get()))
                            .min_h(px(180.0))
                            .flex_shrink(0.0)
                            .overflow_hidden()
                            .child(triage_column(store, search_ref)),
                    )
                    .child(horizontal_pane_divider(bottom_list_height))
                    .child(
                        view()
                            .flex_1()
                            .min_w(px(0.0))
                            .min_h(px(0.0))
                            .flex_row()
                            .child(email_viewport(store))
                            .child(when(
                                move || store.dossier_open.get(),
                                move || dossier_drawer(store),
                            )),
                    )
                    .into_element(),
                MailLayoutMode::ListOnly => view()
                    .test_id("reading-pane-hidden-workspace")
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .child(triage_column(store, search_ref))
                    .into_element(),
            })
        }))
}

fn vertical_pane_divider(store: AppStore) -> impl IntoElement {
    let dragging = signal(false);
    let hovered = signal(false);
    let start_width = stored(340.0_f32);

    view()
        .test_id("pane-resize-divider")
        .w(px(6.0))
        .h_full()
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .cursor(Cursor::ColResize)
        .focusable(true)
        .label(move || SharedString::from(t!("settings.layout_title")))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .on_mouse_enter(move |_: &MouseEvent| hovered.set(true))
        .on_mouse_leave(move |_: &MouseEvent| hovered.set(false))
        .claim_touches(TouchClaim::on_start())
        .keep_touches(true)
        .on_responder_grant(move |_: &ResponderEvent| {
            start_width.with(|w| *w = store.list_pane_width.get_untracked());
            dragging.set(true);
        })
        .on_responder_move(move |e: &ResponderEvent| {
            let sign = if current_direction() == LayoutDirection::Rtl {
                -1.0
            } else {
                1.0
            };
            let base = start_width.with(|w| *w);
            let next = (base + e.gesture.delta.x.0 * sign).clamp(260.0, 520.0);
            store.list_pane_width.set(next);
        })
        .on_responder_release(move |_: &ResponderEvent| {
            dragging.set(false);
            store.set_list_pane_width(store.list_pane_width.get_untracked());
        })
        .on_responder_terminate(move |_: &ResponderEvent| {
            dragging.set(false);
            store.set_list_pane_width(store.list_pane_width.get_untracked());
        })
        .on_press(move |e: &PressEvent| {
            if e.clicks >= 2 {
                store.set_list_pane_width(340.0);
            }
        })
        .child(
            view()
                .w(move || {
                    if dragging.get() || hovered.get() {
                        px(2.0)
                    } else {
                        px(1.0)
                    }
                })
                .h_full()
                .bg(move || {
                    if dragging.get() {
                        theme().primary
                    } else if hovered.get() {
                        theme().primary.opacity(0.60)
                    } else {
                        theme().border
                    }
                }),
        )
}

fn horizontal_pane_divider(list_height: Signal<f32>) -> impl IntoElement {
    let dragging = signal(false);
    let hovered = signal(false);
    let start_height = stored(280.0_f32);

    view()
        .test_id("pane-horizontal-divider")
        .w_full()
        .h(px(6.0))
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .cursor(Cursor::RowResize)
        .on_mouse_enter(move |_: &MouseEvent| hovered.set(true))
        .on_mouse_leave(move |_: &MouseEvent| hovered.set(false))
        .claim_touches(TouchClaim::on_start())
        .keep_touches(true)
        .on_responder_grant(move |_: &ResponderEvent| {
            start_height.with(|h| *h = list_height.get_untracked());
            dragging.set(true);
        })
        .on_responder_move(move |e: &ResponderEvent| {
            let base = start_height.with(|h| *h);
            let next = (base + e.gesture.delta.y.0).clamp(180.0, 520.0);
            list_height.set(next);
        })
        .on_responder_release(move |_: &ResponderEvent| dragging.set(false))
        .on_responder_terminate(move |_: &ResponderEvent| dragging.set(false))
        .on_press(move |e: &PressEvent| {
            if e.clicks >= 2 {
                list_height.set(280.0);
            }
        })
        .child(
            view()
                .h(move || {
                    if dragging.get() || hovered.get() {
                        px(2.0)
                    } else {
                        px(1.0)
                    }
                })
                .w_full()
                .bg(move || {
                    if dragging.get() {
                        theme().primary
                    } else if hovered.get() {
                        theme().primary.opacity(0.60)
                    } else {
                        theme().border
                    }
                }),
        )
}

fn sidebar_toggle_button(store: AppStore) -> impl IntoElement {
    let is_compact = move || store.window_width.get() < 1280.0;
    ui_icon_button_sized(
        UiIcon::Sidebar,
        22.0,
        move || {
            let key = if is_compact() {
                "nav.collapse_sidebar"
            } else {
                match store.sidebar_mode.get() {
                    SidebarMode::Expanded => "nav.sidebar_to_icons",
                    SidebarMode::Compact => "nav.sidebar_hide",
                    SidebarMode::Hidden => "nav.sidebar_show",
                }
            };
            Some(SharedString::from(t!(key)))
        },
        ControlSize::Md,
        move || {
            if is_compact() {
                store.sidebar_drawer_open.get()
            } else {
                store.sidebar_mode.get() != SidebarMode::Expanded
            }
        },
        move || {
            animate_structural_layout();
            if store.window_width.get_untracked() < 1280.0 {
                store.sidebar_drawer_open.update(|v| *v = !*v);
            } else {
                store.cycle_sidebar_mode();
            }
        },
    )
    .test_id("titlebar-sidebar-btn")
}

fn first_run_welcome_strip(store: AppStore) -> impl IntoElement {
    view()
        .test_id("first-run-welcome-banner")
        .w_full()
        .px_4()
        .py_1p5()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_2()
        .bg(move || theme().muted.opacity(0.55))
        .border_b(px(1.0))
        .border_b_color(move || theme().border)
        .child(
            view()
                .flex_1()
                .min_w(px(200.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(UiIcon::Mail, 15.0, move || theme().primary))
                .child(
                    text(move || t!("onboarding.connect_banner"))
                        .text_xs()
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
                        move || SharedString::from(t!("nav.add_account")),
                        ButtonVariant::Secondary,
                        ControlSize::Sm,
                        Some(UiIcon::Plus),
                        move || store.open_onboarding(),
                    )
                    .test_id("welcome-add-account-btn"),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("onboarding.dismiss_samples")),
                        ButtonVariant::Ghost,
                        ControlSize::Sm,
                        None,
                        move || store.dismiss_welcome_samples(),
                    )
                    .test_id("welcome-dismiss-samples-btn"),
                ),
        )
}

fn backup_reminder_strip(store: AppStore, dismissed: Signal<bool>) -> impl IntoElement {
    view()
        .test_id("backup-reminder-banner")
        .w_full()
        .px_4()
        .py_2()
        .flex_row()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_2()
        .bg(move || theme().muted.opacity(0.55))
        .border_b(px(1.0))
        .border_b_color(move || theme().border)
        .child(
            view()
                .flex_1()
                .min_w(px(200.0))
                .flex_row()
                .items_center()
                .gap_2()
                .child(icon(UiIcon::Key, 14.0, warning))
                .child(
                    text(move || t!("settings.backup_reminder"))
                        .text_xs()
                        .text_color(move || theme().foreground),
                ),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(ui_button(
                    move || SharedString::from(t!("settings.recovery_key_title")),
                    ButtonVariant::Secondary,
                    ControlSize::Sm,
                    Some(UiIcon::ShieldCheck),
                    move || store.open_settings(),
                ))
                .child(ui_button(
                    move || SharedString::from(t!("settings.backup_mark_saved")),
                    ButtonVariant::Ghost,
                    ControlSize::Sm,
                    Some(UiIcon::Check),
                    move || store.mark_recovery_key_backed_up(),
                ))
                .child(ui_icon_button(
                    UiIcon::Close,
                    move || Some(SharedString::from(t!("viewport.close"))),
                    ControlSize::Sm,
                    || false,
                    move || dismissed.set(true),
                )),
        )
}

fn custom_title_bar(store: AppStore) -> impl IntoElement {
    let insets = move || desktop_title_bar_insets();

    view()
        .w_full()
        .min_h(move || {
            let h = insets().top.0;
            px(if h > 36.0 { h } else { 42.0 })
        })
        .ps(move || px(2.0 + insets().left.0))
        .pe(move || px(12.0 + insets().right.0))
        .py_1p5()
        .flex_row()
        .items_center()
        .justify_between()
        .gap_3()
        .bg(move || theme().sidebar)
        .window_drag(true)
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1p5()
                .window_drag(false)
                .child(titlebar_app_menu(store))
                .child(when(
                    move || !store.focus_mode.get(),
                    move || sidebar_toggle_button(store),
                )),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_1p5()
                .window_drag(false)
                .child(titlebar_update_pill(store))
                .child(
                    ui_icon_button_sized(
                        UiIcon::EyeOff,
                        23.0,
                        move || {
                            Some(SharedString::from(if store.focus_mode.get() {
                                t!("viewport.exit_focus")
                            } else {
                                t!("viewport.focus_mode")
                            }))
                        },
                        ControlSize::Md,
                        move || store.focus_mode.get(),
                        move || store.toggle_focus_mode(),
                    )
                    .test_id("titlebar-focus-btn"),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("command.compose")),
                        ButtonVariant::Primary,
                        ControlSize::Sm,
                        Some(UiIcon::Compose),
                        move || store.open_composer(ComposerOpenMode::New),
                    )
                    .test_id("titlebar-compose-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Command,
                        23.0,
                        move || Some(SharedString::from(t!("command.palette"))),
                        ControlSize::Md,
                        move || store.palette_open.get(),
                        move || store.open_palette(),
                    )
                    .test_id("titlebar-palette-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::HelpCircle,
                        23.0,
                        move || Some(SharedString::from(t!("nav.shortcuts_help"))),
                        ControlSize::Md,
                        move || store.shortcuts_help_open.get(),
                        move || store.open_shortcuts_help(),
                    )
                    .test_id("titlebar-shortcuts-btn"),
                )
                .child(
                    ui_icon_button_sized(
                        UiIcon::Settings,
                        23.0,
                        move || Some(SharedString::from(t!("nav.settings"))),
                        ControlSize::Md,
                        move || store.settings_open.get(),
                        move || store.open_settings(),
                    )
                    .test_id("titlebar-settings-btn"),
                ),
        )
}

fn navigation_rail(store: AppStore) -> impl IntoElement {
    let mailboxes: [(MailboxRole, UiIcon, &'static str); 6] = [
        (MailboxRole::Inbox, UiIcon::Inbox, "nav.inbox"),
        (MailboxRole::Sent, UiIcon::Send, "nav.sent"),
        (MailboxRole::Drafts, UiIcon::Draft, "nav.drafts"),
        (MailboxRole::Archive, UiIcon::Archive, "nav.archive"),
        (MailboxRole::Spam, UiIcon::AlertOctagon, "nav.spam"),
        (MailboxRole::Trash, UiIcon::Trash, "nav.trash"),
    ];
    let show_new_folder = signal(false);
    let new_folder_draft = signal(String::new());

    let close_drawer_if_compact = move || {
        if store.window_width.get_untracked() < 1280.0 {
            store.sidebar_drawer_open.set(false);
        }
    };

    let external_accounts = computed(move || {
        store.accounts.with(|accs| {
            accs.iter()
                .filter(|a| a.provider != ProviderKind::LocalOnly)
                .cloned()
                .collect::<Vec<_>>()
        })
    });

    let sidebar_width = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_width())
    };
    let item_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_item_gap())
    };
    let section_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_section_gap())
    };

    shell_rail_surface(
        view()
            .test_id("navigation-rail")
            .w(sidebar_width)
            .min_w(px(180.0))
            .h_full()
            .min_h(px(0.0))
            .border_e(px(1.0))
            .border_e_color(move || theme().sidebar_border),
    )
    .child(
        scroll().flex_1().min_h(px(0.0)).child(
            view()
                .px_2()
                .py_3()
                .gap(section_gap)
                .child(
                    view()
                        .gap(item_gap)
                        .child(
                            text(move || t!("nav.accounts"))
                                .role(AccessibilityRole::Header)
                                .ps(px(6.0))
                                .text_sm()
                                .font_weight(FontWeight::BOLD)
                                .text_color(move || theme().sidebar_foreground),
                        )
                        .child(when(
                            move || store.has_connected_external_account(),
                            move || {
                                view()
                                    .gap(item_gap)
                                    .child(when(
                                        move || external_accounts.with(|v| v.len() > 1),
                                        move || {
                                            ui_nav_row(
                                                UiIcon::Inbox,
                                                move || SharedString::from(t!("nav.unified_inbox")),
                                                move || {
                                                    store.active_section.get()
                                                        == WorkspaceSection::Mail
                                                        && store
                                                            .active_account_id
                                                            .with(Option::is_none)
                                                },
                                                || None,
                                                move || {
                                                    store.active_account_id.set(None);
                                                    store
                                                        .active_section
                                                        .set(WorkspaceSection::Mail);
                                                    close_drawer_if_compact();
                                                },
                                            )
                                        },
                                    ))
                                    .child(each(
                                        external_accounts,
                                        |a| a.id.as_str().to_owned(),
                                        move |acc, _| {
                                            let acc_id = acc.get_untracked().id;
                                            let acc_id_sel = acc_id.clone();
                                            let acc_id_press = acc_id;
                                            let is_selected = computed(move || {
                                                store.active_section.get() == WorkspaceSection::Mail
                                                    && store.active_account_id.with(|opt| {
                                                        opt.as_ref() == Some(&acc_id_sel)
                                                    })
                                            });
                                            ui_nav_row(
                                                UiIcon::Lock,
                                                move || SharedString::from(acc.get().display_name),
                                                move || is_selected.get(),
                                                || None,
                                                move || {
                                                    store
                                                        .active_account_id
                                                        .set(Some(acc_id_press.clone()));
                                                    store
                                                        .active_section
                                                        .set(WorkspaceSection::Mail);
                                                    close_drawer_if_compact();
                                                },
                                            )
                                        },
                                    ))
                            },
                        ))
                        .child(
                            ui_nav_row(
                                UiIcon::Plus,
                                move || SharedString::from(t!("nav.add_account")),
                                move || store.onboarding_open.get(),
                                || None,
                                move || {
                                    close_drawer_if_compact();
                                    store.open_onboarding();
                                },
                            )
                            .test_id("rail-add-account-btn"),
                        ),
                )
                .child(ui_separator())
                .child(
                    view()
                        .gap(item_gap)
                        .children(mailboxes.iter().map(|&(role, ic, key)| {
                            ui_nav_row(
                                ic,
                                move || SharedString::from(t!(key)),
                                move || {
                                    store.active_section.get() == WorkspaceSection::Mail
                                        && store.active_custom_folder.with(Option::is_none)
                                        && store.active_mailbox.get() == role
                                },
                                move || {
                                    if role == MailboxRole::Inbox {
                                        Some(store.inbox_unread_count.get())
                                    } else {
                                        None
                                    }
                                },
                                move || {
                                    batch(|| {
                                        store.active_custom_folder.set(None);
                                        store.active_section.set(WorkspaceSection::Mail);
                                        store.active_mailbox.set(role);
                                        store.mobile_reader_open.set(false);
                                    });
                                    store.reload_threads();
                                    close_drawer_if_compact();
                                },
                            )
                        }))
                        .child(when(
                            move || {
                                !store.pending_outbox.with(Vec::is_empty)
                                    || store.active_mailbox.get() == MailboxRole::Outbox
                            },
                            move || {
                                ui_nav_row(
                                    UiIcon::Clock,
                                    move || SharedString::from(t!("nav.outbox")),
                                    move || {
                                        store.active_section.get() == WorkspaceSection::Mail
                                            && store.active_custom_folder.with(Option::is_none)
                                            && store.active_mailbox.get() == MailboxRole::Outbox
                                    },
                                    move || Some(store.pending_outbox.with(Vec::len)),
                                    move || {
                                        batch(|| {
                                            store.active_custom_folder.set(None);
                                            store.active_section.set(WorkspaceSection::Mail);
                                            store.active_mailbox.set(MailboxRole::Outbox);
                                            store.mobile_reader_open.set(false);
                                        });
                                        close_drawer_if_compact();
                                    },
                                )
                                .test_id("rail-outbox-btn")
                            },
                        )),
                )
                .child(ui_separator())
                .child(
                    view()
                        .gap(item_gap)
                        .child(
                            view()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap_1()
                                .child(
                                    ui_section_header(move || {
                                        SharedString::from(t!("nav.folders"))
                                    })
                                    .ps(px(6.0)),
                                )
                                .child(
                                    ui_icon_button_sized(
                                        UiIcon::FolderPlus,
                                        22.0,
                                        move || Some(SharedString::from(t!("nav.new_folder"))),
                                        ControlSize::Md,
                                        move || show_new_folder.get(),
                                        move || show_new_folder.update(|v| *v = !*v),
                                    )
                                    .test_id("rail-new-folder-btn"),
                                ),
                        )
                        .child(when(show_new_folder, move || {
                            view()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    ui_input(
                                        new_folder_draft,
                                        move || SharedString::from(t!("nav.new_folder")),
                                        ControlSize::Sm,
                                    )
                                    .flex_1()
                                    .test_id("rail-new-folder-input"),
                                )
                                .child(
                                    ui_icon_button(
                                        UiIcon::Check,
                                        move || Some(SharedString::from(t!("nav.folders"))),
                                        ControlSize::Sm,
                                        || false,
                                        move || {
                                            let name = new_folder_draft.get_untracked();
                                            if !name.trim().is_empty() {
                                                store.create_custom_folder(&name);
                                                new_folder_draft.set(String::new());
                                                show_new_folder.set(false);
                                            }
                                        },
                                    )
                                    .test_id("rail-new-folder-confirm-btn"),
                                )
                        }))
                        .child(each(
                            store.custom_folders,
                            |name| name.clone(),
                            move |folder_sig, _| {
                                let name_sel = folder_sig.get_untracked();
                                let name_press = name_sel.clone();
                                let name_rename_init = name_sel.clone();
                                let name_rename_apply = name_sel.clone();
                                let name_del = name_sel.clone();
                                let editing = signal(false);
                                let rename_draft = signal(name_rename_init);
                                let is_selected = computed(move || {
                                    store.active_section.get() == WorkspaceSection::Mail
                                        && store.active_custom_folder.with(|opt| {
                                            opt.as_deref()
                                                .is_some_and(|f| f.eq_ignore_ascii_case(&name_sel))
                                        })
                                });
                                when(editing, move || {
                                    let old = name_rename_apply.clone();
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            ui_input(
                                                rename_draft,
                                                move || SharedString::from(t!("nav.rename_folder")),
                                                ControlSize::Sm,
                                            )
                                            .flex_1(),
                                        )
                                        .child(ui_icon_button(
                                            UiIcon::Check,
                                            move || {
                                                Some(SharedString::from(t!("nav.rename_folder")))
                                            },
                                            ControlSize::Sm,
                                            || false,
                                            move || {
                                                let next = rename_draft.get_untracked();
                                                store.rename_custom_folder(&old, &next);
                                                editing.set(false);
                                            },
                                        ))
                                        .child(ui_icon_button(
                                            UiIcon::Close,
                                            move || Some(SharedString::from(t!("viewport.close"))),
                                            ControlSize::Sm,
                                            || false,
                                            move || editing.set(false),
                                        ))
                                })
                                .otherwise(move || {
                                    let press_name = name_press.clone();
                                    let del_name = name_del.clone();
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .gap_0p5()
                                        .child(
                                            ui_nav_row(
                                                UiIcon::Folder,
                                                move || SharedString::from(folder_sig.get()),
                                                move || is_selected.get(),
                                                || None,
                                                move || {
                                                    batch(|| {
                                                        store.active_custom_folder.set(Some(
                                                            SharedString::from(press_name.clone()),
                                                        ));
                                                        store
                                                            .active_section
                                                            .set(WorkspaceSection::Mail);
                                                        store.mobile_reader_open.set(false);
                                                    });
                                                    store.reload_threads();
                                                    close_drawer_if_compact();
                                                },
                                            )
                                            .flex_1(),
                                        )
                                        .child(ui_icon_button(
                                            UiIcon::Compose,
                                            move || {
                                                Some(SharedString::from(t!("nav.rename_folder")))
                                            },
                                            ControlSize::Sm,
                                            || false,
                                            move || {
                                                rename_draft.set(folder_sig.get_untracked());
                                                editing.set(true);
                                            },
                                        ))
                                        .child(ui_icon_button(
                                            UiIcon::Close,
                                            move || Some(SharedString::from(t!("viewport.close"))),
                                            ControlSize::Sm,
                                            || false,
                                            move || store.delete_custom_folder(&del_name),
                                        ))
                                })
                            },
                        )),
                )
                .child(ui_separator())
                .child(
                    view()
                        .gap(item_gap)
                        .child(
                            ui_section_header(move || SharedString::from(t!("nav.workspace")))
                                .ps(px(6.0)),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Sun,
                                move || SharedString::from(t!("nav.today")),
                                move || store.active_section.get() == WorkspaceSection::Today,
                                move || {
                                    let n = store.snoozed_threads.with(|m| m.len());
                                    (n > 0).then_some(n)
                                },
                                move || {
                                    store.active_section.set(WorkspaceSection::Today);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-today-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::BookOpen,
                                move || SharedString::from(t!("nav.reading_list")),
                                move || store.active_section.get() == WorkspaceSection::ReadingList,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::ReadingList);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-reading-list-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Paperclip,
                                move || SharedString::from(t!("nav.attachments")),
                                move || store.active_section.get() == WorkspaceSection::Attachments,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::Attachments);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-attachments-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::MailOpen,
                                move || SharedString::from(t!("nav.unsubscribe")),
                                move || store.active_section.get() == WorkspaceSection::Unsubscribe,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::Unsubscribe);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-unsubscribe-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Shield,
                                move || SharedString::from(t!("nav.sender_gate")),
                                move || store.active_section.get() == WorkspaceSection::SenderGate,
                                move || Some(store.sender_gate_queue.with(Vec::len)),
                                move || {
                                    store.active_section.set(WorkspaceSection::SenderGate);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-sender-gate-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Calendar,
                                move || SharedString::from(t!("nav.calendar")),
                                move || store.active_section.get() == WorkspaceSection::Calendar,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::Calendar);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-calendar-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Users,
                                move || SharedString::from(t!("nav.contacts")),
                                move || store.active_section.get() == WorkspaceSection::Contacts,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::Contacts);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-contacts-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Sliders,
                                move || SharedString::from(t!("nav.rules")),
                                move || store.active_section.get() == WorkspaceSection::Rules,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::Rules);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-rules-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::MessageSquare,
                                move || SharedString::from(t!("nav.team_notes")),
                                move || store.active_section.get() == WorkspaceSection::TeamNotes,
                                || None,
                                move || {
                                    store.active_section.set(WorkspaceSection::TeamNotes);
                                    close_drawer_if_compact();
                                },
                            )
                            .test_id("rail-team-notes-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Settings,
                                move || SharedString::from(t!("nav.settings")),
                                move || store.settings_open.get(),
                                || None,
                                move || {
                                    close_drawer_if_compact();
                                    store.open_settings();
                                },
                            )
                            .child(when(
                                move || {
                                    let skipped = store.skipped_update_version.get();
                                    store.update_state.with(|u| {
                                        matches!(
                                            u.phase,
                                            UpdatePhase::Available | UpdatePhase::Ready
                                        ) && u
                                            .available_version
                                            .as_deref()
                                            .is_none_or(|v| skipped.is_empty() || v != skipped)
                                    })
                                },
                                || {
                                    view()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .flex_shrink(0.0)
                                        .rounded_full()
                                        .bg(move || theme().primary)
                                        .accessibility_elements_hidden(true)
                                },
                            ))
                            .test_id("rail-settings-btn"),
                        )
                        .child(
                            ui_nav_row(
                                UiIcon::Info,
                                move || SharedString::from(t!("nav.about")),
                                move || store.active_section.get() == WorkspaceSection::About,
                                || None,
                                move || {
                                    close_drawer_if_compact();
                                    store.open_about();
                                },
                            )
                            .child(when(
                                move || {
                                    let skipped = store.skipped_update_version.get();
                                    store.update_state.with(|u| {
                                        u.is_offering()
                                            && u.available_version
                                                .as_deref()
                                                .is_none_or(|v| skipped.is_empty() || v != skipped)
                                    })
                                },
                                || {
                                    view()
                                        .w(px(7.0))
                                        .h(px(7.0))
                                        .flex_shrink(0.0)
                                        .rounded_full()
                                        .bg(move || theme().primary)
                                        .accessibility_elements_hidden(true)
                                },
                            ))
                            .test_id("rail-about-btn"),
                        ),
                ),
        ),
    )
    .child(ui_separator())
    .child(live_sync_status_footer(store))
}

fn compact_navigation_rail(store: AppStore) -> impl IntoElement {
    let mailboxes: [(MailboxRole, UiIcon, &'static str); 6] = [
        (MailboxRole::Inbox, UiIcon::Inbox, "nav.inbox"),
        (MailboxRole::Sent, UiIcon::Send, "nav.sent"),
        (MailboxRole::Drafts, UiIcon::Draft, "nav.drafts"),
        (MailboxRole::Archive, UiIcon::Archive, "nav.archive"),
        (MailboxRole::Spam, UiIcon::AlertOctagon, "nav.spam"),
        (MailboxRole::Trash, UiIcon::Trash, "nav.trash"),
    ];
    let item_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_item_gap())
    };
    let section_gap = move || {
        px(store
            .theme_choice
            .get()
            .look
            .advanced
            .effective_sidebar_section_gap()
            .min(18.0))
    };
    let rail_width = move || px((store.ui_icon_size.get() + 28.0).clamp(52.0, 68.0));

    let has_update_dot = move || {
        let skipped = store.skipped_update_version.get();
        store.update_state.with(|u| {
            u.is_offering()
                && u.available_version
                    .as_deref()
                    .is_none_or(|v| skipped.is_empty() || v != skipped)
        })
    };

    shell_rail_surface(
        view()
            .test_id("navigation-rail-compact")
            .w(rail_width)
            .min_w(px(52.0))
            .flex_shrink(0.0)
            .h_full()
            .min_h(px(0.0))
            .border_e(px(1.0))
            .border_e_color(move || theme().sidebar_border),
    )
    .child(
        scroll().flex_1().min_h(px(0.0)).child(
            view()
                .px_1p5()
                .py_2p5()
                .items_center()
                .gap(section_gap)
                .child(
                    view()
                        .w_full()
                        .gap(item_gap)
                        .children(mailboxes.iter().map(|&(role, ic, key)| {
                            ui_nav_icon_row(
                                ic,
                                move || SharedString::from(t!(key)),
                                move || {
                                    store.active_section.get() == WorkspaceSection::Mail
                                        && store.active_custom_folder.with(Option::is_none)
                                        && store.active_mailbox.get() == role
                                },
                                move || {
                                    if role == MailboxRole::Inbox {
                                        Some(store.inbox_unread_count.get())
                                    } else {
                                        None
                                    }
                                },
                                || false,
                                move || {
                                    batch(|| {
                                        store.active_custom_folder.set(None);
                                        store.active_section.set(WorkspaceSection::Mail);
                                        store.active_mailbox.set(role);
                                        store.mobile_reader_open.set(false);
                                    });
                                    store.reload_threads();
                                },
                            )
                        }))
                        .child(when(
                            move || {
                                !store.pending_outbox.with(Vec::is_empty)
                                    || store.active_mailbox.get() == MailboxRole::Outbox
                            },
                            move || {
                                ui_nav_icon_row(
                                    UiIcon::Clock,
                                    move || SharedString::from(t!("nav.outbox")),
                                    move || {
                                        store.active_section.get() == WorkspaceSection::Mail
                                            && store.active_custom_folder.with(Option::is_none)
                                            && store.active_mailbox.get() == MailboxRole::Outbox
                                    },
                                    move || Some(store.pending_outbox.with(Vec::len)),
                                    || false,
                                    move || {
                                        batch(|| {
                                            store.active_custom_folder.set(None);
                                            store.active_section.set(WorkspaceSection::Mail);
                                            store.active_mailbox.set(MailboxRole::Outbox);
                                            store.mobile_reader_open.set(false);
                                        });
                                    },
                                )
                                .test_id("compact-rail-outbox-btn")
                            },
                        ))
                        .child(each(
                            store.custom_folders,
                            |name| name.clone(),
                            move |folder_sig, _| {
                                let name_sel = folder_sig.get_untracked();
                                let name_press = name_sel.clone();
                                let is_selected = computed(move || {
                                    store.active_section.get() == WorkspaceSection::Mail
                                        && store.active_custom_folder.with(|opt| {
                                            opt.as_deref()
                                                .is_some_and(|f| f.eq_ignore_ascii_case(&name_sel))
                                        })
                                });
                                ui_nav_icon_row(
                                    UiIcon::Folder,
                                    move || SharedString::from(folder_sig.get()),
                                    move || is_selected.get(),
                                    || None,
                                    || false,
                                    move || {
                                        batch(|| {
                                            store
                                                .active_custom_folder
                                                .set(Some(SharedString::from(name_press.clone())));
                                            store.active_section.set(WorkspaceSection::Mail);
                                            store.mobile_reader_open.set(false);
                                        });
                                        store.reload_threads();
                                    },
                                )
                            },
                        )),
                )
                .child(ui_separator())
                .child(
                    view()
                        .w_full()
                        .gap(item_gap)
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Sun,
                                move || SharedString::from(t!("nav.today")),
                                move || store.active_section.get() == WorkspaceSection::Today,
                                move || {
                                    let n = store.snoozed_threads.with(|m| m.len());
                                    (n > 0).then_some(n)
                                },
                                || false,
                                move || store.active_section.set(WorkspaceSection::Today),
                            )
                            .test_id("compact-rail-today-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::BookOpen,
                                move || SharedString::from(t!("nav.reading_list")),
                                move || store.active_section.get() == WorkspaceSection::ReadingList,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::ReadingList),
                            )
                            .test_id("compact-rail-reading-list-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Paperclip,
                                move || SharedString::from(t!("nav.attachments")),
                                move || store.active_section.get() == WorkspaceSection::Attachments,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Attachments),
                            )
                            .test_id("compact-rail-attachments-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::MailOpen,
                                move || SharedString::from(t!("nav.unsubscribe")),
                                move || store.active_section.get() == WorkspaceSection::Unsubscribe,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Unsubscribe),
                            )
                            .test_id("compact-rail-unsubscribe-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Shield,
                                move || SharedString::from(t!("nav.sender_gate")),
                                move || store.active_section.get() == WorkspaceSection::SenderGate,
                                move || Some(store.sender_gate_queue.with(Vec::len)),
                                || false,
                                move || store.active_section.set(WorkspaceSection::SenderGate),
                            )
                            .test_id("compact-rail-sender-gate-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Calendar,
                                move || SharedString::from(t!("nav.calendar")),
                                move || store.active_section.get() == WorkspaceSection::Calendar,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Calendar),
                            )
                            .test_id("compact-rail-calendar-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Users,
                                move || SharedString::from(t!("nav.contacts")),
                                move || store.active_section.get() == WorkspaceSection::Contacts,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Contacts),
                            )
                            .test_id("compact-rail-contacts-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Sliders,
                                move || SharedString::from(t!("nav.rules")),
                                move || store.active_section.get() == WorkspaceSection::Rules,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::Rules),
                            )
                            .test_id("compact-rail-rules-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::MessageSquare,
                                move || SharedString::from(t!("nav.team_notes")),
                                move || store.active_section.get() == WorkspaceSection::TeamNotes,
                                || None,
                                || false,
                                move || store.active_section.set(WorkspaceSection::TeamNotes),
                            )
                            .test_id("compact-rail-team-notes-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Plus,
                                move || SharedString::from(t!("nav.add_account")),
                                move || store.onboarding_open.get(),
                                || None,
                                || false,
                                move || store.open_onboarding(),
                            )
                            .test_id("compact-rail-add-account-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Settings,
                                move || SharedString::from(t!("nav.settings")),
                                move || store.settings_open.get(),
                                || None,
                                has_update_dot,
                                move || store.open_settings(),
                            )
                            .test_id("compact-rail-settings-btn"),
                        )
                        .child(
                            ui_nav_icon_row(
                                UiIcon::Info,
                                move || SharedString::from(t!("nav.about")),
                                move || store.active_section.get() == WorkspaceSection::About,
                                || None,
                                has_update_dot,
                                move || store.open_about(),
                            )
                            .test_id("compact-rail-about-btn"),
                        ),
                ),
        ),
    )
    .child(ui_separator())
    .child(
        view()
            .test_id("compact-sync-status-footer")
            .w_full()
            .py_2p5()
            .items_center()
            .justify_center()
            .tooltip(ui_tooltip(move || {
                SharedString::from(match store.sync_status.get() {
                    SyncStatus::Synced => {
                        let when_str = store.last_synced_label.get();
                        t!("sync.up_to_date_when", when = when_str.as_ref())
                    }
                    SyncStatus::Syncing => t!("sync.syncing"),
                    SyncStatus::Offline { queued } => {
                        t!("sync.offline_queued", count = queued.to_string())
                    }
                    SyncStatus::AuthError(_) => t!("sync.auth_error"),
                })
            }))
            .child(view().w(px(8.0)).h(px(8.0)).rounded_full().bg(move || {
                match store.sync_status.get() {
                    SyncStatus::Synced => success(),
                    SyncStatus::Syncing => theme().primary,
                    SyncStatus::Offline { .. } => warning(),
                    SyncStatus::AuthError(_) => theme().destructive,
                }
            })),
    )
}

fn live_sync_status_footer(store: AppStore) -> impl IntoElement {
    view()
        .test_id("sync-status-footer")
        .px_3()
        .py_2()
        .flex_row()
        .items_center()
        .gap_2()
        .child(
            view()
                .w(px(6.0))
                .h(px(6.0))
                .flex_shrink(0.0)
                .rounded_full()
                .bg(move || match store.sync_status.get() {
                    SyncStatus::Synced => success(),
                    SyncStatus::Syncing => theme().primary,
                    SyncStatus::Offline { .. } => warning(),
                    SyncStatus::AuthError(_) => theme().destructive,
                })
                .accessibility_elements_hidden(true),
        )
        .child(
            text(move || match store.sync_status.get() {
                SyncStatus::Synced => {
                    let when_str = store.last_synced_label.get();
                    t!("sync.up_to_date_when", when = when_str.as_ref())
                }
                SyncStatus::Syncing => t!("sync.syncing"),
                SyncStatus::Offline { queued } => {
                    t!("sync.offline_queued", count = queued.to_string())
                }
                SyncStatus::AuthError(_) => t!("sync.auth_error"),
            })
            .flex_1()
            .min_w(px(0.0))
            .number_of_lines(1)
            .text_xs()
            .text_color(move || match store.sync_status.get() {
                SyncStatus::Synced | SyncStatus::Syncing => theme().muted_foreground,
                SyncStatus::Offline { .. } => warning(),
                SyncStatus::AuthError(_) => theme().destructive,
            }),
        )
        .child(when(
            move || matches!(store.sync_status.get(), SyncStatus::AuthError(_)),
            move || {
                ui_button(
                    move || SharedString::from(t!("sync.reconnect")),
                    ButtonVariant::Outline,
                    ControlSize::Sm,
                    None,
                    move || store.open_onboarding(),
                )
                .test_id("sync-reconnect-btn")
            },
        ))
}

fn titlebar_update_pill(store: AppStore) -> impl IntoElement {
    dynamic(move || {
        let snap = store.update_state.get();
        if !matches!(snap.phase, UpdatePhase::Available | UpdatePhase::Ready) {
            return view().into_element();
        }
        let Some(ver) = snap.available_version else {
            return view().into_element();
        };
        let skipped = store.skipped_update_version.get();
        if !skipped.is_empty() && skipped == ver.as_ref() {
            return view().into_element();
        }
        let is_ready = snap.phase == UpdatePhase::Ready;
        let label = if is_ready {
            t!("updates.pill_ready", version = ver.as_ref())
        } else if let Some(bytes) = snap.total_bytes.filter(|&b| b > 0) {
            t!(
                "updates.pill_available_size",
                version = ver.as_ref(),
                size = format_byte_size(bytes)
            )
        } else {
            t!("updates.pill_available", version = ver.as_ref())
        };
        let pill_icon = if is_ready {
            UiIcon::Package
        } else {
            UiIcon::Download
        };
        nsh_ui::button()
            .test_id("titlebar-update-pill")
            .variant(nsh_ui::ButtonVariant::Outline)
            .size(nsh_ui::Size::Sm)
            .accessibility_label(move || Some(SharedString::from(t!("updates.pill_a11y"))))
            .on_press(move |_: &nsh_ui::PressEvent| store.open_update_dialog())
            .rounded_full()
            .bg(move || theme().primary.opacity(0.14))
            .border_color(move || theme().primary.opacity(0.45))
            .child(icon(pill_icon, 13.0, move || theme().primary))
            .child(
                text(label)
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .tabular_nums()
                    .text_color(move || theme().primary),
            )
            .into_element()
    })
}
