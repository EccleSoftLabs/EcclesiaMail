//! Responsive Pure-Rust NSH workspace shell combining a single themed desktop title bar,
//! OS-calibrated navigation rail with multi-account switching, custom folders, and quiet sync
//! status, responsive breakpoints (three-pane >= 1280px, drawer two-pane 900..1280px, single-pane
//! < 900px), resizable reading pane splits, Focus mode, lazy secondary workspaces, and overlay
//! hosts.

pub mod app_menu;
pub mod sidebar;

use nsh_base::{theme, title_bar as nsh_title_bar};
use nsh_core::element::desktop::current_window as desktop_current_window;
use nsh_core::geometry::Axis;
use nsh_core::prelude::*;
use nsh_core::{AccessibilityActionDef, AccessibilityValue};

use crate::about_ui::{about_view, update_release_dialog};
use crate::calendar_ui::calendar_view;
use crate::collab_ui::collab_view;
use crate::composer::{composer_modal, undo_send_live_banner};
use crate::dossier_ui::{contacts_section_view, dossier_drawer};
use crate::find_in_message::{FindInMessageState, PopoutReaderSpec, find_in_message_bar};
use crate::i18n::current_direction;
use crate::onboarding::onboarding_modal;
use crate::rules_ui::rules_view;
use crate::settings_window::settings_window_host;
use crate::shell::app_menu::{sync_native_application_menu, titlebar_app_menu};
use crate::shell::sidebar::{compact_navigation_rail, navigation_rail};
use crate::state::{
    AppStore, ComposerOpenMode, ReadingPaneLayout, SidebarMode, VaultLockState, WorkspaceSection,
};
use crate::theme::warning;
use crate::triage::keymap::bind_workspace_shortcuts;
use crate::triage::palette::{command_palette_modal, theme_picker_modal};
use crate::triage::{purge_confirm_dialog, sender_gate_view, triage_column};
use crate::ui::{
    ButtonVariant, ControlSize, UiIcon, animate_structural_layout, dynamic_icon, icon, ui_alert,
    ui_button, ui_card, ui_icon_button, ui_icon_button_sized, ui_input, ui_separator, ui_tooltip,
    ui_window_controls,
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
                                move || {
                                    view()
                                        .flex_row()
                                        .h_full()
                                        .min_h(px(0.0))
                                        .flex_shrink(0.0)
                                        .child(navigation_rail(store))
                                        .child(sidebar_resize_divider(store))
                                },
                            ))
                            .child(when(
                                move || {
                                    !store.focus_mode.get()
                                        && store.sidebar_mode.get() != SidebarMode::Hidden
                                        && ((!is_compact()
                                            && store.sidebar_mode.get() == SidebarMode::Compact)
                                            || (is_compact() && store.window_width.get() >= 720.0))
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
        .child(purge_confirm_dialog(store))
        .child(popout_reader_windows_host(store))
        .child(phishing_confirm_modal(store))
        .child(store.toasts.view(on_toast_action))
}

/// Hosts independent top-level peer pop-out reader windows (`PopoutReaderSpec`) on desktop
/// so users can read and compare multiple conversations side-by-side without blocking the main
/// window.
fn popout_reader_windows_host(store: AppStore) -> impl IntoElement {
    when(
        move || {
            os().is_desktop()
                && idiom() != nsh_core::platform::Idiom::Terminal
                && !store.open_popout_threads.with(Vec::is_empty)
        },
        move || {
            each(
                store.open_popout_threads,
                |tid| tid.as_str().to_owned(),
                move |tid_sig, _| {
                    let tid = tid_sig.get_untracked();
                    let subject = store.threads.with_untracked(|rows| {
                        rows.iter()
                            .find(|r| r.thread_id == tid)
                            .map(|r| r.subject.to_string())
                            .unwrap_or_default()
                    });
                    let spec = PopoutReaderSpec::for_thread(tid.clone(), &subject);
                    let find_state = signal(FindInMessageState::new());
                    let spec_attrs = spec.clone();
                    let tid_close = tid.clone();
                    let tid_body = tid;

                    nsh_core::element::desktop::window()
                        .id(spec.window_id.clone())
                        .kind(nsh_core::desktop::WindowKind::Normal)
                        .modal(false)
                        .title(spec.title.clone())
                        .default_size(size(
                            px(spec.default_width_pt as f32),
                            px(spec.default_height_pt as f32),
                        ))
                        .attributes(move || {
                            spec_attrs.window_attributes(find_state.with(|s| s.open))
                        })
                        .on_open_change(move |ev: &nsh_core::element::desktop::OpenChange| {
                            if !ev.open {
                                store.close_popout_reader(&tid_close);
                            }
                        })
                        .content(move || {
                            provide_context(store);
                            let tid_search = tid_body.clone();
                            let tid_render = tid_body.clone();
                            let conv = store.conversation_messages(&tid_render);
                            let title_text = spec.title.clone();
                            let always = KeyOptions {
                                when: nsh_core::keymap::When::Always,
                                ..KeyOptions::default()
                            };
                            on_key_with("mod+f", always, move |_| {
                                find_state.update(FindInMessageState::open);
                            });
                            view()
                                .flex_1()
                                .min_h(px(0.0))
                                .bg(move || theme().background)
                                .direction(current_direction)
                                .child(
                                    view()
                                        .w_full()
                                        .min_h(px(38.0))
                                        .pl_3()
                                        .pr_2()
                                        .py_1()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .bg(move || theme().sidebar)
                                        .window_drag(true)
                                        .child(
                                            text(title_text)
                                                .flex_1()
                                                .number_of_lines(1)
                                                .text_sm()
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(move || theme().sidebar_foreground),
                                        )
                                        .child(ui_window_controls(false)),
                                )
                                .child(ui_separator())
                                .child(view().w_full().px_4().pt_1p5().items_end().child(
                                    find_in_message_bar(find_state, move || {
                                        store.searchable_text_for_thread(&tid_search)
                                    }),
                                ))
                                .child(scroll().flex_1().min_h(px(0.0)).child(
                                    view().p_6().gap_3().children(conv.into_iter().map(|m| {
                                        ui_card()
                                            .gap_1p5()
                                            .child(
                                                view()
                                                    .flex_row()
                                                    .items_center()
                                                    .justify_between()
                                                    .child(
                                                        text(m.sender_name)
                                                            .text_sm()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(move || {
                                                                theme().card_foreground
                                                            }),
                                                    )
                                                    .child(
                                                        text(m.date_label)
                                                            .text_xs()
                                                            .tabular_nums()
                                                            .text_color(move || {
                                                                theme().muted_foreground
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                text(m.rendered_body_summary)
                                                    .selectable(true)
                                                    .text_sm()
                                                    .text_color(move || theme().card_foreground),
                                            )
                                    })),
                                ))
                        })
                },
            )
        },
    )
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
                                    .child(icon(UiIcon::EyeOff, 18.0, move || {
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
                                    ControlSize::Md,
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

fn splitter_actions() -> Vec<AccessibilityActionDef> {
    vec![
        AccessibilityActionDef {
            name: "increment".into(),
            label: None,
        },
        AccessibilityActionDef {
            name: "decrement".into(),
            label: None,
        },
    ]
}

fn sidebar_resize_divider(store: AppStore) -> impl IntoElement {
    let dragging = signal(false);
    let hovered = signal(false);
    let start_width = stored(256.0_f32);

    view()
        .test_id("sidebar-resize-divider")
        .w(px(6.0))
        .h_full()
        .flex_shrink(0.0)
        .items_center()
        .justify_center()
        .cursor(Cursor::ColResize)
        .focusable(true)
        .role(AccessibilityRole::Splitter)
        .accessibility_orientation(Some(Axis::Vertical))
        .accessibility_value(move || {
            let now = store.sidebar_width.get();
            Some(AccessibilityValue {
                min: Some(160.0),
                max: Some(380.0),
                now: Some(now),
                text: Some(format!("{} px", now.round() as i32).into()),
                ..Default::default()
            })
        })
        .accessibility_actions(splitter_actions())
        .on_accessibility_action(move |action: &str| {
            let cur = store.sidebar_width.get_untracked();
            match action {
                "increment" => store.set_sidebar_width((cur + 16.0).clamp(160.0, 380.0)),
                "decrement" => store.set_sidebar_width((cur - 16.0).clamp(160.0, 380.0)),
                _ => {}
            }
        })
        .label(move || SharedString::from(t!("settings.advanced_sidebar_width")))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
        .on_mouse_enter(move |_: &MouseEvent| hovered.set(true))
        .on_mouse_leave(move |_: &MouseEvent| hovered.set(false))
        .claim_touches(TouchClaim::on_start())
        .keep_touches(true)
        .on_responder_grant(move |_: &ResponderEvent| {
            start_width.with(|w| *w = store.sidebar_width.get_untracked());
            dragging.set(true);
        })
        .on_responder_move(move |e: &ResponderEvent| {
            let sign = if current_direction() == LayoutDirection::Rtl {
                -1.0
            } else {
                1.0
            };
            let base = start_width.with(|w| *w);
            let next = (base + e.gesture.delta.x.0 * sign).clamp(160.0, 380.0);
            store.sidebar_width.set(next);
        })
        .on_responder_release(move |_: &ResponderEvent| {
            dragging.set(false);
            store.set_sidebar_width(store.sidebar_width.get_untracked());
        })
        .on_responder_terminate(move |_: &ResponderEvent| {
            dragging.set(false);
            store.set_sidebar_width(store.sidebar_width.get_untracked());
        })
        .on_press(move |e: &PressEvent| {
            if e.clicks >= 2 {
                store.reset_sidebar_width();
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
                        theme().sidebar_border
                    }
                }),
        )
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
        .role(AccessibilityRole::Splitter)
        .accessibility_orientation(Some(Axis::Vertical))
        .accessibility_value(move || {
            let now = store.list_pane_width.get();
            Some(AccessibilityValue {
                min: Some(260.0),
                max: Some(520.0),
                now: Some(now),
                text: Some(format!("{} px", now.round() as i32).into()),
                ..Default::default()
            })
        })
        .accessibility_actions(splitter_actions())
        .on_accessibility_action(move |action: &str| {
            let cur = store.list_pane_width.get_untracked();
            match action {
                "increment" => store.set_list_pane_width((cur + 16.0).clamp(260.0, 520.0)),
                "decrement" => store.set_list_pane_width((cur - 16.0).clamp(260.0, 520.0)),
                _ => {}
            }
        })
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
        .focusable(true)
        .role(AccessibilityRole::Splitter)
        .accessibility_orientation(Some(Axis::Horizontal))
        .accessibility_value(move || {
            let now = list_height.get();
            Some(AccessibilityValue {
                min: Some(180.0),
                max: Some(520.0),
                now: Some(now),
                text: Some(format!("{} px", now.round() as i32).into()),
                ..Default::default()
            })
        })
        .accessibility_actions(splitter_actions())
        .on_accessibility_action(move |action: &str| {
            let cur = list_height.get_untracked();
            match action {
                "increment" => list_height.set((cur + 16.0).clamp(180.0, 520.0)),
                "decrement" => list_height.set((cur - 16.0).clamp(180.0, 520.0)),
                _ => {}
            }
        })
        .label(move || SharedString::from(t!("settings.layout_title")))
        .focus_visible(|s| s.outline(px(2.0)).outline_color(move || theme().ring))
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
                .child(icon(UiIcon::Mail, 18.0, move || theme().primary))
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
                        ControlSize::Md,
                        Some(UiIcon::Plus),
                        move || store.open_onboarding(),
                    )
                    .test_id("welcome-add-account-btn"),
                )
                .child(
                    ui_button(
                        move || SharedString::from(t!("onboarding.dismiss_samples")),
                        ButtonVariant::Ghost,
                        ControlSize::Md,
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
                .child(icon(UiIcon::Key, 18.0, warning))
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
                    ControlSize::Md,
                    Some(UiIcon::ShieldCheck),
                    move || store.open_settings(),
                ))
                .child(ui_button(
                    move || SharedString::from(t!("settings.backup_mark_saved")),
                    ButtonVariant::Ghost,
                    ControlSize::Md,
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

fn appearance_toggle_button(store: AppStore) -> impl IntoElement {
    let tip_text = move || {
        SharedString::from(if store.is_dark_mode() {
            t!("theme.switch_to_light")
        } else {
            t!("theme.switch_to_dark")
        })
    };

    nsh_ui::button()
        .test_id("titlebar-appearance-btn")
        .variant(nsh_ui::ButtonVariant::Ghost)
        .size(ControlSize::Md.to_nsh_ui())
        .icon_only(true)
        .accessibility_label(move || Some(tip_text()))
        .tooltip(ui_tooltip(tip_text))
        .on_press(move |_: &nsh_ui::PressEvent| store.toggle_light_dark())
        .child(dynamic_icon(
            move || {
                if store.is_dark_mode() {
                    UiIcon::Sun
                } else {
                    UiIcon::Moon
                }
            },
            22.0,
            move || theme().foreground,
        ))
}

fn notifications_toggle_button(store: AppStore) -> impl IntoElement {
    let tip_text = move || {
        SharedString::from(if store.notifications_enabled.get() {
            t!("nav.notifications_on_tip")
        } else {
            t!("nav.notifications_off_tip")
        })
    };

    nsh_ui::button()
        .test_id("titlebar-notifications-btn")
        .variant(nsh_ui::ButtonVariant::Ghost)
        .size(ControlSize::Md.to_nsh_ui())
        .icon_only(true)
        .accessibility_label(move || Some(tip_text()))
        .tooltip(ui_tooltip(tip_text))
        .on_press(move |_: &nsh_ui::PressEvent| store.toggle_notifications())
        .child(dynamic_icon(
            move || {
                if store.notifications_enabled.get() {
                    UiIcon::Bell
                } else {
                    UiIcon::BellOff
                }
            },
            22.0,
            move || {
                if store.notifications_enabled.get() {
                    theme().foreground
                } else {
                    theme().muted_foreground
                }
            },
        ))
}

fn custom_title_bar(store: AppStore) -> impl IntoElement {
    nsh_title_bar()
        .w_full()
        .min_h(px(42.0))
        .pl(px(2.0))
        .pr(px(6.0))
        .py_1p5()
        .justify_between()
        .gap_3()
        .bg(move || theme().sidebar)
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
                ))
                .child(appearance_toggle_button(store))
                .child(notifications_toggle_button(store)),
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
                        ControlSize::Md,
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
                )
                .child(ui_window_controls(true)),
        )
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
            .size(nsh_ui::Size::Md)
            .accessibility_label(move || Some(SharedString::from(t!("updates.pill_a11y"))))
            .on_press(move |_: &nsh_ui::PressEvent| store.open_update_dialog())
            .rounded_full()
            .bg(move || theme().primary.opacity(0.14))
            .border_color(move || theme().primary.opacity(0.45))
            .child(icon(pill_icon, 16.0, move || theme().primary))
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
