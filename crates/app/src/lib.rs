//! Pure-Rust NSH root application component and design system for EcclesiaMail.
//!
//! `app/nsh.json` mounts [`App`] directly as native OS views without a JavaScript runtime or
//! embedded WebViews. The desktop entry point (`src/main.rs`) and headless integration tests start
//! it via [`root`].

pub mod about_ui;
pub mod app_icon;
pub mod bimi;
pub mod calendar_ui;
pub mod cli_ipc;
pub mod collab_ui;
pub mod composer;
pub mod crypto_bridge;
pub mod dav_sync;
pub mod dossier_ui;
pub mod find_in_message;
pub mod i18n;
pub mod mail_sync;
pub mod oauth_flow;
pub mod onboarding;
pub mod persistence;
pub mod rules_ui;
pub mod sender_icons;
pub mod settings_window;
pub mod shell;
pub mod snippet_clean;
pub mod state;
pub mod sync_worker;
pub mod theme;
pub mod triage;
pub mod ui;
pub mod updater;
pub mod viewport;
pub mod views_extra;

use std::cell::Cell;

use nsh_core::desktop::{QuitMode, WindowAttributes};
use nsh_core::element::Root;
use nsh_core::element::desktop::{
    OpenChange, current_window, on_app_quit, on_last_window_closed, quit, set_quit_mode,
    window as desktop_window,
};
use nsh_core::prelude::*;

use crate::shell::workspace_shell;
use crate::state::AppStore;

/// Application identifier matching `app/nsh.json` (`"id"`).
pub const APP_ID: &str = "com.ecclesiamail.app";

/// Registers the pure-Rust NSH UI module declared in `app/nsh.json`.
#[native_module("ecclesiamail/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

/// Root NSH application component mounting EcclesiaMail's pure-Rust workspace shell.
#[component]
pub fn App() -> impl IntoElement {
    log::debug!("ecclesiamail: building root pure-Rust NSH workspace");
    let store = AppStore::new();
    provide_context(store);

    // NSH 0.10 Window Model v2 keeps the host window invisible; desktop builds declare their
    // primary top-level window explicitly so it opens visibly with a hidden OS title bar,
    // persisted placement, embedded Win32 icon, and clean last-window quit lifecycle.
    if os().is_desktop() && idiom() != nsh_core::platform::Idiom::Terminal {
        set_quit_mode(QuitMode::LastWindowClosed);
        on_last_window_closed(quit);
        // On Windows `nsh_platform_windows::run_app` terminates via `std::process::exit`, so
        // post-`run_app` code in `main()` never runs; hook `on_app_quit` to release the
        // single-instance lock and apply any "Install on quit" staged update cleanly.
        on_app_quit(|| async {
            crate::cli_ipc::release_single_instance();
            crate::updater::finish_staged_on_quit();
        });
        let main_closed = std::rc::Rc::new(Cell::new(false));
        let main_closed_press = std::rc::Rc::clone(&main_closed);
        let saved_placement = store.saved_window_placement();
        let initial_size = saved_placement
            .as_ref()
            .map_or(size(px(1280.0), px(800.0)), |p| {
                size(
                    px(p.bounds.size.width.0.clamp(800.0, 3840.0)),
                    px(p.bounds.size.height.0.clamp(560.0, 2160.0)),
                )
            });
        return desktop_window()
            .id("main")
            .title("EcclesiaMail".to_owned())
            .default_size(initial_size)
            .restore_bounds(true)
            .attributes(move || {
                let mut attrs = WindowAttributes::default();
                attrs.title_bar = Some(crate::ui::app_title_bar_options());
                attrs.close_on_press = Some(!store.close_to_tray.get());
                attrs
            })
            .on_close_press(move |_| {
                if store.close_to_tray.get_untracked()
                    && !ecclesiamail_platform::notifications::hide_main_window_to_tray()
                    && !main_closed_press.replace(true)
                {
                    quit();
                }
            })
            .on_open_change(move |event: &OpenChange| {
                if !event.open && !main_closed.replace(true) {
                    quit();
                }
            })
            .content(move || {
                provide_context(store);
                let win = current_window();
                if let Some(saved) = saved_placement {
                    win.set_placement(saved);
                }
                crate::app_icon::apply_process_icon(store.app_icon.get_untracked());
                if data_dir().is_some() {
                    crate::updater::cleanup_leftovers_on_startup();
                }
                store.schedule_startup_update_check();
                store.wake_due_snoozed_threads();
                // Listen for NSH 0.12 interactive native OS notification presses and action buttons
                // ("Mark as Read", "Archive", "Reply", or opening the tapped conversation).
                spawn(async move {
                    loop {
                        let press = next_notification_press().await;
                        store.handle_notification_press(press);
                    }
                });
                if store.sync_mode.get_untracked() == ecclesiamail_core::SyncMode::Auto {
                    store.start_background_push_watchers();
                    if data_dir().is_some() && store.has_connected_external_account() {
                        store.check_mail();
                    }
                }

                effect(move || {
                    if let Some(state) = win.state() {
                        let width = state.placement.bounds.size.width.0;
                        if width > 0.0 {
                            store.window_width.set(width);
                        }
                        store.save_window_placement(state.placement);
                    }
                    store.process_pending_launch_intents();
                });

                let win_ready = current_window();
                let window_ready = computed(move || win_ready.state().is_some());
                effect(move || {
                    if window_ready.get() {
                        crate::app_icon::refresh_open_window_icons();
                        ecclesiamail_platform::notifications::set_tray_mode(
                            store.close_to_tray.get(),
                        );
                    }
                    let unread = store.inbox_unread_count.get();
                    set_badge(u32::try_from(unread).unwrap_or(u32::MAX));
                });

                workspace_shell(store)
            })
            .into_element();
    }

    effect(move || {
        let unread = store.inbox_unread_count.get();
        set_badge(u32::try_from(unread).unwrap_or(u32::MAX));
    });

    workspace_shell(store).into_element()
}

/// Builds the configured NSH [`Root`] with application id, translations, OKLCH tokens, and
/// appearance polarity.
#[must_use]
pub fn root() -> Root {
    Root::of::<App>()
        .app_id(APP_ID)
        .translations(i18n::translations())
        .tokens(theme::default_tokens())
        .appearance(theme::default_appearance())
}

/// Finishes any staged in-place software update that the user scheduled for "Install on quit".
pub fn finish_staged_update_on_quit() {
    updater::finish_staged_on_quit();
}
