//! Desktop binary entry point for EcclesiaMail (`cargo run -p ecclesiamail-app`).
//!
//! Handles command-line arguments (`--version`, `--refresh-shell`, `--open-default-apps`,
//! `mailto:...`, `.eml`, `.mbox`, `.ics`, `--view <section>`), per-user single-instance IPC
//! forwarding, orphaned `.noindex` temp cleanup, and native NSH desktop launch.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::process::ExitCode;

use ecclesiamail_app::cli_ipc::{
    LaunchIntent, SingleInstanceStatus, acquire_or_forward, parse_cli_args,
    wait_for_restarted_parent_exit,
};
use ecclesiamail_app::persistence::{
    AppSettings, append_redacted_diagnostic, desktop_support_dir, scrub_orphaned_ephemeral_files,
};

#[cfg(target_os = "linux")]
use nsh_platform_linux as platform;
#[cfg(target_os = "macos")]
use nsh_platform_macos as platform;
#[cfg(target_os = "windows")]
use nsh_platform_windows as platform;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() -> ExitCode {
    env_logger::Builder::from_default_env()
        .format_timestamp_millis()
        .init();

    let intents = parse_cli_args(std::env::args().skip(1));

    // Handle immediate non-GUI CLI maintenance / shell-integration commands before locking.
    for intent in &intents {
        match intent {
            LaunchIntent::PrintVersion => {
                println!("ecclesiamail {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            LaunchIntent::RefreshShell => {
                ecclesiamail_platform::associations::notify_shell_associations();
                return ExitCode::SUCCESS;
            }
            LaunchIntent::OpenDefaultApps => {
                let _ = ecclesiamail_platform::associations::open_default_apps();
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }

    // Forward NSH 0.12's Windows uninstall cleanup flag directly to `platform::run_app` without
    // acquiring or forwarding through the single-instance lock so registered notifications, links,
    // and file types are cleanly removed on uninstall.
    #[cfg(target_os = "windows")]
    let is_nsh_unregister = std::env::args_os()
        .skip(1)
        .any(|arg| arg == nsh_core::notifications::windows_registry::UNREGISTER_ARG);
    #[cfg(not(target_os = "windows"))]
    let is_nsh_unregister = false;

    let _instance_guard = if is_nsh_unregister {
        None
    } else {
        // When launched by `nsh_core::restart::spawn_after_exit()` after an in-app update, wait
        // for the replaced parent process to exit completely BEFORE checking single-instance
        // ownership. Otherwise on Windows this restarted process sees the dying parent's mutex and
        // named pipe, forwards `FocusWindow` into the exiting process, and exits immediately
        // without relaunching.
        wait_for_restarted_parent_exit();

        // Single-instance check: forward `mailto:` / `.eml` / `.mbox` / `.ics` / `--view` to the
        // already running window and exit immediately rather than competing on the encrypted vault.
        match acquire_or_forward(&intents) {
            SingleInstanceStatus::Primary(guard) => Some(guard),
            SingleInstanceStatus::ForwardedToExisting => return ExitCode::SUCCESS,
        }
    };

    let support_dir = desktop_support_dir();
    let saved = AppSettings::load_from_dir(&support_dir);
    let initial_size = saved.window_placement.as_ref().map_or((1280, 800), |p| {
        (
            (p.bounds.size.width.0.round() as i32).clamp(800, 3840),
            (p.bounds.size.height.0.round() as i32).clamp(560, 2160),
        )
    });

    // Materialize the chosen app `.ico` so Windows 11 Notification Center toasts show EcclesiaMail's
    // crisp icon rather than a blank placeholder.
    #[cfg(target_os = "windows")]
    let app_icon_path = {
        let icon_file = support_dir.join("ecclesiamail-toast-icon.ico");
        let _ = std::fs::create_dir_all(&support_dir);
        if std::fs::write(
            &icon_file,
            ecclesiamail_app::app_icon::ico_bytes(saved.app_icon),
        )
        .is_ok()
        {
            Some(icon_file)
        } else {
            None
        }
    };

    // Run orphan `.noindex` scrubbing and diagnostic append off the cold-start critical path.
    let bg_support = support_dir;
    let _ = std::thread::Builder::new()
        .name("ecclesiamail-housekeeping".to_owned())
        .spawn(move || {
            let _ = scrub_orphaned_ephemeral_files(&bg_support.join("vault"));
            append_redacted_diagnostic(&bg_support, "desktop session started");
        });

    let exit = platform::run_app(
        platform::AppSource::Rust(ecclesiamail_app::root()),
        platform::AppOptions {
            title: "EcclesiaMail".to_owned(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            app_id: ecclesiamail_app::APP_ID.to_owned(),
            #[cfg(target_os = "windows")]
            icon: app_icon_path,
            size: initial_size,
            ..Default::default()
        },
    );
    ecclesiamail_app::finish_staged_update_on_quit();
    #[cfg(target_os = "linux")]
    {
        exit.into()
    }
    #[cfg(not(target_os = "linux"))]
    {
        exit
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!("The desktop binary builds for Windows, macOS, and Linux.");
