//! CLI argument parsing (`mailto:`, `.eml`, `.mbox`, `.ics`, `--view`, `--refresh-shell`,
//! `--open-default-apps`, `--version`) and native OS single-instance IPC forwarding.
//!
//! When a second instance of `ecclesiamail` launches with a `mailto:` URI, document file path, or
//! `--view` flag, it forwards the serialized [`LaunchIntent`] over a per-user local pipe (Windows
//! Named Pipe `\\.\pipe\ecclesiamail-single-instance`) or Unix domain socket to the already
//! running primary window and exits cleanly instead of creating a conflicting vault process.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use ecclesiamail_platform::associations::{MailtoUri, parse_mailto};
use serde::{Deserialize, Serialize};

/// Parsed action requested by command-line arguments or OS protocol/file activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchIntent {
    /// Print application version and exit immediately without launching GUI.
    PrintVersion,
    /// Broadcast `SHChangeNotify(SHCNE_ASSOCCHANGED)` and exit immediately.
    RefreshShell,
    /// Open the OS Default Apps settings surface and exit immediately.
    OpenDefaultApps,
    /// Open the composer prefilled from an RFC 6068 `mailto:` URI.
    ComposeMailto {
        /// Primary `To` recipients.
        to: Vec<String>,
        /// Carbon-copy recipients.
        cc: Vec<String>,
        /// Blind carbon-copy recipients.
        bcc: Vec<String>,
        /// Optional prefilled subject.
        subject: Option<String>,
        /// Optional prefilled body text.
        body: Option<String>,
    },
    /// Import and open a local `.eml` file path.
    OpenEml(PathBuf),
    /// Import a local `.mbox` archive path into the encrypted vault.
    ImportMbox(PathBuf),
    /// Import a local `.ics` calendar invitation and focus the Calendar workspace.
    OpenIcs(PathBuf),
    /// Focus a named workspace view (`inbox`, `calendar`, `contacts`, `rules`, `notes`,
    /// `sender-gate`, `settings`).
    FocusView(String),
    /// Bring the running window to the foreground with no additional payload.
    FocusWindow,
}

impl From<MailtoUri> for LaunchIntent {
    fn from(req: MailtoUri) -> Self {
        Self::ComposeMailto {
            to: req.to,
            cc: req.cc,
            bcc: req.bcc,
            subject: req.subject,
            body: req.body,
        }
    }
}

/// Parses command-line arguments (excluding `argv[0]`) into ordered [`LaunchIntent`] actions.
#[must_use]
pub fn parse_cli_args<I, S>(args: I) -> Vec<LaunchIntent>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut intents = Vec::new();
    let mut iter = args.into_iter().peekable();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref().trim();
        if arg.is_empty() {
            continue;
        }
        match arg {
            "--version" | "-V" => intents.push(LaunchIntent::PrintVersion),
            "--refresh-shell" => intents.push(LaunchIntent::RefreshShell),
            "--open-default-apps" => intents.push(LaunchIntent::OpenDefaultApps),
            "--view" => {
                if let Some(target) = iter.next() {
                    intents.push(LaunchIntent::FocusView(
                        target.as_ref().trim().to_ascii_lowercase(),
                    ));
                }
            }
            other if other.starts_with("--view=") => {
                let target = other.trim_start_matches("--view=").trim();
                if !target.is_empty() {
                    intents.push(LaunchIntent::FocusView(target.to_ascii_lowercase()));
                }
            }
            other
                if other
                    .get(..7)
                    .is_some_and(|head| head.eq_ignore_ascii_case("mailto:")) =>
            {
                if let Ok(parsed) = parse_mailto(other) {
                    intents.push(LaunchIntent::from(parsed));
                }
            }
            other => {
                let path = PathBuf::from(other);
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                match ext.as_deref() {
                    Some("eml") => intents.push(LaunchIntent::OpenEml(path)),
                    Some("mbox") => intents.push(LaunchIntent::ImportMbox(path)),
                    Some("ics") => intents.push(LaunchIntent::OpenIcs(path)),
                    _ => {}
                }
            }
        }
    }
    intents
}

static PENDING_INTENTS: OnceLock<Mutex<VecDeque<LaunchIntent>>> = OnceLock::new();

fn intent_queue() -> &'static Mutex<VecDeque<LaunchIntent>> {
    PENDING_INTENTS.get_or_init(|| Mutex::new(VecDeque::new()))
}

/// Pushes a [`LaunchIntent`] for the active UI [`crate::state::AppStore`] to execute.
///
/// # Panics
/// Panics if the process-global launch intent queue lock has been poisoned by a prior panic.
pub fn enqueue_launch_intent(intent: LaunchIntent) {
    intent_queue()
        .lock()
        .expect("launch intent queue lock poisoned")
        .push_back(intent);
}

/// Drains all pending [`LaunchIntent`] actions queued from CLI args or single-instance IPC.
///
/// # Panics
/// Panics if the process-global launch intent queue lock has been poisoned by a prior panic.
#[must_use]
pub fn drain_launch_intents() -> Vec<LaunchIntent> {
    intent_queue()
        .lock()
        .expect("launch intent queue lock poisoned")
        .drain(..)
        .collect()
}

/// Guard holding the OS single-instance lock for the lifetime of the primary desktop process.
pub struct SingleInstanceGuard {
    _private: (),
}

impl std::fmt::Debug for SingleInstanceGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleInstanceGuard")
            .field("active", &!IPC_SHUTTING_DOWN.load(Ordering::SeqCst))
            .finish()
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        release_single_instance();
    }
}

static IPC_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Waits for a replaced parent process (identified by `NSH_RESTART_AFTER`) to exit before this
/// restarted instance acquires the single-instance mutex or opens the encrypted vault.
///
/// Must be called early in `main()` before spawning background threads or calling
/// [`acquire_or_forward`]. Without waiting first on Windows, a restarted child spawned by
/// `nsh_core::restart::spawn_after_exit()` races with the still-exiting parent, forwards a
/// `FocusWindow` intent into the dying parent's named pipe, and exits silently without opening.
pub fn wait_for_restarted_parent_exit() {
    let Some(pid) = nsh_core::restart::wait_for_pid() else {
        return;
    };
    // SAFETY: Called once at the very start of `main()` before any worker threads are spawned, so
    // clearing the restart handoff env var cannot race with concurrent environment reads and
    // prevents child processes or `platform::run_app()` from inheriting or re-waiting on `pid`.
    unsafe {
        std::env::remove_var(nsh_core::restart::WAIT_FOR_ENV);
    }
    #[cfg(windows)]
    win_ipc::wait_for_pid_exit(pid);
    #[cfg(not(windows))]
    let _ = pid;
}

/// Immediately releases this process's single-instance mutex and stops the local IPC listener so a
/// newly restarted instance can take primary ownership cleanly.
///
/// Safe to call multiple times (idempotent); invoked before `desktop::restart()`, in `on_app_quit`,
/// and on [`SingleInstanceGuard`] drop.
pub fn release_single_instance() {
    IPC_SHUTTING_DOWN.store(true, Ordering::SeqCst);
    #[cfg(windows)]
    win_ipc::release();
    #[cfg(unix)]
    unix_ipc::release();
}

/// Outcome of attempting to claim primary-instance ownership.
#[derive(Debug)]
pub enum SingleInstanceStatus {
    /// This process is the primary instance; keep the guard alive until process exit.
    Primary(SingleInstanceGuard),
    /// An already running primary instance accepted the forwarded `intents`; caller should exit 0.
    ForwardedToExisting,
}

/// Claims single-instance ownership or forwards `intents` to the running primary instance.
#[must_use]
pub fn acquire_or_forward(intents: &[LaunchIntent]) -> SingleInstanceStatus {
    #[cfg(windows)]
    {
        win_ipc::acquire_or_forward(intents)
    }
    #[cfg(unix)]
    {
        unix_ipc::acquire_or_forward(intents)
    }
    #[cfg(not(any(windows, unix)))]
    {
        IPC_SHUTTING_DOWN.store(false, Ordering::SeqCst);
        for intent in intents {
            enqueue_launch_intent(intent.clone());
        }
        SingleInstanceStatus::Primary(SingleInstanceGuard { _private: () })
    }
}

#[cfg(windows)]
mod win_ipc {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GENERIC_WRITE, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
        ReadFile, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateMutexW, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    use windows::core::PCWSTR;

    use super::{
        IPC_SHUTTING_DOWN, LaunchIntent, SingleInstanceGuard, SingleInstanceStatus,
        enqueue_launch_intent,
    };

    const MUTEX_NAME: &str = "Local\\EcclesiaMailSingleInstanceMutex";
    const PIPE_NAME: &str = "\\\\.\\pipe\\ecclesiamail-single-instance";

    struct SendHandle(HANDLE);

    // SAFETY: Win32 kernel mutex handles are process-wide and safe to transfer and close from
    // another thread once stored under `PRIMARY_MUTEX`.
    unsafe impl Send for SendHandle {}

    static PRIMARY_MUTEX: Mutex<Option<SendHandle>> = Mutex::new(None);
    static PIPE_LISTENER_ACTIVE: AtomicBool = AtomicBool::new(false);

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn wait_for_pid_exit(pid: u32) {
        if pid == 0 || pid == std::process::id() {
            return;
        }
        let limit_ms = u32::try_from(nsh_core::restart::WAIT_LIMIT.as_millis()).unwrap_or(10_000);
        // SAFETY: Opens the replaced parent PID strictly with `PROCESS_SYNCHRONIZE`, waits up to
        // `WAIT_LIMIT` for it to terminate, and closes the handle before returning.
        unsafe {
            if let Ok(process) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
                let _ = WaitForSingleObject(process, limit_ms);
                let _ = CloseHandle(process);
            }
        }
    }

    fn store_primary_mutex(handle: HANDLE) {
        if handle.is_invalid() {
            return;
        }
        let prev = PRIMARY_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(SendHandle(handle));
        if let Some(old) = prev {
            // SAFETY: Replaced handle was previously created by `CreateMutexW` and owned by
            // `PRIMARY_MUTEX`.
            unsafe {
                let _ = CloseHandle(old.0);
            }
        }
    }

    pub(super) fn release() {
        let taken = PRIMARY_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = taken {
            // SAFETY: Handle was created by `CreateMutexW` and owned exclusively by `PRIMARY_MUTEX`.
            unsafe {
                let _ = CloseHandle(handle.0);
            }
        }
        if !PIPE_LISTENER_ACTIVE.swap(false, Ordering::SeqCst) {
            return;
        }
        // Unblock our own `ecclesiamail-ipc` thread waiting in `ConnectNamedPipe` so the listener
        // exits immediately and never accepts a `FocusWindow` forward from the restarting child.
        let pipe_wide = to_wide(PIPE_NAME);
        // SAFETY: Best-effort non-creating open of our local single-instance named pipe to wake
        // the server loop; closed immediately on success.
        if let Ok(pipe) = unsafe {
            CreateFileW(
                PCWSTR(pipe_wide.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        } {
            // SAFETY: Valid client pipe handle opened above.
            unsafe {
                let _ = CloseHandle(pipe);
            }
        }
    }

    pub(super) fn acquire_or_forward(intents: &[LaunchIntent]) -> SingleInstanceStatus {
        let mutex_wide = to_wide(MUTEX_NAME);
        // SAFETY: Valid null-terminated UTF-16 name with default security attributes.
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(mutex_wide.as_ptr())) };
        let Ok(handle) = handle else {
            IPC_SHUTTING_DOWN.store(false, Ordering::SeqCst);
            return SingleInstanceStatus::Primary(SingleInstanceGuard { _private: () });
        };
        // SAFETY: `GetLastError` immediately inspects the result of `CreateMutexW`.
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already_exists {
            let payload_intents = if intents.is_empty() {
                vec![LaunchIntent::FocusWindow]
            } else {
                intents.to_vec()
            };
            let forwarded = send_to_pipe(&payload_intents);
            // SAFETY: Handle belongs to this secondary process and is no longer needed.
            unsafe {
                let _ = CloseHandle(handle);
            }
            if forwarded {
                return SingleInstanceStatus::ForwardedToExisting;
            }
            // Primary exited cleanly between check and connect; release stale handle and
            // re-acquire primary ownership + start our own pipe listener so subsequent launches
            // forward to this process.
            // SAFETY: Valid null-terminated UTF-16 name with default security attributes.
            let retry_handle = unsafe { CreateMutexW(None, false, PCWSTR(mutex_wide.as_ptr())) };
            let guard_handle = match retry_handle {
                Ok(h) => {
                    // SAFETY: `GetLastError` immediately inspects the retry `CreateMutexW` call.
                    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS
                        && send_to_pipe(&payload_intents)
                    {
                        // SAFETY: Handle belongs to this secondary process and is no longer needed.
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                        return SingleInstanceStatus::ForwardedToExisting;
                    }
                    h
                }
                Err(_) => INVALID_HANDLE_VALUE,
            };
            IPC_SHUTTING_DOWN.store(false, Ordering::SeqCst);
            store_primary_mutex(guard_handle);
            for intent in intents {
                enqueue_launch_intent(intent.clone());
            }
            spawn_pipe_listener();
            return SingleInstanceStatus::Primary(SingleInstanceGuard { _private: () });
        }

        IPC_SHUTTING_DOWN.store(false, Ordering::SeqCst);
        store_primary_mutex(handle);
        for intent in intents {
            enqueue_launch_intent(intent.clone());
        }
        spawn_pipe_listener();
        SingleInstanceStatus::Primary(SingleInstanceGuard { _private: () })
    }

    fn send_to_pipe(intents: &[LaunchIntent]) -> bool {
        let Ok(json) = serde_json::to_vec(intents) else {
            return false;
        };
        let pipe_wide = to_wide(PIPE_NAME);
        // SAFETY: Connects strictly to our local single-instance named pipe with write access.
        let Ok(pipe) = (unsafe {
            CreateFileW(
                PCWSTR(pipe_wide.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }) else {
            return false;
        };
        let mut written = 0u32;
        // SAFETY: Valid open pipe handle and bounded immutable JSON byte slice.
        let ok = unsafe { WriteFile(pipe, Some(&json), Some(&raw mut written), None) }.is_ok();
        // SAFETY: Close client pipe handle after flushing request.
        unsafe {
            let _ = CloseHandle(pipe);
        }
        ok && written as usize == json.len()
    }

    fn spawn_pipe_listener() {
        PIPE_LISTENER_ACTIVE.store(true, Ordering::SeqCst);
        let _ = thread::Builder::new()
            .name("ecclesiamail-ipc".to_owned())
            .spawn(|| {
                let pipe_wide = to_wide(PIPE_NAME);
                loop {
                    if IPC_SHUTTING_DOWN.load(Ordering::SeqCst) {
                        break;
                    }
                    // SAFETY: Creates a bounded inbound named pipe restricted to local clients.
                    let pipe = unsafe {
                        CreateNamedPipeW(
                            PCWSTR(pipe_wide.as_ptr()),
                            PIPE_ACCESS_INBOUND,
                            PIPE_TYPE_BYTE
                                | PIPE_READMODE_BYTE
                                | PIPE_WAIT
                                | PIPE_REJECT_REMOTE_CLIENTS,
                            1,
                            0,
                            65_536,
                            0,
                            None,
                        )
                    };
                    if pipe == INVALID_HANDLE_VALUE {
                        break;
                    }
                    // SAFETY: Waits for a secondary instance to connect to this pipe instance.
                    let _ = unsafe { ConnectNamedPipe(pipe, None) };
                    if IPC_SHUTTING_DOWN.load(Ordering::SeqCst) {
                        // SAFETY: Disconnects wakeup client and closes server pipe before exit.
                        unsafe {
                            let _ = DisconnectNamedPipe(pipe);
                            let _ = CloseHandle(pipe);
                        }
                        break;
                    }
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let mut read_n = 0u32;
                        // SAFETY: Valid pipe handle and bounded stack buffer.
                        let ok = unsafe {
                            ReadFile(pipe, Some(&mut chunk), Some(&raw mut read_n), None)
                        }
                        .is_ok();
                        if !ok || read_n == 0 {
                            break;
                        }
                        if buf.len().saturating_add(read_n as usize) > 65_536 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..read_n as usize]);
                    }
                    if !IPC_SHUTTING_DOWN.load(Ordering::SeqCst)
                        && let Ok(received) = serde_json::from_slice::<Vec<LaunchIntent>>(&buf)
                    {
                        for intent in received {
                            enqueue_launch_intent(intent);
                        }
                    }
                    // SAFETY: Disconnects client and closes this pipe server handle cleanly.
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                        let _ = CloseHandle(pipe);
                    }
                }
            });
    }
}

#[cfg(unix)]
mod unix_ipc {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use std::thread;

    use super::{
        IPC_SHUTTING_DOWN, LaunchIntent, SingleInstanceGuard, SingleInstanceStatus,
        enqueue_launch_intent,
    };

    static PRIMARY_SOCKET: Mutex<Option<PathBuf>> = Mutex::new(None);

    fn socket_path() -> PathBuf {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("ecclesiamail-single-instance.sock")
    }

    pub(super) fn release() {
        let taken = PRIMARY_SOCKET
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(path) = taken {
            let _ = std::fs::remove_file(path);
        }
    }

    pub(super) fn acquire_or_forward(intents: &[LaunchIntent]) -> SingleInstanceStatus {
        let path = socket_path();
        if let Ok(mut stream) = UnixStream::connect(&path) {
            let payload_intents = if intents.is_empty() {
                vec![LaunchIntent::FocusWindow]
            } else {
                intents.to_vec()
            };
            if let Ok(json) = serde_json::to_vec(&payload_intents) {
                if stream.write_all(&json).is_ok() {
                    return SingleInstanceStatus::ForwardedToExisting;
                }
            }
        }
        let _ = std::fs::remove_file(&path);
        IPC_SHUTTING_DOWN.store(false, Ordering::SeqCst);
        *PRIMARY_SOCKET.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.clone());
        for intent in intents {
            enqueue_launch_intent(intent.clone());
        }
        if let Ok(listener) = UnixListener::bind(&path) {
            let _ = thread::Builder::new()
                .name("ecclesiamail-ipc".to_owned())
                .spawn(move || {
                    for conn in listener.incoming().flatten() {
                        if IPC_SHUTTING_DOWN.load(Ordering::SeqCst) {
                            break;
                        }
                        let mut buf = Vec::new();
                        if conn.take(65_536).read_to_end(&mut buf).is_ok() {
                            if let Ok(received) = serde_json::from_slice::<Vec<LaunchIntent>>(&buf)
                            {
                                for intent in received {
                                    enqueue_launch_intent(intent);
                                }
                            }
                        }
                    }
                });
        }
        SingleInstanceStatus::Primary(SingleInstanceGuard { _private: () })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mailto_documents_and_flags() {
        let intents = parse_cli_args([
            "mailto:ada@example.org?subject=Hello&cc=grace@example.org",
            "C:/tmp/sample.eml",
            "--view",
            "calendar",
            "--refresh-shell",
        ]);
        assert_eq!(intents.len(), 4);
        assert!(matches!(
            &intents[0],
            LaunchIntent::ComposeMailto { to, cc, subject, .. }
                if to == &["ada@example.org"] && cc == &["grace@example.org"] && subject.as_deref() == Some("Hello")
        ));
        assert!(matches!(&intents[1], LaunchIntent::OpenEml(_)));
        assert_eq!(intents[2], LaunchIntent::FocusView("calendar".to_owned()));
        assert_eq!(intents[3], LaunchIntent::RefreshShell);
    }

    #[test]
    fn parses_non_ascii_paths_and_multibyte_args_without_panicking() {
        let intents = parse_cli_args(["日本語.eml", "€€€", "€€€€€€€"]);
        assert_eq!(
            intents,
            vec![LaunchIntent::OpenEml(PathBuf::from("日本語.eml"))]
        );
    }

    #[test]
    fn restart_handoff_and_release_allow_clean_reacquisition() {
        wait_for_restarted_parent_exit();
        release_single_instance();
        release_single_instance();
        assert!(IPC_SHUTTING_DOWN.load(Ordering::SeqCst));

        #[cfg(windows)]
        {
            let first = acquire_or_forward(&[]);
            assert!(
                matches!(first, SingleInstanceStatus::Primary(_)),
                "first acquisition should claim primary ownership"
            );
            release_single_instance();
            let second = acquire_or_forward(&[]);
            assert!(
                matches!(second, SingleInstanceStatus::Primary(_)),
                "restarted acquisition after release must claim primary instead of forwarding"
            );
            drop(second);
            drop(first);
        }
    }
}
