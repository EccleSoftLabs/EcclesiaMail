//! Native desktop taskbar unread badge, persistent Windows System Tray ("Close to Tray"), and
//! quiet-hours notification dispatch.
//!
//! Provides:
//! - [`QuietHours`]: 24-hour quiet-hours schedule supporting midnight-wrapping windows (for example
//!   `22..7`) and VIP breakthrough overrides.
//! - [`NotificationPayload`]: Structured title, body, and optional thread identifier for desktop
//!   alerts.
//! - [`update_taskbar_unread_badge`]: Best-effort non-blocking Windows `ITaskbarList3` overlay
//!   icon badge renderer (safe no-op when headless or on platforms without a taskbar overlay API).
//! - [`set_tray_mode`], [`is_tray_mode_enabled`], [`hide_main_window_to_tray`], and
//!   [`restore_main_window_from_tray`]: Persistent system tray icon with left-click restore and
//!   right-click Open/Quit menu so EcclesiaMail can stay quietly active in the tray for push sync
//!   and auto-waking snooze reminders.
//! - [`dispatch_desktop_notification`]: Evaluates [`QuietHours`] and dispatches a best-effort
//!   native desktop alert (`Shell_NotifyIconW` notification on Windows even while minimized to
//!   tray; safe no-op when headless).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

static LAST_UNREAD_BADGE: AtomicUsize = AtomicUsize::new(0);
static TRAY_MODE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Payload for a native desktop email notification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NotificationPayload {
    /// Short notification title (for example sender name or message subject).
    pub title: String,
    /// Notification preview body text.
    pub body: String,
    /// Optional conversation thread identifier for click-through focus.
    pub thread_id: Option<String>,
}

/// Quiet-hours policy governing when desktop notifications are suppressed.
///
/// Hours use the 24-hour clock (`0..=23`, normalized modulo 24). When `start_hour > end_hour`
/// (such as `22..7`), the quiet interval wraps across midnight. When `enabled` is `true` and
/// `start_hour == end_hour`, quiet hours cover all 24 hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuietHours {
    /// Whether quiet-hours suppression is active.
    pub enabled: bool,
    /// Inclusive start hour (`0..=23`) of the quiet window.
    pub start_hour: u8,
    /// Exclusive end hour (`0..=23`) of the quiet window.
    pub end_hour: u8,
    /// When `true`, VIP senders are permitted to break through quiet hours.
    pub vip_only: bool,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self {
            enabled: false,
            start_hour: 22,
            end_hour: 7,
            vip_only: true,
        }
    }
}

impl QuietHours {
    /// Returns `true` if a notification arriving at `current_hour` (`0..=23`) should be
    /// suppressed under this policy.
    #[must_use]
    pub fn should_suppress(&self, current_hour: u8, is_vip: bool) -> bool {
        if !self.enabled {
            return false;
        }
        let hour = current_hour % 24;
        let start = self.start_hour % 24;
        let end = self.end_hour % 24;
        let in_window = if start == end {
            true
        } else if start < end {
            hour >= start && hour < end
        } else {
            hour >= start || hour < end
        };
        if !in_window {
            return false;
        }
        !(self.vip_only && is_vip)
    }
}

/// Returns the most recent unread badge count passed to [`update_taskbar_unread_badge`].
#[must_use]
pub fn last_taskbar_unread_badge() -> usize {
    LAST_UNREAD_BADGE.load(Ordering::Relaxed)
}

/// Returns whether persistent system-tray / close-to-tray background mode is currently enabled.
#[must_use]
pub fn is_tray_mode_enabled() -> bool {
    TRAY_MODE_ENABLED.load(Ordering::Relaxed)
}

/// Enables or disables persistent system-tray mode (`Close to Tray`).
///
/// On Windows, when a visible desktop application window exists, enabling tray mode spawns a
/// lightweight background tray host window with an icon in the notification area (left-click
/// restores EcclesiaMail, right-click offers `Open EcclesiaMail` / `Exit EcclesiaMail`). Safe
/// no-op in headless test environments and on platforms without a Win32 tray API.
pub fn set_tray_mode(enabled: bool) {
    TRAY_MODE_ENABLED.store(enabled, Ordering::Relaxed);
    #[cfg(windows)]
    win::sync_tray_presence(enabled);
}

/// Hides the visible top-level EcclesiaMail window(s) into the system tray so background sync and
/// snooze wakeups keep running quietly.
///
/// Returns `true` when at least one window was hidden to the tray, or `false` in headless/non-tray
/// environments.
#[must_use]
pub fn hide_main_window_to_tray() -> bool {
    #[cfg(windows)]
    {
        win::hide_to_tray()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Restores any EcclesiaMail top-level window previously hidden to the system tray and brings it
/// to the foreground.
///
/// Returns `true` when at least one window was restored.
#[must_use]
pub fn restore_main_window_from_tray() -> bool {
    #[cfg(windows)]
    {
        win::restore_from_tray()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Updates the native desktop taskbar unread badge for the current application.
///
/// Passing `0` clears any active badge overlay. On Windows, updates every visible unowned
/// top-level window belonging to this process via `ITaskbarList3::SetOverlayIcon` using an
/// in-memory 16x16 32-bit BGRA badge icon; returns immediately as a safe no-op in headless
/// environments (such as unit tests) and on platforms without a taskbar overlay API.
pub fn update_taskbar_unread_badge(unread_count: usize) {
    LAST_UNREAD_BADGE.store(unread_count, Ordering::Relaxed);
    #[cfg(windows)]
    win::update_taskbar_badge(unread_count);
}

/// Evaluates `quiet` and dispatches a best-effort native desktop notification for `payload`.
///
/// Returns `false` if suppressed by `quiet` or if both `payload.title` and `payload.body` are
/// blank. Returns `true` once accepted and handed to the best-effort OS notification backend
/// (`Shell_NotifyIconW` balloon on Windows when a visible app window exists; safe no-op in
/// headless environments and on unsupported platforms).
#[must_use]
pub fn dispatch_desktop_notification(
    payload: &NotificationPayload,
    quiet: &QuietHours,
    current_hour: u8,
    is_vip: bool,
) -> bool {
    if quiet.should_suppress(current_hour, is_vip) {
        return false;
    }
    if payload.title.trim().is_empty() && payload.body.trim().is_empty() {
        return false;
    }
    #[cfg(windows)]
    win::dispatch_balloon(payload);
    true
}

/// Encodes `text` as a NUL-terminated UTF-16 array of fixed length `N` without splitting
/// surrogate pairs.
#[cfg(any(windows, test))]
fn encode_utf16_nul_truncated<const N: usize>(text: &str) -> [u16; N] {
    let mut buf = [0u16; N];
    if N <= 1 {
        return buf;
    }
    let limit = N - 1;
    let mut written = 0usize;
    for ch in text.chars() {
        let mut units = [0u16; 2];
        let encoded = ch.encode_utf16(&mut units);
        if written + encoded.len() > limit {
            break;
        }
        buf[written..written + encoded.len()].copy_from_slice(encoded);
        written += encoded.len();
    }
    buf
}

#[cfg(any(windows, test))]
const BADGE_ICON_SIZE: usize = 16;

/// Formats the screen-reader description attached to a Windows taskbar overlay badge.
#[cfg(any(windows, test))]
fn format_badge_accessibility_label(unread_count: usize) -> String {
    match unread_count {
        0 => String::new(),
        1 => "1 unread message".to_owned(),
        n if n > 99 => "More than 99 unread messages".to_owned(),
        n => format!("{n} unread messages"),
    }
}

/// Minimal 3x5 pixel bitmaps for badge digits `'0'..='9'` and `'+'` (MSB = left pixel).
#[cfg(any(windows, test))]
const fn glyph_3x5(ch: u8) -> [u8; 5] {
    match ch {
        b'0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        b'1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        b'2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        b'3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        b'4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        b'5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        b'6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        b'7' => [0b111, 0b001, 0b010, 0b010, 0b010],
        b'8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        b'9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        b'+' => [0b000, 0b010, 0b111, 0b010, 0b000],
        _ => [0; 5],
    }
}

/// Builds a 16x16 32-bit BGRA icon DIB (`BITMAPINFOHEADER` + XOR pixels + 1-bpp AND mask)
/// suitable for `CreateIconFromResourceEx` without requiring GDI device contexts.
#[cfg(any(windows, test))]
fn build_unread_badge_dib(unread_count: usize) -> Vec<u8> {
    const HEADER_LEN: usize = 40;
    const XOR_LEN: usize = BADGE_ICON_SIZE * BADGE_ICON_SIZE * 4;
    const AND_ROW_BYTES: usize = 4; // 16 bits padded to 32-bit DWORD boundary
    const AND_LEN: usize = BADGE_ICON_SIZE * AND_ROW_BYTES;
    const BADGE_WIDTH_I32: i32 = 16;
    const BADGE_DOUBLE_HEIGHT_I32: i32 = 32;
    const BADGE_IMAGE_BYTES_U32: u32 = 16 * 16 * 4 + 16 * 4;

    let mut pixels = [[0u8; 4]; BADGE_ICON_SIZE * BADGE_ICON_SIZE];
    // High-contrast crimson circular badge (#D9383A in BGRA byte order).
    let badge_bgra: [u8; 4] = [0x3A, 0x38, 0xD9, 0xFF];
    let white_bgra: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

    for y in 0..BADGE_ICON_SIZE {
        for x in 0..BADGE_ICON_SIZE {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            if dx * dx + dy * dy <= 7.25 * 7.25 {
                pixels[y * BADGE_ICON_SIZE + x] = badge_bgra;
            }
        }
    }

    let label = if unread_count > 99 {
        "99+".to_owned()
    } else {
        unread_count.to_string()
    };
    let glyphs: Vec<[u8; 5]> = label.bytes().map(glyph_3x5).collect();
    if !glyphs.is_empty() {
        let total_w = glyphs.len() * 3 + glyphs.len().saturating_sub(1);
        let start_x = BADGE_ICON_SIZE.saturating_sub(total_w) / 2;
        let start_y = 5usize;
        for (idx, glyph) in glyphs.iter().enumerate() {
            let gx = start_x + idx * 4;
            for (row_idx, &bits) in glyph.iter().enumerate() {
                let py = start_y + row_idx;
                for col in 0..3usize {
                    let px = gx + col;
                    if px < BADGE_ICON_SIZE
                        && py < BADGE_ICON_SIZE
                        && ((bits >> (2 - col)) & 1) != 0
                    {
                        pixels[py * BADGE_ICON_SIZE + px] = white_bgra;
                    }
                }
            }
        }
    }

    let mut dib = Vec::with_capacity(HEADER_LEN + XOR_LEN + AND_LEN);
    // BITMAPINFOHEADER (40 bytes, little-endian).
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&BADGE_WIDTH_I32.to_le_bytes()); // biWidth
    dib.extend_from_slice(&BADGE_DOUBLE_HEIGHT_I32.to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&BADGE_IMAGE_BYTES_U32.to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // Bottom-up 32-bit BGRA XOR image.
    for y in (0..BADGE_ICON_SIZE).rev() {
        for x in 0..BADGE_ICON_SIZE {
            dib.extend_from_slice(&pixels[y * BADGE_ICON_SIZE + x]);
        }
    }

    // Bottom-up 1-bpp AND mask (1 = transparent, 0 = opaque), 32-bit DWORD aligned per row.
    for y in (0..BADGE_ICON_SIZE).rev() {
        let mut row = [0u8; AND_ROW_BYTES];
        for x in 0..BADGE_ICON_SIZE {
            let alpha = pixels[y * BADGE_ICON_SIZE + x][3];
            if alpha == 0 {
                row[x / 8] |= 1u8 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&row);
    }

    dib
}

#[cfg(windows)]
mod win {
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Shell::{
        ITaskbarList3, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
        NIIF_RESPECT_QUIET_TIME, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK, NIN_SELECT,
        NOTIFYICONDATAW, Shell_NotifyIconW, TaskbarList,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DispatchMessageW, EnumWindows, GW_OWNER, GetCursorPos,
        GetMessageW, GetSystemMetrics, GetWindow, GetWindowThreadProcessId, HICON, HWND_MESSAGE,
        IMAGE_ICON, IsWindowVisible, LR_DEFAULTCOLOR, LR_SHARED, LoadImageW, MF_STRING, MSG,
        RegisterClassW, SM_CXSMICON, SM_CYSMICON, SW_HIDE, SW_RESTORE, SW_SHOW,
        SetForegroundWindow, ShowWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD,
        TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_LBUTTONDBLCLK,
        WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };
    use windows::core::{BOOL, HSTRING, PCWSTR};

    use super::{
        BADGE_ICON_SIZE, NotificationPayload, build_unread_badge_dib, encode_utf16_nul_truncated,
        format_badge_accessibility_label,
    };

    const TRAY_NOTIFICATION_ICON_ID: u32 = 0xEC01;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 0x42;
    const TRAY_CMD_OPEN: usize = 1001;
    const TRAY_CMD_QUIT: usize = 1002;

    static TRAY_HOST_STARTED: AtomicBool = AtomicBool::new(false);
    static TRAY_HOST_HWND: AtomicIsize = AtomicIsize::new(0);
    static HIDDEN_MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static TRAY_HINT_SHOWN: AtomicBool = AtomicBool::new(false);

    pub(super) struct OwnedIcon(HICON);

    impl Drop for OwnedIcon {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: `self.0` was created by `CreateIconFromResourceEx` and is exclusively
                // owned by this RAII guard.
                let _ = unsafe { DestroyIcon(self.0) };
            }
        }
    }

    pub(super) fn create_badge_icon(unread_count: usize) -> Option<OwnedIcon> {
        let dib = build_unread_badge_dib(unread_count);
        let dim = i32::try_from(BADGE_ICON_SIZE).ok()?;
        // SAFETY: `dib` is a well-formed 16x16 32-bit BGRA icon DIB buffer valid for the call;
        // the returned `HICON` is owned by `OwnedIcon` and destroyed on drop.
        unsafe { CreateIconFromResourceEx(&dib, true, 0x0003_0000, dim, dim, LR_DEFAULTCOLOR) }
            .ok()
            .filter(|icon| !icon.0.is_null())
            .map(OwnedIcon)
    }

    struct EnumContext {
        pid: u32,
        windows: Vec<HWND>,
    }

    fn find_visible_process_windows() -> Vec<HWND> {
        let mut ctx = EnumContext {
            // SAFETY: stateless Win32 query returning current process identifier.
            pid: unsafe { GetCurrentProcessId() },
            windows: Vec::new(),
        };
        let ptr = (&raw mut ctx) as isize;
        // SAFETY: `ctx` remains alive on the stack throughout the synchronous `EnumWindows` call.
        unsafe {
            let _ = EnumWindows(Some(enum_visible_app_windows), LPARAM(ptr));
        }
        ctx.windows
    }

    unsafe extern "system" fn enum_visible_app_windows(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam.0 == 0 {
            return BOOL(0);
        }
        // SAFETY: `lparam` points to the stack-local `EnumContext` in `find_visible_process_windows`.
        let ctx = unsafe { &mut *(lparam.0 as *mut EnumContext) };
        let mut win_pid: u32 = 0;
        // SAFETY: `hwnd` is a valid enumerated top-level window and `win_pid` is writable.
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&raw mut win_pid)) };
        if win_pid == ctx.pid {
            // SAFETY: querying visibility of a valid enumerated window handle.
            let visible = unsafe { IsWindowVisible(hwnd) }.as_bool();
            // SAFETY: querying owner state of a valid enumerated window handle.
            let has_owner = unsafe { GetWindow(hwnd, GW_OWNER) }
                .map(|owner| !owner.0.is_null())
                .unwrap_or(false);
            if visible && !has_owner {
                ctx.windows.push(hwnd);
            }
        }
        BOOL(1)
    }

    pub(super) fn update_taskbar_badge(unread_count: usize) {
        let windows = find_visible_process_windows();
        if windows.is_empty() {
            return;
        }
        // SAFETY: COM STA init is paired with `CoUninitialize` only when `CoInitializeEx` returns
        // `S_OK`/`S_FALSE`. `ITaskbarList3::SetOverlayIcon` copies the supplied `HICON`, so
        // `OwnedIcon` safely destroys it on scope exit.
        unsafe {
            let coinit = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let should_uninit = coinit.is_ok();
            if let Ok(taskbar) =
                CoCreateInstance::<_, ITaskbarList3>(&TaskbarList, None, CLSCTX_INPROC_SERVER)
                && taskbar.HrInit().is_ok()
            {
                if unread_count == 0 {
                    for hwnd in windows {
                        let _ = taskbar.SetOverlayIcon(hwnd, HICON::default(), PCWSTR::null());
                    }
                } else if let Some(icon) = create_badge_icon(unread_count) {
                    let label = HSTRING::from(format_badge_accessibility_label(unread_count));
                    for hwnd in windows {
                        let _ = taskbar.SetOverlayIcon(hwnd, icon.0, &label);
                    }
                }
            }
            if should_uninit {
                CoUninitialize();
            }
        }
    }

    fn load_embedded_small_icon() -> Option<HICON> {
        // SAFETY: loads the OS-owned `LR_SHARED` embedded app icon (`RT_GROUP_ICON 1`) when
        // present in the current executable image.
        unsafe {
            let instance = GetModuleHandleW(None).ok()?;
            let cx = GetSystemMetrics(SM_CXSMICON).max(16);
            let cy = GetSystemMetrics(SM_CYSMICON).max(16);
            let handle = LoadImageW(
                Some(instance.into()),
                PCWSTR(std::ptr::without_provenance::<u16>(usize::from(
                    crate::app_icon::APP_ICON_RESOURCE_ID,
                ))),
                IMAGE_ICON,
                cx,
                cy,
                LR_SHARED,
            )
            .ok()?;
            Some(HICON(handle.0))
        }
    }

    fn install_or_update_tray_icon(host_hwnd: HWND, tip: &str, info: Option<(&str, &str)>) {
        let mut nid = NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: host_hwnd,
            uID: TRAY_NOTIFICATION_ICON_ID,
            uFlags: NIF_TIP | NIF_MESSAGE,
            uCallbackMessage: WM_TRAY_CALLBACK,
            szTip: encode_utf16_nul_truncated::<128>(tip),
            ..Default::default()
        };
        if let Some(hicon) = load_embedded_small_icon() {
            nid.hIcon = hicon;
            nid.uFlags |= NIF_ICON;
        }
        if let Some((title, body)) = info {
            nid.uFlags |= NIF_INFO;
            nid.szInfoTitle = encode_utf16_nul_truncated::<64>(title);
            nid.szInfo = encode_utf16_nul_truncated::<256>(body);
            nid.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
        }
        // SAFETY: `nid` is initialized for the synchronous `Shell_NotifyIconW` call on valid `host_hwnd`.
        unsafe {
            if !Shell_NotifyIconW(NIM_MODIFY, &raw const nid).as_bool() {
                let _ = Shell_NotifyIconW(NIM_ADD, &raw const nid);
            }
        }
    }

    fn remove_tray_icon(host_hwnd: HWND) {
        let nid = NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: host_hwnd,
            uID: TRAY_NOTIFICATION_ICON_ID,
            ..Default::default()
        };
        // SAFETY: deletes the tray icon previously registered on `host_hwnd`.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &raw const nid);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_TRAY_CALLBACK {
            let event = (lparam.0 as u32) & 0xFFFF;
            if matches!(
                event,
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_SELECT | NIN_BALLOONUSERCLICK
            ) {
                let _ = restore_from_tray();
                return LRESULT(0);
            }
            if event == WM_RBUTTONUP {
                // SAFETY: creates a short-lived Win32 popup menu at cursor coordinates, handles the
                // chosen command synchronously via `TPM_RETURNCMD`, and destroys the menu immediately.
                unsafe {
                    if let Ok(menu) = CreatePopupMenu() {
                        let open_label = HSTRING::from("Open EcclesiaMail");
                        let quit_label = HSTRING::from("Exit EcclesiaMail");
                        let _ = AppendMenuW(menu, MF_STRING, TRAY_CMD_OPEN, &open_label);
                        let _ = AppendMenuW(menu, MF_STRING, TRAY_CMD_QUIT, &quit_label);
                        let mut pt = POINT::default();
                        let _ = GetCursorPos(&raw mut pt);
                        let _ = SetForegroundWindow(hwnd);
                        let chosen = TrackPopupMenu(
                            menu,
                            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                            pt.x,
                            pt.y,
                            None,
                            hwnd,
                            None,
                        );
                        let _ = DestroyMenu(menu);
                        if chosen.0 as usize == TRAY_CMD_OPEN {
                            let _ = restore_from_tray();
                        } else if chosen.0 as usize == TRAY_CMD_QUIT {
                            remove_tray_icon(hwnd);
                            std::process::exit(0);
                        }
                    }
                }
                return LRESULT(0);
            }
        }
        // SAFETY: forwards all unhandled Win32 messages to the default window procedure.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn ensure_tray_host_started() -> Option<HWND> {
        let existing = TRAY_HOST_HWND.load(Ordering::Acquire);
        if existing != 0 {
            return Some(HWND(existing as *mut _));
        }
        // Never spawn a tray host when no visible GUI window exists (headless tests / CLI).
        if find_visible_process_windows().is_empty()
            && HIDDEN_MAIN_HWND.load(Ordering::Acquire) == 0
        {
            return None;
        }
        if TRAY_HOST_STARTED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let _ = std::thread::Builder::new()
                .name("ecclesiamail-tray".to_owned())
                .spawn(|| {
                    // SAFETY: registers a private message-only Win32 window class and runs its
                    // dedicated message loop for system-tray click and context-menu notifications.
                    unsafe {
                        let Ok(instance) = GetModuleHandleW(None) else {
                            TRAY_HOST_STARTED.store(false, Ordering::Release);
                            return;
                        };
                        let class_name = HSTRING::from("EcclesiaMailTrayHostWindow");
                        let wc = WNDCLASSW {
                            lpfnWndProc: Some(tray_wnd_proc),
                            hInstance: instance.into(),
                            lpszClassName: PCWSTR(class_name.as_ptr()),
                            ..Default::default()
                        };
                        let _ = RegisterClassW(&raw const wc);
                        let Ok(hwnd) = CreateWindowExW(
                            WINDOW_EX_STYLE(0),
                            &class_name,
                            &class_name,
                            WINDOW_STYLE(0),
                            0,
                            0,
                            0,
                            0,
                            Some(HWND_MESSAGE),
                            None,
                            Some(instance.into()),
                            None,
                        ) else {
                            TRAY_HOST_STARTED.store(false, Ordering::Release);
                            return;
                        };
                        TRAY_HOST_HWND.store(hwnd.0 as isize, Ordering::Release);
                        if super::is_tray_mode_enabled() {
                            install_or_update_tray_icon(
                                hwnd,
                                "EcclesiaMail - Private Local-First Mail",
                                None,
                            );
                        }
                        let mut msg = MSG::default();
                        while GetMessageW(&raw mut msg, None, 0, 0).as_bool() {
                            let _ = TranslateMessage(&raw const msg);
                            let _ = DispatchMessageW(&raw const msg);
                        }
                    }
                });
        }
        let raw = TRAY_HOST_HWND.load(Ordering::Acquire);
        (raw != 0).then_some(HWND(raw as *mut _))
    }

    pub(super) fn sync_tray_presence(enabled: bool) {
        if enabled {
            if let Some(hwnd) = ensure_tray_host_started() {
                install_or_update_tray_icon(hwnd, "EcclesiaMail - Private Local-First Mail", None);
            }
        } else {
            let raw = TRAY_HOST_HWND.load(Ordering::Acquire);
            if raw != 0 {
                remove_tray_icon(HWND(raw as *mut _));
            }
            let _ = restore_from_tray();
        }
    }

    pub(super) fn hide_to_tray() -> bool {
        let windows = find_visible_process_windows();
        let Some(&main_hwnd) = windows.first() else {
            return false;
        };
        let host_hwnd = ensure_tray_host_started().unwrap_or(main_hwnd);
        let hint = if !TRAY_HINT_SHOWN.swap(true, Ordering::AcqRel) {
            Some((
                "EcclesiaMail is running in the background",
                "Click the EcclesiaMail tray icon any time to reopen your inbox.",
            ))
        } else {
            None
        };
        install_or_update_tray_icon(host_hwnd, "EcclesiaMail (Running in tray)", hint);
        HIDDEN_MAIN_HWND.store(main_hwnd.0 as isize, Ordering::Release);
        // SAFETY: `main_hwnd` is an active top-level window belonging to the current process.
        unsafe {
            let _ = ShowWindow(main_hwnd, SW_HIDE);
        }
        true
    }

    pub(super) fn restore_from_tray() -> bool {
        let saved = HIDDEN_MAIN_HWND.swap(0, Ordering::AcqRel);
        let target = if saved != 0 {
            Some(HWND(saved as *mut _))
        } else {
            find_visible_process_windows().first().copied()
        };
        let Some(hwnd) = target else {
            return false;
        };
        // SAFETY: `hwnd` belongs to the current process and is being restored to visible focus.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
        true
    }

    pub(super) fn dispatch_balloon(payload: &NotificationPayload) {
        let tray_raw = TRAY_HOST_HWND.load(Ordering::Acquire);
        let hwnd = if tray_raw != 0 {
            HWND(tray_raw as *mut _)
        } else {
            let windows = find_visible_process_windows();
            if let Some(&w) = windows.first() {
                w
            } else {
                let hidden = HIDDEN_MAIN_HWND.load(Ordering::Acquire);
                if hidden != 0 {
                    HWND(hidden as *mut _)
                } else {
                    return;
                }
            }
        };

        install_or_update_tray_icon(hwnd, "EcclesiaMail", Some((&payload.title, &payload.body)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_midnight_wrap_vip_override_and_disabled() {
        let disabled = QuietHours {
            enabled: false,
            start_hour: 22,
            end_hour: 7,
            vip_only: false,
        };
        assert!(!disabled.should_suppress(23, false));
        assert!(!disabled.should_suppress(2, true));

        let wrap_vip = QuietHours {
            enabled: true,
            start_hour: 22,
            end_hour: 7,
            vip_only: true,
        };
        // Inside 22..07: non-VIP suppressed, VIP allowed.
        assert!(wrap_vip.should_suppress(22, false));
        assert!(wrap_vip.should_suppress(23, false));
        assert!(wrap_vip.should_suppress(0, false));
        assert!(wrap_vip.should_suppress(6, false));
        assert!(!wrap_vip.should_suppress(22, true));
        assert!(!wrap_vip.should_suppress(3, true));
        // Outside 22..07: neither suppressed.
        assert!(!wrap_vip.should_suppress(7, false));
        assert!(!wrap_vip.should_suppress(14, false));
        assert!(!wrap_vip.should_suppress(21, false));

        let wrap_strict = QuietHours {
            enabled: true,
            start_hour: 22,
            end_hour: 7,
            vip_only: false,
        };
        assert!(wrap_strict.should_suppress(23, true));
        assert!(wrap_strict.should_suppress(0, false));
        assert!(!wrap_strict.should_suppress(7, false));

        // Daytime non-wrapping range (13..15) and full-day range (0..0).
        let daytime = QuietHours {
            enabled: true,
            start_hour: 13,
            end_hour: 15,
            vip_only: true,
        };
        assert!(!daytime.should_suppress(12, false));
        assert!(daytime.should_suppress(13, false));
        assert!(!daytime.should_suppress(14, true));
        assert!(!daytime.should_suppress(15, false));

        let full_day = QuietHours {
            enabled: true,
            start_hour: 9,
            end_hour: 9,
            vip_only: false,
        };
        assert!(full_day.should_suppress(0, false));
        assert!(full_day.should_suppress(12, true));
    }

    #[test]
    fn headless_badge_and_notification_dispatch_are_safe() {
        update_taskbar_unread_badge(5);
        assert_eq!(last_taskbar_unread_badge(), 5);
        update_taskbar_unread_badge(120);
        assert_eq!(last_taskbar_unread_badge(), 120);
        update_taskbar_unread_badge(0);
        assert_eq!(last_taskbar_unread_badge(), 0);

        let quiet = QuietHours {
            enabled: true,
            start_hour: 22,
            end_hour: 7,
            vip_only: true,
        };
        let payload = NotificationPayload {
            title: "Ada Lovelace".to_owned(),
            body: "Quarterly schedule update".to_owned(),
            thread_id: Some("thr-42".to_owned()),
        };

        assert!(!dispatch_desktop_notification(&payload, &quiet, 23, false));
        assert!(dispatch_desktop_notification(&payload, &quiet, 23, true));
        assert!(dispatch_desktop_notification(&payload, &quiet, 10, false));

        let empty = NotificationPayload::default();
        assert!(!dispatch_desktop_notification(&empty, &quiet, 10, true));

        set_tray_mode(true);
        assert!(is_tray_mode_enabled());
        assert!(!hide_main_window_to_tray());
        assert!(!restore_main_window_from_tray());
        set_tray_mode(false);
        assert!(!is_tray_mode_enabled());
    }

    #[test]
    fn badge_dib_and_utf16_truncation_are_well_formed() {
        let dib_one = build_unread_badge_dib(1);
        let dib_overflow = build_unread_badge_dib(150);
        assert_eq!(dib_one.len(), 40 + 16 * 16 * 4 + 16 * 4);
        assert_eq!(dib_overflow.len(), dib_one.len());
        assert_ne!(dib_one, dib_overflow);

        // Surrogate-pair safe truncation: 4-byte emoji takes 2 UTF-16 code units.
        let encoded = encode_utf16_nul_truncated::<4>("A\u{1F4E7}B");
        assert_eq!(encoded[0], u16::from(b'A'));
        assert_eq!(encoded[3], 0);
        assert_eq!(
            String::from_utf16(&encoded[..3]).expect("valid utf-16"),
            "A\u{1F4E7}"
        );

        let tight = encode_utf16_nul_truncated::<3>("A\u{1F4E7}");
        assert_eq!(tight[0], u16::from(b'A'));
        assert_eq!(tight[1], 0);
        assert_eq!(tight[2], 0);

        assert_eq!(format_badge_accessibility_label(0), "");
        assert_eq!(format_badge_accessibility_label(1), "1 unread message");
        assert_eq!(format_badge_accessibility_label(12), "12 unread messages");
        assert_eq!(
            format_badge_accessibility_label(100),
            "More than 99 unread messages"
        );

        #[cfg(windows)]
        {
            assert!(
                win::create_badge_icon(7).is_some(),
                "Win32 CreateIconFromResourceEx should accept the 16x16 badge DIB"
            );
            assert!(
                win::create_badge_icon(120).is_some(),
                "Win32 CreateIconFromResourceEx should accept the 99+ badge DIB"
            );
        }
    }
}
