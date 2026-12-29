//! Native desktop taskbar unread badge and quiet-hours notification dispatch.
//!
//! Provides:
//! - [`QuietHours`]: 24-hour quiet-hours schedule supporting midnight-wrapping windows (for example
//!   `22..7`) and VIP breakthrough overrides.
//! - [`NotificationPayload`]: Structured title, body, and optional thread identifier for desktop
//!   alerts.
//! - [`update_taskbar_unread_badge`]: Best-effort non-blocking Windows `ITaskbarList3` overlay
//!   icon badge renderer (safe no-op when headless or on platforms without a taskbar overlay API).
//! - [`dispatch_desktop_notification`]: Evaluates [`QuietHours`] and dispatches a best-effort
//!   native desktop alert (`Shell_NotifyIconW` balloon on Windows when a visible window is active;
//!   safe no-op when headless).

use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

static LAST_UNREAD_BADGE: AtomicUsize = AtomicUsize::new(0);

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

    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::Shell::{
        ITaskbarList3, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIM_ADD,
        NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW, TaskbarList,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateIconFromResourceEx, DestroyIcon, EnumWindows, GW_OWNER, GetSystemMetrics, GetWindow,
        GetWindowThreadProcessId, HICON, IMAGE_ICON, IsWindowVisible, LR_DEFAULTCOLOR, LR_SHARED,
        LoadImageW, SM_CXSMICON, SM_CYSMICON,
    };
    use windows::core::{BOOL, HSTRING, PCWSTR};

    use super::{
        BADGE_ICON_SIZE, NotificationPayload, build_unread_badge_dib, encode_utf16_nul_truncated,
        format_badge_accessibility_label,
    };

    const TRAY_NOTIFICATION_ICON_ID: u32 = 0xEC01;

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

    pub(super) fn dispatch_balloon(payload: &NotificationPayload) {
        let windows = find_visible_process_windows();
        let Some(&hwnd) = windows.first() else {
            return;
        };

        let mut nid = NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: hwnd,
            uID: TRAY_NOTIFICATION_ICON_ID,
            uFlags: NIF_TIP | NIF_INFO,
            szTip: encode_utf16_nul_truncated::<128>("EcclesiaMail"),
            szInfoTitle: encode_utf16_nul_truncated::<64>(&payload.title),
            szInfo: encode_utf16_nul_truncated::<256>(&payload.body),
            dwInfoFlags: NIIF_INFO | NIIF_RESPECT_QUIET_TIME,
            ..Default::default()
        };

        // SAFETY: loads the OS-owned `LR_SHARED` embedded app icon (`RT_GROUP_ICON 1`) when
        // present and passes `&raw const nid` synchronously to `Shell_NotifyIconW`.
        unsafe {
            if let Ok(instance) = GetModuleHandleW(None) {
                let cx = GetSystemMetrics(SM_CXSMICON).max(16);
                let cy = GetSystemMetrics(SM_CYSMICON).max(16);
                if let Ok(handle) = LoadImageW(
                    Some(instance.into()),
                    PCWSTR(std::ptr::without_provenance::<u16>(usize::from(
                        crate::app_icon::APP_ICON_RESOURCE_ID,
                    ))),
                    IMAGE_ICON,
                    cx,
                    cy,
                    LR_SHARED,
                ) {
                    nid.hIcon = HICON(handle.0);
                    nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
                }
            }
            if !Shell_NotifyIconW(NIM_MODIFY, &raw const nid).as_bool() {
                let _ = Shell_NotifyIconW(NIM_ADD, &raw const nid);
            }
        }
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
