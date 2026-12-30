//! Operating-system integration services for EcclesiaMail.
//!
//! Provides:
//! - [`sandbox`]: OS-enforced process sandboxing (Windows Job Object + restricted token +
//!   cleared environment + isolated scratch directory + anonymous pipes; refuses unsandboxed
//!   execution on platforms without an active OS sandbox backend).
//! - [`associations`]: OS `mailto:`, `.eml`, `.mbox`, and `.ics` protocol/file-type registration
//!   and strict RFC 6068 `mailto:` URI parsing.
//! - [`mod@print`]: Native OS print job and HTML/text/raster-to-PDF print-spool helpers.
//! - [`app_icon`]: Native window icon binding (`RT_GROUP_ICON 1` default Carrier Dove and
//!   `11..=14` optional v4 bird icons), live OS-wide icon hot-swapping, and bundled `.ico`
//!   metadata verification.
//! - [`notifications`]: Native taskbar unread badge overlay and quiet-hours desktop notification
//!   dispatch.
//! - [`installer_auto_check_updates_preference`] and [`open_external_url`]: Windows MSI installer
//!   preference handoff and reliable external browser launch.

pub mod app_icon;
pub mod associations;
pub mod notifications;
pub mod print;
pub mod sandbox;

/// Reads the automatic update check preference saved during Windows MSI installation
/// (`Software\EcclesiaMail\Installer\AutoCheckUpdates`, checking HKCU then HKLM).
///
/// Returns `Some(true)` if enabled during install, `Some(false)` if explicitly unchecked, or
/// `None` when not installed via the Windows MSI (portable / macOS / Linux).
#[must_use]
pub fn installer_auto_check_updates_preference() -> Option<bool> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW,
        };
        use windows::core::PCWSTR;

        fn read_reg_str(root: HKEY, subkey: &str, name: &str) -> Option<String> {
            let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut size: u32 = 0;
            // SAFETY: Querying required buffer length with a null output pointer and valid NUL-terminated strings.
            let status = unsafe {
                RegGetValueW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    PCWSTR(name_w.as_ptr()),
                    RRF_RT_REG_SZ,
                    None,
                    None,
                    Some(&raw mut size),
                )
            };
            if status.is_err() || !(2..=4096).contains(&size) {
                return None;
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2)];
            // SAFETY: `buf` is allocated with at least `size` bytes for REG_SZ UTF-16 output.
            let status = unsafe {
                RegGetValueW(
                    root,
                    PCWSTR(subkey_w.as_ptr()),
                    PCWSTR(name_w.as_ptr()),
                    RRF_RT_REG_SZ,
                    None,
                    Some(buf.as_mut_ptr().cast()),
                    Some(&raw mut size),
                )
            };
            if status.is_err() {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }

        const SUBKEY: &str = "Software\\EcclesiaMail\\Installer";
        const VALUE_NAME: &str = "AutoCheckUpdates";
        let raw = read_reg_str(HKEY_CURRENT_USER, SUBKEY, VALUE_NAME)
            .or_else(|| read_reg_str(HKEY_LOCAL_MACHINE, SUBKEY, VALUE_NAME))?;
        match raw.trim() {
            "1" | "true" | "TRUE" => Some(true),
            "0" | "" | "false" | "FALSE" => Some(false),
            _ => None,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Opens an `https://` URL cleanly in the system default web browser without spawning a console.
///
/// # Errors
/// Returns an error if `url` is not a clean `https://` URL or the OS launcher fails.
pub fn open_external_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://")
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Only clean https:// URLs can be opened.".to_owned());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", trimmed])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open browser: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open browser: {e}"))
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Could not open browser: {e}"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err("Opening external links is not supported on this platform.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_external_url_rejects_non_https_and_whitespace() {
        assert!(open_external_url("http://example.com").is_err());
        assert!(open_external_url("javascript:alert(1)").is_err());
        assert!(open_external_url("https://example.com/a b").is_err());
        assert!(open_external_url("https://example.com/\nfoo").is_err());
    }
}
