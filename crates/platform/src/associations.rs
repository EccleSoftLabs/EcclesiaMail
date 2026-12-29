//! OS `mailto:`, `.eml`, `.mbox`, and `.ics` protocol/file-type associations and RFC 6068 parser.
//!
//! Windows registration writes per-user `HKEY_CURRENT_USER\Software\Classes` ProgIDs referencing
//! embedded `RT_GROUP_ICON` resources inside `ecclesiamail.exe`:
//! - `ecclesiamail.exe,-1`: Main application icon (`mailto:` protocol and app capabilities)
//! - `ecclesiamail.exe,-2`: `.eml` email message icon
//! - `ecclesiamail.exe,-3`: `.mbox` mailbox archive icon
//! - `ecclesiamail.exe,-4`: `.ics` calendar invitation icon
//!
//! After writing registry entries, [`notify_shell_associations`] broadcasts
//! `SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH)` and [`open_default_apps`]
//! launches the OS Default Apps settings surface.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical ProgID prefix under `HKCU\Software\Classes`.
pub const APP_PROG_ID_PREFIX: &str = "EcclesiaMail";
/// User-facing application display name registered under `RegisteredApplications`.
pub const APP_DISPLAY_NAME: &str = "EcclesiaMail";
/// Application company name registered on ProgID `Application` subkeys.
pub const APP_COMPANY: &str = "EccleSoft Labs";
/// Explicit Windows `AppUserModelID` shared across shortcuts, ProgIDs, and the running app.
pub const APP_USER_MODEL_ID: &str = "com.ecclesiamail.app";
/// Registered ProgID for the `mailto:` URL protocol handler (matches `build-msi.ps1`).
pub const MAILTO_PROG_ID: &str = "EcclesiaMail.Mailto";
/// Registered ProgID for `.eml` files (matches `build-msi.ps1`).
pub const EML_PROG_ID: &str = "EcclesiaMail.EML";
/// Registered ProgID for `.mbox` files (matches `build-msi.ps1`).
pub const MBOX_PROG_ID: &str = "EcclesiaMail.MBOX";
/// Registered ProgID for `.ics` files (matches `build-msi.ps1`).
pub const ICS_PROG_ID: &str = "EcclesiaMail.ICS";
/// Canonical Windows Default Mail Client Capabilities key registered under
/// `Software\RegisteredApplications\EcclesiaMail` (matches `build-msi.ps1`).
pub const MAIL_CLIENT_CAPABILITIES_KEY: &str = r"Software\Clients\Mail\EcclesiaMail\Capabilities";
/// Supported file extensions registered by EcclesiaMail (without leading dots).
pub const SUPPORTED_EXTENSIONS: &[&str] = &["eml", "mbox", "ics"];
/// Human-readable application description shown in OS Default Apps settings.
pub const APP_DESCRIPTION: &str = "Sovereign local-first email, calendar, and contacts workspace";

/// Returns the canonical Windows ProgID for `extension` matching `platforms/windows/build-msi.ps1`
/// (`EcclesiaMail.EML`, `EcclesiaMail.MBOX`, `EcclesiaMail.ICS`).
#[must_use]
pub fn prog_id_for_extension(extension: &str) -> String {
    match extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "eml" => EML_PROG_ID.to_owned(),
        "mbox" => MBOX_PROG_ID.to_owned(),
        "ics" => ICS_PROG_ID.to_owned(),
        other => format!("{APP_PROG_ID_PREFIX}.{}", other.to_ascii_uppercase()),
    }
}

/// One string value under `HKEY_CURRENT_USER` (`name: None` writes the key's default value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    /// Registry subkey path beneath `HKEY_CURRENT_USER`.
    pub key: String,
    /// Value name, or `None` for the subkey's default value.
    pub name: Option<String>,
    /// UTF-8 string value written as `REG_SZ`.
    pub value: String,
}

fn reg_entry(
    key: impl Into<String>,
    name: Option<&str>,
    value: impl Into<String>,
) -> RegistryEntry {
    RegistryEntry {
        key: key.into(),
        name: name.map(str::to_owned),
        value: value.into(),
    }
}

/// Returns the embedded `RT_GROUP_ICON` resource id inside `ecclesiamail.exe` matching
/// `crates/app/build.rs`: `1` (app / `mailto:`), `2` (`.eml`), `3` (`.mbox`), `4` (`.ics`).
#[must_use]
pub fn icon_resource_id(extension_or_scheme: &str) -> u16 {
    match extension_or_scheme
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(':')
        .to_ascii_lowercase()
        .as_str()
    {
        "eml" => 2,
        "mbox" => 3,
        "ics" => 4,
        _ => 1,
    }
}

fn extension_description(ext: &str) -> &'static str {
    match ext {
        "eml" => "EcclesiaMail Email Message",
        "mbox" => "EcclesiaMail Mailbox Archive",
        "ics" => "EcclesiaMail Calendar Event",
        _ => "EcclesiaMail Document",
    }
}

/// Computes the deterministic set of `HKCU` registry entries registering `exe` for `mailto:`,
/// `.eml`, `.mbox`, and `.ics` with embedded icon resource references (`-1`, `-2`, `-3`, `-4`).
#[must_use]
pub fn entries(exe: &Path) -> Vec<RegistryEntry> {
    entries_for_extensions(exe, SUPPORTED_EXTENSIONS)
}

/// Computes `HKCU` registry entries registering `exe` for `mailto:` and the listed `extensions`.
#[must_use]
pub fn entries_for_extensions(exe: &Path, extensions: &[&str]) -> Vec<RegistryEntry> {
    let exe_text = exe.display().to_string();
    let exe_name = exe.file_name().map_or_else(
        || "ecclesiamail.exe".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let command = format!("\"{exe_text}\" \"%1\"");
    let launch_cmd = format!("\"{exe_text}\"");
    let app_icon_ref = format!("\"{exe_text}\",-1");
    let classes = r"Software\Classes";
    let mail_client_root = r"Software\Clients\Mail\EcclesiaMail";
    let mail_client_caps = MAIL_CLIENT_CAPABILITIES_KEY;
    let app_caps = format!(r"Software\{APP_PROG_ID_PREFIX}\Capabilities");
    let application = format!(r"{classes}\Applications\{exe_name}");

    let mut out = vec![
        // mailto: URL protocol ProgID referencing RT_GROUP_ICON -1 (matches build-msi.ps1 verbatim)
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}"),
            None,
            "URL:MailTo Protocol",
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}"),
            Some("URL Protocol"),
            "",
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}"),
            Some("AppUserModelID"),
            APP_USER_MODEL_ID,
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\Application"),
            Some("ApplicationName"),
            APP_DISPLAY_NAME,
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\Application"),
            Some("ApplicationCompany"),
            APP_COMPANY,
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\Application"),
            Some("ApplicationDescription"),
            APP_DESCRIPTION,
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\Application"),
            Some("ApplicationIcon"),
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\DefaultIcon"),
            None,
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\shell\open"),
            Some("Icon"),
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{classes}\{MAILTO_PROG_ID}\shell\open\command"),
            None,
            command.clone(),
        ),
        // Standard Windows Email Client registration under Software\Clients\Mail\EcclesiaMail
        reg_entry(mail_client_root, None, APP_DISPLAY_NAME),
        reg_entry(
            format!(r"{mail_client_root}\DefaultIcon"),
            None,
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{mail_client_root}\shell\open\command"),
            None,
            launch_cmd,
        ),
        reg_entry(
            format!(r"{mail_client_root}\Protocols\mailto"),
            None,
            "URL:MailTo Protocol",
        ),
        reg_entry(
            format!(r"{mail_client_root}\Protocols\mailto"),
            Some("URL Protocol"),
            "",
        ),
        reg_entry(
            format!(r"{mail_client_root}\Protocols\mailto\DefaultIcon"),
            None,
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{mail_client_root}\Protocols\mailto\shell\open\command"),
            None,
            command.clone(),
        ),
        reg_entry(mail_client_caps, Some("ApplicationName"), APP_DISPLAY_NAME),
        reg_entry(
            mail_client_caps,
            Some("ApplicationDescription"),
            APP_DESCRIPTION,
        ),
        reg_entry(
            mail_client_caps,
            Some("ApplicationIcon"),
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{mail_client_caps}\StartMenu"),
            Some("Mail"),
            APP_DISPLAY_NAME,
        ),
        reg_entry(
            format!(r"{mail_client_caps}\URLAssociations"),
            Some("mailto"),
            MAILTO_PROG_ID,
        ),
        // Applications\ecclesiamail.exe registration
        reg_entry(
            application.clone(),
            Some("AppUserModelID"),
            APP_USER_MODEL_ID,
        ),
        reg_entry(
            application.clone(),
            Some("FriendlyAppName"),
            APP_DISPLAY_NAME,
        ),
        reg_entry(
            format!(r"{application}\DefaultIcon"),
            None,
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{application}\shell\open"),
            Some("Icon"),
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{application}\shell\open\command"),
            None,
            command.clone(),
        ),
        // Mirror Capabilities under Software\EcclesiaMail\Capabilities & point
        // RegisteredApplications\EcclesiaMail to Software\Clients\Mail\EcclesiaMail\Capabilities
        reg_entry(app_caps.clone(), Some("ApplicationName"), APP_DISPLAY_NAME),
        reg_entry(
            app_caps.clone(),
            Some("ApplicationDescription"),
            APP_DESCRIPTION,
        ),
        reg_entry(
            app_caps.clone(),
            Some("ApplicationIcon"),
            app_icon_ref.clone(),
        ),
        reg_entry(
            format!(r"{app_caps}\URLAssociations"),
            Some("mailto"),
            MAILTO_PROG_ID,
        ),
        reg_entry(
            r"Software\RegisteredApplications",
            Some(APP_DISPLAY_NAME),
            mail_client_caps,
        ),
        // App Paths registration
        reg_entry(
            format!(r"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"),
            None,
            exe_text.clone(),
        ),
    ];

    if let Some(parent) = exe.parent() {
        out.push(reg_entry(
            format!(r"Software\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"),
            Some("Path"),
            parent.display().to_string(),
        ));
    }

    for extension in extensions {
        let ext = extension
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if ext.is_empty() {
            continue;
        }
        let dotted = format!(".{ext}");
        let prog_id = prog_id_for_extension(&ext);
        let res_id = icon_resource_id(&ext);
        let icon_ref = format!("\"{exe_text}\",-{res_id}");
        let desc = extension_description(&ext);

        out.push(reg_entry(format!(r"{classes}\{prog_id}"), None, desc));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}"),
            Some("AppUserModelID"),
            APP_USER_MODEL_ID,
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\Application"),
            Some("ApplicationName"),
            APP_DISPLAY_NAME,
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\Application"),
            Some("ApplicationCompany"),
            APP_COMPANY,
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\Application"),
            Some("ApplicationDescription"),
            desc,
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\Application"),
            Some("ApplicationIcon"),
            app_icon_ref.clone(),
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\DefaultIcon"),
            None,
            icon_ref.clone(),
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\shell\open"),
            Some("Icon"),
            icon_ref.clone(),
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\shell\open"),
            Some("MultiSelectModel"),
            "Player",
        ));
        out.push(reg_entry(
            format!(r"{classes}\{prog_id}\shell\open\command"),
            None,
            command.clone(),
        ));
        out.push(reg_entry(
            format!(r"{classes}\{dotted}\OpenWithProgids"),
            Some(&prog_id),
            "",
        ));
        out.push(reg_entry(
            format!(r"{application}\SupportedTypes"),
            Some(&dotted),
            "",
        ));
        out.push(reg_entry(
            format!(r"{mail_client_caps}\FileAssociations"),
            Some(&dotted),
            prog_id.clone(),
        ));
        out.push(reg_entry(
            format!(r"{app_caps}\FileAssociations"),
            Some(&dotted),
            prog_id,
        ));
        out.push(reg_entry(
            format!(r"{classes}\SystemFileAssociations\{dotted}\shell\EcclesiaMail.Open"),
            None,
            format!("Open in {APP_DISPLAY_NAME}"),
        ));
        out.push(reg_entry(
            format!(r"{classes}\SystemFileAssociations\{dotted}\shell\EcclesiaMail.Open"),
            Some("Icon"),
            icon_ref,
        ));
        out.push(reg_entry(
            format!(r"{classes}\SystemFileAssociations\{dotted}\shell\EcclesiaMail.Open\command"),
            None,
            command.clone(),
        ));
    }

    out
}

/// Broadcasts `SHChangeNotify` on Windows so Explorer and Start Menu immediately refresh
/// registered filetype icons, default-app metadata, and Start Menu shortcut folders.
pub fn notify_shell_associations() {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::UI::Shell::{
            SHCNE_ASSOCCHANGED, SHCNE_UPDATEDIR, SHCNF_FLUSH, SHCNF_IDLIST, SHCNF_PATHW,
            SHChangeNotify,
        };
        // SAFETY: `SHCNE_ASSOCCHANGED` requires no item pointer arguments.
        unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSH, None, None) };

        // Notify Explorer of both Common (Per-Machine) and User (Per-User) Start Menu Programs
        // directories so newly installed or updated shortcuts surface promptly in Start Search.
        for (env_var, suffix) in [
            ("PROGRAMDATA", r"Microsoft\Windows\Start Menu\Programs"),
            ("APPDATA", r"Microsoft\Windows\Start Menu\Programs"),
        ] {
            let Some(base) = std::env::var_os(env_var) else {
                continue;
            };
            let dir = std::path::PathBuf::from(base).join(suffix);
            if !dir.is_dir() {
                continue;
            }
            let wide: Vec<u16> = dir
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string alive for the call,
            // matching `SHCNF_PATHW`.
            unsafe {
                SHChangeNotify(
                    SHCNE_UPDATEDIR,
                    SHCNF_PATHW | SHCNF_FLUSH,
                    Some(wide.as_ptr().cast::<c_void>()),
                    None,
                );
            }
        }
    }
}

/// Registers `exe` under `HKEY_CURRENT_USER\Software\Classes` for `mailto:`, `.eml`, `.mbox`, and
/// `.ics`, then notifies Windows Shell.
///
/// # Errors
///
/// Returns an `io::Error` if any registry write fails or if called on a non-Windows platform.
pub fn register_current_user(exe: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win::register_current_user(exe)
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "HKCU protocol and filetype registration is only supported on Windows",
        ))
    }
}

/// Opens Windows Settings on EcclesiaMail's Default Apps page so the user can select EcclesiaMail
/// as their default handler for `mailto:`, `.eml`, `.mbox`, and `.ics`.
///
/// # Errors
///
/// Returns an `io::Error` if launching the OS settings surface fails or is unsupported.
pub fn open_default_apps() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win::open_default_apps()
    }
    #[cfg(not(windows))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "open_default_apps is only supported on Windows",
        ))
    }
}

/// Returns whether EcclesiaMail is currently the effective Windows default handler for `extension`
/// (such as `".eml"`, `".mbox"`, or `".ics"`).
#[must_use]
pub fn is_default_for_extension(extension: &str) -> bool {
    #[cfg(windows)]
    {
        win::is_default_for_extension(extension)
    }
    #[cfg(not(windows))]
    {
        let _ = extension;
        false
    }
}

/// Returns whether EcclesiaMail is currently the effective Windows default handler for `mailto:`.
#[must_use]
pub fn is_default_for_mailto() -> bool {
    #[cfg(windows)]
    {
        win::is_default_for_mailto()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
mod win {
    use std::path::Path;

    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::Win32::UI::Shell::{
        AL_EFFECTIVE, AT_FILEEXTENSION, AT_URLPROTOCOL, ApplicationAssociationRegistration,
        IApplicationAssociationRegistration, ShellExecuteW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR, w};

    use super::{
        APP_DISPLAY_NAME, APP_PROG_ID_PREFIX, MAILTO_PROG_ID, RegistryEntry, entries,
        notify_shell_associations,
    };

    pub(super) fn register_current_user(exe: &Path) -> std::io::Result<()> {
        for RegistryEntry { key, name, value } in entries(exe) {
            let key_h = HSTRING::from(key);
            let mut handle = HKEY::default();
            // SAFETY: `key_h` outlives the call and `handle` is closed before returning.
            unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    &key_h,
                    None,
                    None,
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    None,
                    &raw mut handle,
                    None,
                )
            }
            .ok()
            .map_err(std::io::Error::other)?;

            let name_h = name.map(HSTRING::from);
            let name_ptr = name_h
                .as_ref()
                .map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
            let data: Vec<u8> = value
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            // SAFETY: `handle` is open; `name_ptr` and `data` remain valid during the call.
            let set = unsafe { RegSetValueExW(handle, name_ptr, None, REG_SZ, Some(&data)) };
            // SAFETY: `handle` was opened above and is closed once.
            let _ = unsafe { RegCloseKey(handle) };
            set.ok().map_err(std::io::Error::other)?;
        }
        notify_shell_associations();
        Ok(())
    }

    fn read_reg_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
        let key_path = HSTRING::from(subkey);
        let mut handle = HKEY::default();
        // SAFETY: `key_path` outlives the call; `handle` is closed on every exit path.
        if unsafe { RegOpenKeyExW(root, &key_path, None, KEY_QUERY_VALUE, &raw mut handle) }
            .is_err()
        {
            return None;
        }
        let val_name = HSTRING::from(value_name);
        let mut ty = REG_VALUE_TYPE::default();
        let mut bytes_len = 0u32;
        // SAFETY: querying required buffer length.
        let size_ok = unsafe {
            RegQueryValueExW(
                handle,
                &val_name,
                None,
                Some(&raw mut ty),
                None,
                Some(&raw mut bytes_len),
            )
        }
        .is_ok();
        if !size_ok || ty != REG_SZ || bytes_len < 2 {
            // SAFETY: `handle` was opened above.
            let _ = unsafe { RegCloseKey(handle) };
            return None;
        }
        let mut buf = vec![0u8; bytes_len as usize];
        // SAFETY: `buf` has exact byte capacity `bytes_len`.
        let read_ok = unsafe {
            RegQueryValueExW(
                handle,
                &val_name,
                None,
                Some(&raw mut ty),
                Some(buf.as_mut_ptr()),
                Some(&raw mut bytes_len),
            )
        }
        .is_ok();
        // SAFETY: `handle` was opened above and is closed once.
        let _ = unsafe { RegCloseKey(handle) };
        if !read_ok {
            return None;
        }
        let words: Vec<u16> = buf[..(bytes_len as usize).min(buf.len())]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&w| w != 0)
            .collect();
        String::from_utf16(&words).ok()
    }

    fn has_registered_app(root: HKEY) -> bool {
        read_reg_sz(root, r"Software\RegisteredApplications", APP_DISPLAY_NAME).is_some()
    }

    pub(super) fn open_default_apps() -> std::io::Result<()> {
        let uri = if has_registered_app(HKEY_LOCAL_MACHINE) {
            "ms-settings:defaultapps?registeredAppMachine=EcclesiaMail"
        } else if has_registered_app(HKEY_CURRENT_USER) {
            "ms-settings:defaultapps?registeredAppUser=EcclesiaMail"
        } else {
            "ms-settings:defaultapps"
        };
        let target = HSTRING::from(uri);
        // SAFETY: COM initialized on this thread per MSDN `ShellExecuteW` requirements; strings
        // outlive the call.
        let result = unsafe {
            let coinit = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let should_uninit = coinit.is_ok();
            let res = ShellExecuteW(None, w!("open"), &target, None, None, SW_SHOWNORMAL);
            if should_uninit {
                CoUninitialize();
            }
            res
        };
        let code = result.0 as usize;
        if code > 32 {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "ShellExecuteW failed with status code {code}"
            )))
        }
    }

    pub(super) fn is_default_for_extension(extension: &str) -> bool {
        let clean = extension.trim().trim_start_matches('.');
        if clean.is_empty() {
            return false;
        }
        query_current_default(&format!(".{clean}"), AT_FILEEXTENSION).is_some_and(|prog_id| {
            let lower = prog_id.to_ascii_lowercase();
            lower.starts_with(&format!("{}.", APP_PROG_ID_PREFIX.to_ascii_lowercase()))
                || lower == r"applications\ecclesiamail.exe"
        })
    }

    pub(super) fn is_default_for_mailto() -> bool {
        query_current_default("mailto", AT_URLPROTOCOL)
            .is_some_and(|prog_id| prog_id.eq_ignore_ascii_case(MAILTO_PROG_ID))
    }

    fn query_current_default(
        query: &str,
        assoc_type: windows::Win32::UI::Shell::ASSOCIATIONTYPE,
    ) -> Option<String> {
        let query_h = HSTRING::from(query);
        // SAFETY: standard COM STA init and documented Shell association query; returned COM
        // string is freed via `CoTaskMemFree`.
        unsafe {
            let coinit = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let should_uninit = coinit.is_ok();
            let result = CoCreateInstance::<_, IApplicationAssociationRegistration>(
                &ApplicationAssociationRegistration,
                None,
                CLSCTX_INPROC_SERVER,
            )
            .ok()
            .and_then(|reg| {
                let prog_id = reg
                    .QueryCurrentDefault(&query_h, assoc_type, AL_EFFECTIVE)
                    .ok()?;
                let text = prog_id.to_string().ok();
                CoTaskMemFree(Some(prog_id.as_ptr().cast()));
                text
            });
            if should_uninit {
                CoUninitialize();
            }
            result
        }
    }
}

/// Errors returned while strictly parsing an RFC 6068 `mailto:` URI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MailtoError {
    /// Input did not begin with the `mailto:` URI scheme.
    #[error("URI must begin with the `mailto:` scheme")]
    InvalidScheme,
    /// Encountered malformed `%XX` percent-encoding.
    #[error("invalid percent-encoding in mailto URI")]
    InvalidPercentEncoding,
    /// Decoded byte sequence was not valid UTF-8.
    #[error("decoded mailto component is not valid UTF-8")]
    InvalidUtf8,
    /// Disallowed control character (such as CR, LF, or NUL) in a header or body field.
    #[error("forbidden control character in `{field}`")]
    ControlCharacter {
        /// Header or field name where the control character appeared.
        field: String,
    },
    /// Recipient address failed basic RFC 5322 `addr-spec` validation.
    #[error("invalid email address `{0}` in mailto URI")]
    InvalidEmailAddress(String),
    /// Query component lacked `=` or had an empty header name.
    #[error("malformed query parameter `{0}` in mailto URI")]
    MalformedQueryPair(String),
}

/// Parsed fields of an RFC 6068 `mailto:` URI.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailtoUri {
    /// Primary recipients from the path part and any `to=` query headers.
    pub to: Vec<String>,
    /// Carbon-copy recipients (`cc=`).
    pub cc: Vec<String>,
    /// Blind carbon-copy recipients (`bcc=`).
    pub bcc: Vec<String>,
    /// Decoded message subject (`subject=`).
    pub subject: Option<String>,
    /// Decoded message body (`body=`), with line endings normalized to `\n`.
    pub body: Option<String>,
    /// Decoded `In-Reply-To` message-id header (`in-reply-to=`).
    pub in_reply_to: Option<String>,
    /// Any additional sanitized query headers (lowercased key -> values).
    pub extra_headers: BTreeMap<String, Vec<String>>,
}

/// Strictly parses an RFC 6068 `mailto:` URI.
///
/// Unlike `application/x-www-form-urlencoded`, RFC 6068 preserves literal `+` characters in email
/// addresses (such as `alice+work@example.org`) and only decodes `%XX` sequences. Header injection
/// via CR/LF or NUL characters is unconditionally rejected.
///
/// # Errors
///
/// Returns [`MailtoError`] on invalid scheme, malformed percent-encoding, non-UTF-8 bytes,
/// control-character header injection, or invalid recipient addresses.
pub fn parse_mailto(uri: &str) -> Result<MailtoUri, MailtoError> {
    const MAILTO_PREFIX: &str = "mailto:";
    let trimmed = uri.trim();
    let Some(after_scheme) = trimmed
        .get(..MAILTO_PREFIX.len())
        .filter(|head| head.eq_ignore_ascii_case(MAILTO_PREFIX))
        .map(|_| &trimmed[MAILTO_PREFIX.len()..])
    else {
        return Err(MailtoError::InvalidScheme);
    };
    // Strip optional RFC 3986 fragment before splitting path and query.
    let without_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (to_part, query_part) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };

    let mut parsed = MailtoUri::default();
    if !to_part.is_empty() {
        parse_address_list(to_part, "to", &mut parsed.to)?;
    }

    if let Some(query) = query_part {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((raw_key, raw_val)) = pair.split_once('=') else {
                return Err(MailtoError::MalformedQueryPair(pair.to_owned()));
            };
            let key = percent_decode(raw_key)?.to_ascii_lowercase();
            if key.is_empty() {
                return Err(MailtoError::MalformedQueryPair(pair.to_owned()));
            }
            ensure_no_header_controls(&key, "header-name")?;

            match key.as_str() {
                "to" => parse_address_list(raw_val, "to", &mut parsed.to)?,
                "cc" => parse_address_list(raw_val, "cc", &mut parsed.cc)?,
                "bcc" => parse_address_list(raw_val, "bcc", &mut parsed.bcc)?,
                "subject" => {
                    let val = percent_decode(raw_val)?;
                    ensure_no_header_controls(&val, "subject")?;
                    parsed.subject = Some(val);
                }
                "in-reply-to" => {
                    let val = percent_decode(raw_val)?;
                    ensure_no_header_controls(&val, "in-reply-to")?;
                    parsed.in_reply_to = Some(val);
                }
                "body" => {
                    let val = percent_decode(raw_val)?;
                    if val.contains('\0') {
                        return Err(MailtoError::ControlCharacter {
                            field: "body".to_owned(),
                        });
                    }
                    let normalized = val.replace("\r\n", "\n").replace('\r', "\n");
                    parsed.body = Some(normalized);
                }
                _ => {
                    let val = percent_decode(raw_val)?;
                    ensure_no_header_controls(&val, &key)?;
                    parsed.extra_headers.entry(key).or_default().push(val);
                }
            }
        }
    }

    Ok(parsed)
}

/// Formats a [`MailtoUri`] back into a valid RFC 6068 `mailto:` URI string.
#[must_use]
pub fn format_mailto(mailto: &MailtoUri) -> String {
    let mut out = String::from("mailto:");
    for (idx, addr) in mailto.to.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&percent_encode_component(addr));
    }

    let mut params: Vec<String> = Vec::new();
    if !mailto.cc.is_empty() {
        let joined = mailto
            .cc
            .iter()
            .map(|a| percent_encode_component(a))
            .collect::<Vec<_>>()
            .join(",");
        params.push(format!("cc={joined}"));
    }
    if !mailto.bcc.is_empty() {
        let joined = mailto
            .bcc
            .iter()
            .map(|a| percent_encode_component(a))
            .collect::<Vec<_>>()
            .join(",");
        params.push(format!("bcc={joined}"));
    }
    if let Some(subject) = &mailto.subject {
        params.push(format!("subject={}", percent_encode_component(subject)));
    }
    if let Some(in_reply_to) = &mailto.in_reply_to {
        params.push(format!(
            "in-reply-to={}",
            percent_encode_component(in_reply_to)
        ));
    }
    if let Some(body) = &mailto.body {
        params.push(format!("body={}", percent_encode_component(body)));
    }
    for (k, vals) in &mailto.extra_headers {
        for v in vals {
            params.push(format!(
                "{}={}",
                percent_encode_component(k),
                percent_encode_component(v)
            ));
        }
    }

    if !params.is_empty() {
        out.push('?');
        out.push_str(&params.join("&"));
    }
    out
}

fn parse_address_list(raw: &str, field: &str, out: &mut Vec<String>) -> Result<(), MailtoError> {
    let decoded = percent_decode(raw)?;
    ensure_no_header_controls(&decoded, field)?;
    for item in decoded.split(',') {
        let addr = item.trim();
        if addr.is_empty() {
            continue;
        }
        validate_email_address(addr)?;
        out.push(addr.to_owned());
    }
    Ok(())
}

fn validate_email_address(addr: &str) -> Result<(), MailtoError> {
    if addr.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(MailtoError::InvalidEmailAddress(addr.to_owned()));
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return Err(MailtoError::InvalidEmailAddress(addr.to_owned()));
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(MailtoError::InvalidEmailAddress(addr.to_owned()));
    }
    Ok(())
}

fn ensure_no_header_controls(text: &str, field: &str) -> Result<(), MailtoError> {
    if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(MailtoError::ControlCharacter {
            field: field.to_owned(),
        });
    }
    Ok(())
}

fn percent_decode(input: &str) -> Result<String, MailtoError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MailtoError::InvalidPercentEncoding);
            }
            let hi = decode_hex(bytes[i + 1]).ok_or(MailtoError::InvalidPercentEncoding)?;
            let lo = decode_hex(bytes[i + 2]).ok_or(MailtoError::InvalidPercentEncoding)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MailtoError::InvalidUtf8)
}

fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'@' | b'+');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hex = b"0123456789ABCDEF";
            out.push(char::from(hex[usize::from(byte >> 4)]));
            out.push(char::from(hex[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn generates_expected_progid_icon_references() {
        let exe = PathBuf::from(r"C:\Program Files\EcclesiaMail\ecclesiamail.exe");
        let list = entries(&exe);
        let find = |key: &str, name: Option<&str>| {
            list.iter()
                .find(|e| e.key == key && e.name.as_deref() == name)
                .map(|e| e.value.as_str())
        };
        assert_eq!(
            find(r"Software\Classes\EcclesiaMail.Mailto\DefaultIcon", None),
            Some(r#""C:\Program Files\EcclesiaMail\ecclesiamail.exe",-1"#)
        );
        assert_eq!(
            find(r"Software\Classes\EcclesiaMail.EML\DefaultIcon", None),
            Some(r#""C:\Program Files\EcclesiaMail\ecclesiamail.exe",-2"#)
        );
        assert_eq!(
            find(r"Software\Classes\EcclesiaMail.MBOX\DefaultIcon", None),
            Some(r#""C:\Program Files\EcclesiaMail\ecclesiamail.exe",-3"#)
        );
        assert_eq!(
            find(r"Software\Classes\EcclesiaMail.ICS\DefaultIcon", None),
            Some(r#""C:\Program Files\EcclesiaMail\ecclesiamail.exe",-4"#)
        );
        assert_eq!(
            find(
                r"Software\Clients\Mail\EcclesiaMail\Capabilities\URLAssociations",
                Some("mailto")
            ),
            Some("EcclesiaMail.Mailto")
        );
        assert_eq!(
            find(
                r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations",
                Some(".eml")
            ),
            Some("EcclesiaMail.EML")
        );
        assert_eq!(
            find(
                r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations",
                Some(".mbox")
            ),
            Some("EcclesiaMail.MBOX")
        );
        assert_eq!(
            find(
                r"Software\Clients\Mail\EcclesiaMail\Capabilities\FileAssociations",
                Some(".ics")
            ),
            Some("EcclesiaMail.ICS")
        );
        assert_eq!(
            find(r"Software\RegisteredApplications", Some("EcclesiaMail")),
            Some(r"Software\Clients\Mail\EcclesiaMail\Capabilities")
        );
        assert_eq!(
            find(
                r"Software\EcclesiaMail\Capabilities\URLAssociations",
                Some("mailto")
            ),
            Some("EcclesiaMail.Mailto")
        );
    }

    #[test]
    fn roundtrips_rfc6068_mailto() {
        let parsed = parse_mailto(
            "mailto:alice+news@example.org,bob@example.com?cc=carol@example.org&bcc=dave@example.org&subject=Hello%20World&body=Line%201%0D%0ALine%202&in-reply-to=%3Cmsg-1%40example.org%3E",
        )
        .expect("valid mailto");
        assert_eq!(parsed.to, vec!["alice+news@example.org", "bob@example.com"]);
        assert_eq!(parsed.cc, vec!["carol@example.org"]);
        assert_eq!(parsed.bcc, vec!["dave@example.org"]);
        assert_eq!(parsed.subject.as_deref(), Some("Hello World"));
        assert_eq!(parsed.body.as_deref(), Some("Line 1\nLine 2"));
        assert_eq!(parsed.in_reply_to.as_deref(), Some("<msg-1@example.org>"));

        let encoded = format_mailto(&parsed);
        let reparsed = parse_mailto(&encoded).expect("reparse roundtrip");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn parse_mailto_handles_multibyte_utf8_without_panicking() {
        for invalid in ["€€€", "€€€€", "日本語", "a€€€", "m€ilto:a@b.c", ""]
        {
            assert_eq!(
                parse_mailto(invalid),
                Err(MailtoError::InvalidScheme),
                "expected InvalidScheme for {invalid:?}"
            );
        }

        let intl =
            parse_mailto("mailto:日本語@example.com?subject=€50").expect("valid utf-8 mailto");
        assert_eq!(intl.to, vec!["日本語@example.com"]);
        assert_eq!(intl.subject.as_deref(), Some("€50"));

        let upper_scheme =
            parse_mailto("MAILTO:日本語@example.com").expect("case-insensitive mailto scheme");
        assert_eq!(upper_scheme.to, vec!["日本語@example.com"]);
    }
}
