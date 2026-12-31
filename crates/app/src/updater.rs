//! Pure-Rust in-app release detection, streaming download with cancellation and SHA-256
//! verification, in-place staging, and installer fallback built on `nsh-updater` (`0.12.0`) and
//! GitHub Releases (`EccleSoftLabs/EcclesiaMail`).
//!
//! Primary checks read NSH's canonical `latest.json` manifest from GitHub Releases
//! (`releases/latest/download/latest.json`) and verify it via [`nsh_updater::Config::check`].
//! When the installation directory is user-writable, updates stage in place via
//! [`nsh_updater::install::Installation::directory`] and [`nsh_updater::install::Installation::stage`]
//! so users can choose **Install & relaunch** or **Install on quit** cleanly. On read-only
//! per-machine Windows installations (such as `%ProgramFiles%\EcclesiaMail`), the updater resolves
//! the matching signed/checksummed `.msi` installer asset with its exact byte size, verifies its
//! SHA-256 digest during download, and launches Windows Installer cleanly for elevation.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use nsh_core::prelude::{SharedString, open_url, spawn};
use nsh_updater::{
    Config as NshUpdaterConfig, Download as NshVerifiedDownload, notes_for, open_notes,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos",
    windows
))]
use nsh_updater::install::{Installation, Staged};

/// Canonical GitHub `owner/repo` slug for EcclesiaMail.
pub const GITHUB_REPO: &str = "EccleSoftLabs/EcclesiaMail";
/// Canonical GitHub repository URL.
pub const GITHUB_REPO_URL: &str = "https://github.com/EccleSoftLabs/EcclesiaMail";
/// Canonical GitHub Releases page URL.
pub const GITHUB_RELEASES_URL: &str = "https://github.com/EccleSoftLabs/EcclesiaMail/releases";
/// Canonical GitHub Issues page URL.
pub const GITHUB_ISSUES_URL: &str = "https://github.com/EccleSoftLabs/EcclesiaMail/issues";
/// Canonical GitHub Discussions page URL.
pub const GITHUB_DISCUSSIONS_URL: &str =
    "https://github.com/EccleSoftLabs/EcclesiaMail/discussions";
/// Canonical Native Shell documentation URL.
pub const NSH_WEBSITE_URL: &str = "https://nsh.dev";
/// Canonical `nsh-ui` component library URL.
pub const NSH_UI_WEBSITE_URL: &str = "https://ui.nsh.dev";
/// Canonical Kubai Icons catalog URL.
pub const KUBAI_ICONS_URL: &str = "https://icons.kubai.design";

/// Current compiled application version from `Cargo.toml`.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Release date (`YYYY-MM-DD`) for the current compiled version.
pub const CURRENT_RELEASE_DATE: &str = "2026-12-31";

/// Opens a verified external HTTPS URL using the platform launcher (`rundll32` on Windows for
/// reliability across elevated/standard shells), falling back to NSH's `open_url`.
pub fn open_browser_url(url: impl Into<String>) {
    let target = url.into();
    if ecclesiamail_platform::open_external_url(&target).is_ok() {
        return;
    }
    spawn(async move {
        let _ = open_url(target).await;
    });
}

const MANIFEST_TIMEOUT: Duration = Duration::from_secs(15);
const HEAD_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const USER_AGENT: &str = concat!("EcclesiaMail/", env!("CARGO_PKG_VERSION"));

struct UpdaterRuntime {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    staged: Mutex<Option<Staged>>,
    install_on_quit: AtomicBool,
    cancel_download: Arc<AtomicBool>,
}

impl UpdaterRuntime {
    fn new() -> Self {
        Self {
            #[cfg(any(
                all(target_os = "linux", not(target_env = "ohos")),
                target_os = "macos",
                windows
            ))]
            staged: Mutex::new(None),
            install_on_quit: AtomicBool::new(false),
            cancel_download: Arc::new(AtomicBool::new(false)),
        }
    }
}

static RUNTIME: OnceLock<UpdaterRuntime> = OnceLock::new();

fn rt() -> &'static UpdaterRuntime {
    RUNTIME.get_or_init(UpdaterRuntime::new)
}

/// Returns `true` strictly when `root` is a dedicated EcclesiaMail installation directory
/// containing only expected EcclesiaMail files/folders (never a shared user folder such as
/// Desktop, Downloads, Documents, Home, or a folder holding unrelated user files).
#[must_use]
pub fn is_safe_in_place_install_dir(root: &Path, exe: &Path) -> bool {
    if root.parent().is_none() || !root.is_dir() {
        return false;
    }

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Some(dir_name) = canon_root.file_name().and_then(|n| n.to_str()) {
        let lower_name = dir_name.to_ascii_lowercase();
        const FORBIDDEN_SHARED_NAMES: &[&str] = &[
            "desktop",
            "downloads",
            "documents",
            "my documents",
            "pictures",
            "music",
            "videos",
            "onedrive",
            "dropbox",
            "tmp",
            "temp",
            "users",
            "home",
            "applications",
            "program files",
            "program files (x86)",
            "windows",
            "system32",
            "bin",
            "local",
            "roaming",
        ];
        if FORBIDDEN_SHARED_NAMES.contains(&lower_name.as_str()) {
            return false;
        }
    }

    // Reject if `root` equals any well-known shared user or system environment folder directly.
    for env_key in [
        "USERPROFILE",
        "HOME",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PUBLIC",
    ] {
        if let Some(val) = std::env::var_os(env_key) {
            let env_path = PathBuf::from(val);
            let canon_env = fs::canonicalize(&env_path).unwrap_or(env_path);
            if canon_env == canon_root {
                return false;
            }
        }
    }

    let exe_name_lower = exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase);

    let Ok(entries) = fs::read_dir(&canon_root) else {
        return false;
    };

    const ALLOWED_FILES: &[&str] = &[
        "ecclesiamail.exe",
        "ecclesiamail",
        "ecclesiamail-cli.exe",
        "ecclesiamail-cli",
        "ecclesiamail.pdb",
        "ecclesiamail.exe.bak",
        "msvcp140.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "webview2loader.dll",
        "d3dcompiler_47.dll",
        "license",
        "license.txt",
        "license.md",
        "readme.md",
        "third_party_notices.md",
        "changelog.md",
        "nsh.json",
        "unins000.exe",
        "unins000.dat",
        "unins000.msg",
    ];
    const ALLOWED_DIRS: &[&str] = &["assets", "locales", "resources", "contents"];

    let mut saw_exe = false;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
            return false;
        };
        let lower = name_str.to_ascii_lowercase();
        if lower.starts_with(".nsh-updater-") {
            continue;
        }
        if exe_name_lower.as_deref() == Some(lower.as_str()) {
            saw_exe = true;
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_dir() {
            if !ALLOWED_DIRS.contains(&lower.as_str()) {
                return false;
            }
        } else if !ALLOWED_FILES.contains(&lower.as_str()) {
            return false;
        }
    }

    saw_exe
}

/// Resolves the running desktop [`Installation`] directory (Windows install folder, macOS `.app`,
/// or Linux install folder) using `nsh-updater`'s directory replacement mode, refusing any shared
/// or mixed user directory so in-place updates can never delete unrelated user files.
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "macos",
    windows
))]
#[must_use]
pub fn current_installation() -> Option<Installation> {
    let exe = std::env::current_exe().ok()?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let parent = exe.parent()?;
    let root = if cfg!(target_os = "macos") {
        parent
            .parent()
            .and_then(Path::parent)
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
            .unwrap_or(parent)
    } else {
        parent
    };
    if !is_safe_in_place_install_dir(root, &exe) {
        return None;
    }
    Installation::directory(root, &exe)
}

/// Returns `true` when the running installation directory is writable for in-place staging.
#[must_use]
pub fn can_install_in_place_dir() -> bool {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    {
        current_installation().is_some_and(|inst| inst.can_install())
    }
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    )))]
    {
        false
    }
}

/// Removes leftover `.nsh-updater-old-*` files left behind by an earlier in-place update on
/// Windows (where the previous executable could not be unlinked while still running).
pub fn cleanup_leftovers_on_startup() {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    if let Some(inst) = current_installation() {
        inst.remove_leftovers();
    }
}

/// Finishes any staged in-place update scheduled with "Install on quit".
pub fn finish_staged_on_quit() {
    if !rt().install_on_quit.swap(false, Ordering::SeqCst) {
        return;
    }
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    {
        let staged = rt().staged.lock().ok().and_then(|mut g| g.take());
        if let Some(staged) = staged {
            nsh_core::restart::remember_program();
            let _ = staged.finish();
        }
    }
}

/// Requests cancellation of any active update download.
pub fn cancel_active_download() {
    rt().cancel_download.store(true, Ordering::SeqCst);
}

/// Returns `true` when an in-place update archive has already been staged and awaits completion.
#[must_use]
pub fn has_staged_update() -> bool {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    {
        rt().staged.lock().ok().is_some_and(|g| g.is_some())
    }
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    )))]
    {
        false
    }
}

/// Drops any pending staged in-place update and clears the install-on-quit flag.
pub fn clear_staged_update() {
    rt().install_on_quit.store(false, Ordering::SeqCst);
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    if let Ok(mut guard) = rt().staged.lock() {
        *guard = None;
    }
}

/// Marks the staged in-place update to swap cleanly when the user quits EcclesiaMail.
///
/// # Errors
/// Returns an error when no staged in-place update is currently held.
pub fn schedule_staged_install_on_quit() -> Result<(), String> {
    if !has_staged_update() {
        return Err("No downloaded update is staged for install on quit.".to_owned());
    }
    rt().install_on_quit.store(true, Ordering::SeqCst);
    Ok(())
}

/// Finalizes the staged in-place update immediately so the caller can invoke `desktop::restart()`.
///
/// # Errors
/// Returns an error if no staged update exists or finalizing the replacement fails.
pub fn apply_staged_install_and_relaunch() -> Result<(), String> {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    {
        let staged = rt()
            .staged
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| "No downloaded update is ready to install.".to_owned())?;
        rt().install_on_quit.store(false, Ordering::SeqCst);
        // Record the installed executable path before swapping entries so `desktop::restart()`
        // always launches the new executable at the canonical path across Windows, macOS, and Linux.
        nsh_core::restart::remember_program();
        match staged.finish() {
            Ok(_) => Ok(()),
            Err(nsh_updater::Error::Io(ref io_err))
                if io_err.kind() == std::io::ErrorKind::ResourceBusy =>
            {
                // `nsh-updater 0.12.0` rolled back cleanly while keeping the staged directory
                // intact; defer final swap to `on_app_quit` as windows close before restart.
                if let Ok(mut guard) = rt().staged.lock() {
                    *guard = Some(staged);
                }
                rt().install_on_quit.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => Err(format!("Could not install update: {e}")),
        }
    }
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    )))]
    {
        Err("In-place updates are not supported on this platform.".to_owned())
    }
}

/// Release update channel chosen by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateChannel {
    /// Stable GitHub Releases (default; skips drafts and prereleases).
    #[default]
    Stable,
    /// Early preview releases including GitHub prereleases.
    Beta,
}

impl UpdateChannel {
    /// All selectable update channels.
    pub const ALL: [Self; 2] = [Self::Stable, Self::Beta];

    /// Stable persisted identifier stored in `settings.toml`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }

    /// Parses a persisted update channel identifier.
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("beta") {
            Self::Beta
        } else {
            Self::Stable
        }
    }

    /// Localization key in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Stable => "updates.channel_stable",
            Self::Beta => "updates.channel_beta",
        }
    }
}

/// Lifecycle phase of the in-app updater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdatePhase {
    /// No check has run in this session yet.
    #[default]
    Idle,
    /// Querying GitHub Releases for a newer version.
    Checking,
    /// Current version is already the newest available release.
    UpToDate,
    /// A newer release was detected and can be downloaded or opened.
    Available,
    /// Downloading and hashing the release archive or installer.
    Downloading,
    /// Verified release asset is staged or saved locally and ready to install.
    Ready,
    /// Verified in-place update is staged and scheduled to swap cleanly on app exit.
    ScheduledOnQuit,
    /// Launching the installer or swapping the packaged NSH bundle.
    Installing,
    /// Network, verification, or installation error occurred.
    Error,
}

/// Snapshot of live updater state projected to the titlebar, Update modal, About, and Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSnapshot {
    /// Active updater phase.
    pub phase: UpdatePhase,
    /// Detected newer version string (for example `"0.2.0"`).
    pub available_version: Option<SharedString>,
    /// Human-readable release date (for example `"Dec 30, 2026"`) when reported by the feed.
    pub release_date: Option<SharedString>,
    /// Release notes body from `latest.json` or GitHub Release notes.
    pub release_notes: Option<SharedString>,
    /// Canonical HTTPS release page URL on GitHub.
    pub release_url: SharedString,
    /// Direct HTTPS download URL for the matched platform archive or installer.
    pub download_url: Option<SharedString>,
    /// Sanitized asset filename (single path segment).
    pub asset_name: Option<SharedString>,
    /// Optional expected lowercase hex SHA-256 checksum for verification.
    pub expected_sha256: Option<String>,
    /// Local path of a verified downloaded installer (when not staged in place).
    pub downloaded_path: Option<PathBuf>,
    /// Bytes received so far during download.
    pub received_bytes: u64,
    /// Total expected bytes when known (resolved before download whenever available).
    pub total_bytes: Option<u64>,
    /// Whether the asset supports direct in-place `nsh-updater` staging in the install folder.
    pub can_install_in_place: bool,
    /// Whether an in-place staged update handle is currently ready for relaunch or install-on-quit.
    pub in_place_staged: bool,
    /// Whether this run can download and launch an in-app install directly (in-place or MSI).
    pub can_install_in_app: bool,
    /// Short label naming the source feed (`"NSH Manifest"` or `"GitHub Releases"`).
    pub source_label: Option<SharedString>,
    /// Human-readable timestamp of the last completed check.
    pub checked_at_label: Option<SharedString>,
    /// Monotonic counter of completed checks (used to pair About manual checks with outcomes).
    pub checks_ended: u64,
    /// User-readable error message when `phase == UpdatePhase::Error`.
    pub error: Option<SharedString>,
}

impl Default for UpdateSnapshot {
    fn default() -> Self {
        Self {
            phase: UpdatePhase::Idle,
            available_version: None,
            release_date: None,
            release_notes: None,
            release_url: SharedString::from(GITHUB_RELEASES_URL),
            download_url: None,
            asset_name: None,
            expected_sha256: None,
            downloaded_path: None,
            received_bytes: 0,
            total_bytes: None,
            can_install_in_place: false,
            in_place_staged: false,
            can_install_in_app: false,
            source_label: None,
            checked_at_label: None,
            checks_ended: 0,
            error: None,
        }
    }
}

impl UpdateSnapshot {
    /// Returns `true` when a newer release is currently offered (available, downloading, ready, or
    /// installing).
    #[must_use]
    pub const fn is_offering(&self) -> bool {
        is_offering_phase(self.phase)
    }

    /// Returns download progress percentage in `0.0..=100.0` when `total_bytes` is known.
    #[must_use]
    pub fn progress_percent(&self) -> Option<f32> {
        let total = self.total_bytes.filter(|&t| t > 0)?;
        let pct = (self.received_bytes as f64 / total as f64) * 100.0;
        Some(pct.clamp(0.0, 100.0) as f32)
    }
}

/// Returns `true` when `phase` represents an offered newer release.
#[must_use]
pub const fn is_offering_phase(phase: UpdatePhase) -> bool {
    matches!(
        phase,
        UpdatePhase::Available
            | UpdatePhase::Downloading
            | UpdatePhase::Ready
            | UpdatePhase::Installing
    )
}

/// Once-per-version update announcement filter.
///
/// Returns `Some(version)` when an available or ready update has not yet been announced in this
/// session and was not explicitly skipped by the user.
#[must_use]
pub fn should_announce_update(
    snap: &UpdateSnapshot,
    announced_version: Option<&str>,
    skipped_version: Option<&str>,
) -> Option<String> {
    if !matches!(snap.phase, UpdatePhase::Available | UpdatePhase::Ready) {
        return None;
    }
    let version = snap.available_version.as_deref()?;
    if version.is_empty()
        || announced_version == Some(version)
        || skipped_version.is_some_and(|s| !s.is_empty() && s == version)
    {
        return None;
    }
    Some(version.to_owned())
}

/// Tracks whether an explicit Check for Updates press on the About page is awaiting its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AboutUpdateCheck {
    /// No check requested from About, or its outcome has already been reported.
    #[default]
    Idle,
    /// Requested when the updater had finished `ended` checks.
    Asked {
        /// Previous `UpdateSnapshot::checks_ended` count when the user clicked Check.
        ended: u64,
    },
}

/// Outcome emitted once an About-initiated update check finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AboutCheckOutcome {
    /// Current version is up to date.
    UpToDate,
    /// A newer release was found.
    Found,
    /// The check failed with an error.
    Failed,
}

/// Advances [`AboutUpdateCheck`] against the latest updater phase and completed check counter.
#[must_use]
pub const fn follow_about_check(
    asked: AboutUpdateCheck,
    phase: UpdatePhase,
    ended: u64,
) -> (AboutUpdateCheck, Option<AboutCheckOutcome>) {
    let AboutUpdateCheck::Asked { ended: before } = asked else {
        return (AboutUpdateCheck::Idle, None);
    };
    match phase {
        UpdatePhase::Available | UpdatePhase::Downloading | UpdatePhase::Ready => {
            (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::Found))
        }
        UpdatePhase::Checking => (asked, None),
        _ if ended <= before => (asked, None),
        UpdatePhase::UpToDate => (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::UpToDate)),
        UpdatePhase::Error => (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::Failed)),
        UpdatePhase::Idle | UpdatePhase::ScheduledOnQuit | UpdatePhase::Installing => {
            (AboutUpdateCheck::Idle, None)
        }
    }
}

/// Structured result of checking GitHub Releases for a newer version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseCheckOutcome {
    /// Running version is already up to date.
    UpToDate {
        /// Feed label that confirmed the check.
        source_label: String,
    },
    /// A strictly newer release is available.
    Available(AvailableRelease),
}

/// Metadata for a detected newer release ready for download or browser handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableRelease {
    /// Newer semver version string (without leading `v`).
    pub version: String,
    /// Human-readable publication date (for example `"Dec 30, 2026"`) when provided by the feed.
    pub release_date: Option<String>,
    /// Release notes body (localized when available in NSH manifest).
    pub notes: Option<String>,
    /// Canonical HTTPS GitHub release URL.
    pub release_url: String,
    /// Direct HTTPS asset URL if a compatible platform archive or installer was matched.
    pub download_url: Option<String>,
    /// Sanitized single-segment asset filename.
    pub asset_name: Option<String>,
    /// Expected lowercase hex SHA-256 checksum when provided by manifest or `.sha256` sidecar.
    pub expected_sha256: Option<String>,
    /// Expected byte length when reported by manifest, GitHub API, or HTTP `HEAD`.
    pub expected_size: Option<u64>,
    /// Whether this release can be staged in place inside the current installation directory.
    pub can_install_in_place: bool,
    /// Whether this platform can download and launch an in-app install for the matched asset.
    pub can_install_in_app: bool,
    /// Short label identifying the feed (`"NSH Manifest"` or `"GitHub Releases"`).
    pub source_label: String,
}

/// Verified payload produced once a background update download completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedUpdate {
    /// Archive was verified and staged next to the running executable via `nsh-updater`.
    StagedInPlace {
        /// Total verified bytes downloaded.
        total_bytes: u64,
    },
    /// Verified platform installer saved on disk (for example Windows MSI on read-only installs).
    InstallerFile {
        /// Local verified file path.
        path: PathBuf,
        /// Total verified bytes downloaded.
        total_bytes: u64,
    },
}

/// Failure or cancellation outcome for an active update download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadFailure {
    /// The user cancelled the download in progress.
    Cancelled,
    /// Download, integrity verification, or staging failed.
    Failed(String),
}

/// Action to execute after installing a downloaded standalone installer asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Packaged NSH archive was installed in place; call `desktop::restart()`.
    RestartApp,
    /// Platform installer (Windows MSI) was launched; call `desktop::quit()`.
    QuitForInstaller,
    /// In-app replacement unavailable; open this verified HTTPS URL in the browser.
    OpenReleaseUrl(String),
}

/// Builds EcclesiaMail's canonical [`NshUpdaterConfig`] bound to `EccleSoftLabs/EcclesiaMail`.
#[must_use]
pub fn nsh_updater_config(current_version: &str) -> NshUpdaterConfig {
    let mut cfg = NshUpdaterConfig::default();
    cfg.id = crate::APP_ID.to_owned();
    cfg.version = current_version.to_owned();
    cfg.name = Some("EcclesiaMail".to_owned());
    cfg.github = Some(GITHUB_REPO.to_owned());
    cfg
}

/// Checks GitHub Releases for a newer version of EcclesiaMail (blocking; invoke on a worker thread).
///
/// Tries NSH's canonical `latest.json` manifest first on the Stable channel, verifying it with
/// [`nsh_updater::Config::check`], and falls back cleanly to the GitHub Releases API when no
/// `latest.json` asset exists yet or when the Beta channel is active. Resolves the exact download
/// file size via manifest metadata, GitHub asset metadata, or a best-effort HTTP `HEAD` probe so
/// users always see the update size before downloading.
///
/// # Errors
/// Returns a user-readable error string if the network request fails or returns an invalid
/// response.
pub fn check_for_release(
    channel: UpdateChannel,
    locale: &str,
) -> Result<ReleaseCheckOutcome, String> {
    let agent = build_http_agent(MANIFEST_TIMEOUT);
    let platform_key = nsh_updater::platform();
    let dir_writable = can_install_in_place_dir();

    if channel == UpdateChannel::Stable {
        let cfg = nsh_updater_config(CURRENT_VERSION);
        let manifest_url = cfg.manifest_url();
        match fetch_bytes_optional(&agent, &manifest_url) {
            Ok(Some(bytes)) => {
                let sig_bytes = match cfg.signature_url() {
                    Some(sig_url) => fetch_bytes_optional(&agent, &sig_url)?,
                    None => None,
                };
                let outcome = evaluate_nsh_manifest_with_caps(
                    &cfg,
                    &bytes,
                    sig_bytes.as_deref(),
                    &platform_key,
                    locale,
                    dir_writable,
                    |url| fetch_bytes_optional(&agent, url).ok().flatten(),
                )?;
                return Ok(enrich_release_outcome(
                    &agent,
                    outcome,
                    &platform_key,
                    dir_writable,
                ));
            }
            Ok(None) => {
                // `latest.json` is not published on the latest release yet; fall back cleanly.
            }
            Err(manifest_err) => {
                if let Ok(fallback) =
                    check_github_releases_api(&agent, channel, &platform_key, dir_writable)
                {
                    return Ok(enrich_release_outcome(
                        &agent,
                        fallback,
                        &platform_key,
                        dir_writable,
                    ));
                }
                return Err(manifest_err);
            }
        }
    }

    let outcome = check_github_releases_api(&agent, channel, &platform_key, dir_writable)?;
    Ok(enrich_release_outcome(
        &agent,
        outcome,
        &platform_key,
        dir_writable,
    ))
}

fn check_github_releases_api(
    agent: &ureq::Agent,
    channel: UpdateChannel,
    platform_key: &str,
    dir_writable: bool,
) -> Result<ReleaseCheckOutcome, String> {
    let api_url = match channel {
        UpdateChannel::Stable => {
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest")
        }
        UpdateChannel::Beta => {
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=10")
        }
    };

    let Some(body) = fetch_bytes_optional(agent, &api_url)? else {
        return Ok(ReleaseCheckOutcome::UpToDate {
            source_label: "GitHub Releases".to_owned(),
        });
    };

    match channel {
        UpdateChannel::Stable => {
            let release: GitHubRelease = serde_json::from_slice(&body)
                .map_err(|e| format!("Could not read release information: {e}"))?;
            evaluate_github_releases(
                &[release],
                CURRENT_VERSION,
                channel,
                platform_key,
                dir_writable,
                |url| fetch_bytes_optional(agent, url).ok().flatten(),
            )
        }
        UpdateChannel::Beta => {
            let releases: Vec<GitHubRelease> = serde_json::from_slice(&body)
                .map_err(|e| format!("Could not read releases list: {e}"))?;
            evaluate_github_releases(
                &releases,
                CURRENT_VERSION,
                channel,
                platform_key,
                dir_writable,
                |url| fetch_bytes_optional(agent, url).ok().flatten(),
            )
        }
    }
}

/// Ensures exact file size is populated and, on read-only Windows per-machine installs where an
/// in-place `.zip` cannot write into `%ProgramFiles%`, resolves the matching `.msi` installer
/// asset (with its exact byte size and `.sha256` sidecar) from that same GitHub Release tag.
fn enrich_release_outcome(
    agent: &ureq::Agent,
    outcome: ReleaseCheckOutcome,
    platform_key: &str,
    dir_writable: bool,
) -> ReleaseCheckOutcome {
    let ReleaseCheckOutcome::Available(mut rel) = outcome else {
        return outcome;
    };

    #[cfg(target_os = "windows")]
    if !dir_writable
        && rel
            .asset_name
            .as_deref()
            .is_some_and(|n| !has_ext_ci(n, "msi"))
        && let Some((msi_url, msi_name, msi_size, msi_sha, msi_date)) =
            lookup_windows_msi_for_tag(agent, &rel.version, platform_key)
    {
        rel.download_url = Some(msi_url);
        rel.asset_name = Some(msi_name);
        rel.expected_size = msi_size.or(rel.expected_size);
        rel.expected_sha256 = msi_sha;
        if rel.release_date.is_none() {
            rel.release_date = msi_date;
        }
        rel.can_install_in_place = false;
        rel.can_install_in_app = true;
    }

    #[cfg(not(target_os = "windows"))]
    let _ = (platform_key, dir_writable);

    if rel.expected_size.is_none()
        && let Some(ref url) = rel.download_url
    {
        let head_agent = build_http_agent(HEAD_PROBE_TIMEOUT);
        rel.expected_size = probe_content_length(&head_agent, url);
    }

    ReleaseCheckOutcome::Available(rel)
}

#[cfg(target_os = "windows")]
type WindowsMsiLookup = (String, String, Option<u64>, Option<String>, Option<String>);

#[cfg(target_os = "windows")]
fn lookup_windows_msi_for_tag(
    agent: &ureq::Agent,
    version: &str,
    platform_key: &str,
) -> Option<WindowsMsiLookup> {
    let clean = version.trim().trim_start_matches(['v', 'V']);
    let tag_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/tags/v{clean}");
    let body = fetch_bytes_optional(agent, &tag_url).ok().flatten()?;
    let release: GitHubRelease = serde_json::from_slice(&body).ok()?;
    let asset = select_platform_asset(&release.assets, platform_key, false)?;
    if !has_ext_ci(&asset.name, "msi") || !is_allowed_https_url(&asset.browser_download_url) {
        return None;
    }
    let safe_name = sanitize_filename(&asset.name)?;
    let sha = find_sha256_sidecar(&release.assets, &asset.name)
        .and_then(|sidecar| {
            fetch_bytes_optional(agent, &sidecar.browser_download_url)
                .ok()
                .flatten()
        })
        .and_then(|bytes| parse_sha256_sidecar(&bytes, &asset.name));
    let published = release
        .published_at
        .as_deref()
        .and_then(format_release_date);
    Some((
        asset.browser_download_url.clone(),
        safe_name,
        (asset.size > 0).then_some(asset.size),
        sha,
        published,
    ))
}

/// Evaluates an NSH `latest.json` manifest using [`nsh_updater::Config::check`].
#[cfg(test)]
pub(crate) fn evaluate_nsh_manifest(
    cfg: &NshUpdaterConfig,
    manifest_bytes: &[u8],
    platform_key: &str,
    locale: &str,
    fetch_sidecar: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<ReleaseCheckOutcome, String> {
    evaluate_nsh_manifest_with_caps(
        cfg,
        manifest_bytes,
        None,
        platform_key,
        locale,
        true,
        fetch_sidecar,
    )
}

fn evaluate_nsh_manifest_with_caps(
    cfg: &NshUpdaterConfig,
    manifest_bytes: &[u8],
    signature_bytes: Option<&[u8]>,
    platform_key: &str,
    locale: &str,
    dir_writable: bool,
    fetch_sidecar: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<ReleaseCheckOutcome, String> {
    let available = cfg
        .check(manifest_bytes, signature_bytes, platform_key)
        .map_err(|e| format!("Update verification failed: {e}"))?;
    let Some(avail) = available else {
        return Ok(ReleaseCheckOutcome::UpToDate {
            source_label: "NSH Manifest".to_owned(),
        });
    };

    let notes = notes_for(&avail.localized_notes, locale)
        .and_then(|file| {
            let bytes = fetch_sidecar(&file.url)?;
            open_notes(file, bytes).ok()
        })
        .or(avail.notes);

    let asset_name = extract_safe_filename(&avail.url);
    let expected_sha256 = avail.sha256.map(|h| h.to_ascii_lowercase());
    let is_archive = asset_name.as_deref().is_some_and(asset_is_in_place_archive);
    let can_install_in_place = dir_writable && is_archive && expected_sha256.is_some();
    let can_install_in_app = can_install_in_place
        || asset_name
            .as_deref()
            .is_some_and(asset_supports_installer_launch);
    let release_url = format!("{GITHUB_RELEASES_URL}/tag/v{}", avail.version);

    let release_date = extract_manifest_release_date(manifest_bytes);

    Ok(ReleaseCheckOutcome::Available(AvailableRelease {
        version: avail.version,
        release_date,
        notes,
        release_url,
        download_url: Some(avail.url),
        asset_name,
        expected_sha256,
        expected_size: avail.size,
        can_install_in_place,
        can_install_in_app,
        source_label: "NSH Manifest".to_owned(),
    }))
}

fn extract_manifest_release_date(manifest_bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(manifest_bytes).ok()?;
    for key in ["pub_date", "published_at", "releasedAt", "release_date"] {
        if let Some(raw) = value.get(key).and_then(serde_json::Value::as_str)
            && let Some(formatted) = format_release_date(raw)
        {
            return Some(formatted);
        }
    }
    None
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn evaluate_github_releases(
    releases: &[GitHubRelease],
    current_version: &str,
    channel: UpdateChannel,
    platform_key: &str,
    dir_writable: bool,
    fetch_sidecar: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<ReleaseCheckOutcome, String> {
    let mut best: Option<(&GitHubRelease, String)> = None;
    for rel in releases {
        if rel.draft {
            continue;
        }
        if channel == UpdateChannel::Stable && rel.prerelease {
            continue;
        }
        let Some(ver) = extract_semver_from_tag(&rel.tag_name) else {
            continue;
        };
        if !is_newer_version(current_version, &ver) {
            continue;
        }
        let is_better = best
            .as_ref()
            .is_none_or(|(_, best_ver)| is_newer_version(best_ver, &ver));
        if is_better {
            best = Some((rel, ver));
        }
    }

    let Some((rel, version)) = best else {
        return Ok(ReleaseCheckOutcome::UpToDate {
            source_label: "GitHub Releases".to_owned(),
        });
    };

    let release_url = if is_allowed_https_url(&rel.html_url) {
        rel.html_url.clone()
    } else {
        GITHUB_RELEASES_URL.to_owned()
    };

    let matched = select_platform_asset(&rel.assets, platform_key, dir_writable);
    let (
        download_url,
        asset_name,
        expected_size,
        expected_sha256,
        can_install_in_place,
        can_install_in_app,
    ) = if let Some(asset) = matched {
        if is_allowed_https_url(&asset.browser_download_url) {
            let sha = find_sha256_sidecar(&rel.assets, &asset.name)
                .and_then(|sidecar| fetch_sidecar(&sidecar.browser_download_url))
                .and_then(|bytes| parse_sha256_sidecar(&bytes, &asset.name));
            let safe_name = sanitize_filename(&asset.name);
            let in_place = dir_writable
                && sha.is_some()
                && safe_name.as_deref().is_some_and(asset_is_in_place_archive);
            let in_app = in_place
                || safe_name
                    .as_deref()
                    .is_some_and(asset_supports_installer_launch);
            (
                Some(asset.browser_download_url.clone()),
                safe_name,
                (asset.size > 0).then_some(asset.size),
                sha,
                in_place,
                in_app,
            )
        } else {
            (None, None, None, None, false, false)
        }
    } else {
        (None, None, None, None, false, false)
    };

    Ok(ReleaseCheckOutcome::Available(AvailableRelease {
        version,
        release_date: rel.published_at.as_deref().and_then(format_release_date),
        notes: rel.body.clone().filter(|b| !b.trim().is_empty()),
        release_url,
        download_url,
        asset_name,
        expected_sha256,
        expected_size,
        can_install_in_place,
        can_install_in_app,
        source_label: "GitHub Releases".to_owned(),
    }))
}

/// Downloads, SHA-256 verifies, and (when eligible) stages an update archive in place via
/// `nsh-updater`, supporting live byte progress and instant cancellation.
///
/// # Errors
/// Returns [`DownloadFailure::Cancelled`] when cancelled by the user or
/// [`DownloadFailure::Failed`] if the URL is invalid, network I/O fails, SHA-256 verification
/// fails, or staging cannot prepare the replacement.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit updater request parameters"
)]
pub fn download_and_prepare_update(
    support_dir: &Path,
    url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    stage_in_place: bool,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<PreparedUpdate, DownloadFailure> {
    rt().cancel_download.store(false, Ordering::SeqCst);
    let cancel = Arc::clone(&rt().cancel_download);

    let (final_path, verified_bytes) = download_release_asset_cancellable(
        support_dir,
        url,
        asset_name,
        expected_sha256,
        expected_size,
        &cancel,
        &mut on_progress,
    )?;

    if stage_in_place {
        #[cfg(any(
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "macos",
            windows
        ))]
        {
            if expected_sha256.is_none() {
                let _ = fs::remove_file(&final_path);
                return Err(DownloadFailure::Failed(
                    "This release does not carry an archive digest for in-place updates; download from GitHub Releases instead.".to_owned(),
                ));
            }
            let Some(inst) = current_installation() else {
                let _ = fs::remove_file(&final_path);
                return Err(DownloadFailure::Failed(
                    "Could not locate the installed application directory.".to_owned(),
                ));
            };
            if !inst.can_install() {
                let _ = fs::remove_file(&final_path);
                return Err(DownloadFailure::Failed(
                    "The installation folder is read-only. Download the installer from GitHub Releases to update.".to_owned(),
                ));
            }
            let staged = inst.stage(&final_path).map_err(|e| {
                let _ = fs::remove_file(&final_path);
                DownloadFailure::Failed(format!("Could not stage update package: {e}"))
            })?;
            let _ = fs::remove_file(&final_path);
            if let Ok(mut guard) = rt().staged.lock() {
                *guard = Some(staged);
            }
            rt().install_on_quit.store(false, Ordering::SeqCst);
            return Ok(PreparedUpdate::StagedInPlace {
                total_bytes: verified_bytes,
            });
        }
    }

    Ok(PreparedUpdate::InstallerFile {
        path: final_path,
        total_bytes: verified_bytes,
    })
}

/// Downloads a verified release asset into `<support_dir>/updates/` while streaming progress
/// notifications and verifying size and SHA-256 (using [`nsh_updater::Download`] whenever a
/// manifest/sidecar checksum is available).
///
/// # Errors
/// Returns an error if the URL is not HTTPS, the filename is invalid, the download fails, or the
/// verified SHA-256 or byte size does not match.
pub fn download_release_asset(
    support_dir: &Path,
    url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    mut on_progress: impl FnMut(u64, Option<u64>),
) -> Result<PathBuf, String> {
    let never_cancel = AtomicBool::new(false);
    download_release_asset_cancellable(
        support_dir,
        url,
        asset_name,
        expected_sha256,
        expected_size,
        &never_cancel,
        &mut on_progress,
    )
    .map(|(path, _)| path)
    .map_err(|e| match e {
        DownloadFailure::Cancelled => "Download cancelled.".to_owned(),
        DownloadFailure::Failed(msg) => msg,
    })
}

fn download_release_asset_cancellable(
    support_dir: &Path,
    url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u64, Option<u64>),
) -> Result<(PathBuf, u64), DownloadFailure> {
    if !is_allowed_https_url(url) {
        return Err(DownloadFailure::Failed(
            "Update download refused: URL must use HTTPS.".to_owned(),
        ));
    }
    let safe_name = sanitize_filename(asset_name)
        .ok_or_else(|| DownloadFailure::Failed("Invalid update asset filename.".to_owned()))?;
    let updates_dir = support_dir.join("updates");
    fs::create_dir_all(&updates_dir)
        .map_err(|e| DownloadFailure::Failed(format!("Could not create updates directory: {e}")))?;

    let final_path = updates_dir.join(&safe_name);
    let part_path = updates_dir.join(format!("{safe_name}.part"));
    let _ = fs::remove_file(&part_path);

    let agent = build_http_agent(DOWNLOAD_TIMEOUT);
    let response = agent
        .get(url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| DownloadFailure::Failed(friendly_http_error(url, &e)))?;

    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(DownloadFailure::Failed(friendly_status_error(url, status)));
    }

    let content_len = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .or(expected_size);

    let mut reader = response.into_body().into_reader();
    let result = stream_and_verify_reader(
        &mut reader,
        &part_path,
        &final_path,
        expected_sha256,
        expected_size,
        content_len,
        cancel,
        on_progress,
    );
    if result.is_err() {
        let _ = fs::remove_file(&part_path);
    }
    result
}

#[allow(clippy::too_many_arguments, reason = "internal streaming verifier")]
fn stream_and_verify_reader(
    reader: &mut impl Read,
    part_path: &Path,
    final_path: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    reported_total: Option<u64>,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u64, Option<u64>),
) -> Result<(PathBuf, u64), DownloadFailure> {
    let mut file = File::create(part_path)
        .map_err(|e| DownloadFailure::Failed(format!("Could not create update file: {e}")))?;
    let mut verifier = expected_sha256.map(|hash| NshVerifiedDownload::new(hash, expected_size));
    let mut fallback_hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut buf = [0u8; 64 * 1024];

    loop {
        if cancel.load(Ordering::SeqCst) {
            drop(file);
            let _ = fs::remove_file(part_path);
            return Err(DownloadFailure::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|e| {
            DownloadFailure::Failed(format!("Interrupted while downloading update: {e}"))
        })?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        file.write_all(chunk)
            .map_err(|e| DownloadFailure::Failed(format!("Could not write update data: {e}")))?;
        if let Some(v) = verifier.as_mut() {
            v.update(chunk).map_err(|e| {
                DownloadFailure::Failed(format!("Download integrity check failed: {e}"))
            })?;
        } else {
            fallback_hasher.update(chunk);
        }
        received += n as u64;
        on_progress(received, reported_total);
    }
    file.sync_all()
        .map_err(|e| DownloadFailure::Failed(format!("Could not flush update file: {e}")))?;
    drop(file);

    if let Some(v) = verifier {
        v.finish().map_err(|e| {
            DownloadFailure::Failed(format!("Update archive SHA-256 mismatch: {e}"))
        })?;
    } else if let Some(size) = expected_size
        && received != size
    {
        return Err(DownloadFailure::Failed(format!(
            "Downloaded file size mismatch ({received} bytes, expected {size})."
        )));
    } else {
        let _digest = hex::encode(fallback_hasher.finalize());
    }

    if final_path.exists() {
        let _ = fs::remove_file(final_path);
    }
    fs::rename(part_path, final_path).map_err(|e| {
        DownloadFailure::Failed(format!("Could not finalize downloaded update: {e}"))
    })?;
    Ok((final_path.to_path_buf(), received))
}

/// Installs a verified downloaded standalone update asset (packaged NSH archive via
/// [`current_installation`], Windows MSI via `msiexec.exe /i`, or browser handoff when in-app
/// replacement is unsupported).
///
/// # Errors
/// Returns an error if the downloaded file is missing, fails final checksum verification, or
/// cannot be staged or launched.
pub fn install_downloaded_update(
    downloaded_path: &Path,
    expected_sha256: Option<&str>,
    release_url: &str,
) -> Result<InstallOutcome, String> {
    if !downloaded_path.is_file() {
        return Err("Downloaded update file is no longer available. Download it again.".to_owned());
    }
    if let Some(expected) = expected_sha256 {
        verify_file_sha256(downloaded_path, expected)?;
    }

    let file_name = downloaded_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    // 1. Packaged NSH archive (.zip / .tar.gz): install natively through `Installation::directory`.
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    if asset_is_in_place_archive(&file_name)
        && let Some(inst) = current_installation()
        && inst.can_install()
    {
        nsh_core::restart::remember_program();
        let staged = inst.stage(downloaded_path).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(downloaded_path);
        staged.finish().map_err(|e| e.to_string())?;
        return Ok(InstallOutcome::RestartApp);
    }

    // 2. Windows MSI installer: launch msiexec cleanly so Windows upgrades in place (with UAC).
    #[cfg(target_os = "windows")]
    if has_ext_ci(&file_name, "msi") {
        std::process::Command::new("msiexec.exe")
            .arg("/i")
            .arg(downloaded_path)
            .arg("/passive")
            .spawn()
            .map_err(|e| format!("Could not launch Windows Installer: {e}"))?;
        return Ok(InstallOutcome::QuitForInstaller);
    }

    Ok(InstallOutcome::OpenReleaseUrl(release_url.to_owned()))
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("Could not open downloaded file: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Could not read downloaded file: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err("Downloaded update failed SHA-256 integrity verification.".to_owned());
    }
    Ok(())
}

fn build_http_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(12)))
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build()
        .into()
}

fn friendly_http_error(url: &str, err: &ureq::Error) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if raw.contains("404") {
        friendly_status_error(url, 404)
    } else if raw.contains("403") || raw.contains("401") {
        friendly_status_error(url, 403)
    } else if lower.contains("dns") || lower.contains("connect") || lower.contains("timeout") {
        "Could not reach GitHub. Check your internet connection and try again.".to_owned()
    } else {
        format!("Update request failed: {raw}")
    }
}

fn friendly_status_error(url: &str, status: u16) -> String {
    if status == 404 {
        if url.ends_with("latest.json") {
            "No published update manifest was found yet on GitHub Releases.".to_owned()
        } else {
            "The update file could not be found on GitHub Releases (HTTP 404).".to_owned()
        }
    } else if status == 401 || status == 403 {
        "GitHub denied access to the release feed (HTTP 403).".to_owned()
    } else {
        format!("Update server returned HTTP {status}.")
    }
}

fn fetch_bytes_optional(agent: &ureq::Agent, url: &str) -> Result<Option<Vec<u8>>, String> {
    if !is_allowed_https_url(url) {
        return Err("Refused non-HTTPS update feed URL.".to_owned());
    }
    let mut resp = agent
        .get(url)
        .header("User-Agent", USER_AGENT)
        .header("Accept", "application/vnd.github+json, application/json")
        .call()
        .map_err(|e| friendly_http_error(url, &e))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(friendly_status_error(url, status));
    }
    let mut bytes = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(4 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read update response: {e}"))?;
    Ok(Some(bytes))
}

/// Best-effort HTTP `HEAD` probe to discover exact download byte length when a manifest omits
/// `size`. Never fails the update check.
fn probe_content_length(agent: &ureq::Agent, url: &str) -> Option<u64> {
    if !is_allowed_https_url(url) {
        return None;
    }
    let resp = agent
        .head(url)
        .header("User-Agent", USER_AGENT)
        .call()
        .ok()?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return None;
    }
    resp.headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
}

fn is_allowed_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        return !trimmed.contains('@');
    }
    trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost")
}

fn has_ext_ci(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

fn has_double_ext_ci(name: &str, first: &str, second: &str) -> bool {
    if !has_ext_ci(name, second) {
        return false;
    }
    Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| has_ext_ci(stem, first))
}

fn matches_asset_kind(name: &str, kind: &str) -> bool {
    match kind {
        "tar.gz" => has_double_ext_ci(name, "tar", "gz"),
        other => has_ext_ci(name, other),
    }
}

fn asset_is_in_place_archive(asset_name: &str) -> bool {
    has_ext_ci(asset_name, "zip") || has_double_ext_ci(asset_name, "tar", "gz")
}

fn asset_supports_installer_launch(asset_name: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        has_ext_ci(asset_name, "msi")
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = asset_name;
        false
    }
}

fn sanitize_filename(raw: &str) -> Option<String> {
    let name = raw.rsplit(['/', '\\']).next()?.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    Some(name.to_owned())
}

fn extract_safe_filename(url: &str) -> Option<String> {
    let without_query = url.split(['?', '#']).next()?;
    sanitize_filename(without_query)
}

fn select_platform_asset<'a>(
    assets: &'a [GitHubAsset],
    platform_key: &str,
    prefer_in_place_archive: bool,
) -> Option<&'a GitHubAsset> {
    let (os_key, arch_key) = platform_key.split_once('-').unwrap_or((platform_key, ""));
    let arch_aliases: &[&str] = match arch_key {
        "x86_64" => &["x64", "x86_64", "amd64"],
        "aarch64" => &["arm64", "aarch64"],
        other => &[other],
    };
    let preferred_exts: &[&str] = match (os_key, prefer_in_place_archive) {
        ("windows", true) => &["zip", "msi"],
        ("windows", false) => &["msi", "zip"],
        ("macos", _) => &["tar.gz", "dmg", "zip"],
        _ => &["tar.gz", "appimage", "deb"],
    };

    for ext in preferred_exts {
        if let Some(found) = assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            matches_asset_kind(&a.name, ext)
                && !has_ext_ci(&a.name, "sha256")
                && (arch_aliases.is_empty()
                    || arch_aliases.iter().any(|alias| lower.contains(alias)))
        }) {
            return Some(found);
        }
    }
    for ext in preferred_exts {
        if let Some(found) = assets
            .iter()
            .find(|a| matches_asset_kind(&a.name, ext) && !has_ext_ci(&a.name, "sha256"))
        {
            return Some(found);
        }
    }
    None
}

fn find_sha256_sidecar<'a>(assets: &'a [GitHubAsset], asset_name: &str) -> Option<&'a GitHubAsset> {
    let exact = format!("{asset_name}.sha256");
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&exact))
        .or_else(|| {
            assets.iter().find(|a| {
                a.name.eq_ignore_ascii_case("SHA256SUMS.txt")
                    || a.name.eq_ignore_ascii_case("SHA256SUMS")
            })
        })
}

fn parse_sha256_sidecar(bytes: &[u8], asset_name: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let target = asset_name.trim().to_ascii_lowercase();
    let mut first_valid: Option<String> = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let lower_hash = hash.to_ascii_lowercase();
        if first_valid.is_none() {
            first_valid = Some(lower_hash.clone());
        }
        if let Some(file_col) = parts.next() {
            let cleaned = file_col
                .trim_start_matches('*')
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(file_col)
                .to_ascii_lowercase();
            if cleaned == target {
                return Some(lower_hash);
            }
        }
    }
    first_valid
}

/// Extracts a normalized semver string from GitHub release tags such as `"v0.2.0"`,
/// `"0.2.0-beta.1"`, or `"v26-12-29.4-v0.2.0"`.
#[must_use]
pub fn extract_semver_from_tag(tag: &str) -> Option<String> {
    let trimmed = tag.trim();
    if let Some((_, tail)) = trimmed.rsplit_once("-v")
        && parse_semver_tuple(tail).is_some()
    {
        return Some(tail.to_owned());
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    parse_semver_tuple(stripped).map(|_| stripped.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parse_semver_tuple(raw: &str) -> Option<ParsedSemver> {
    let without_build = raw.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p.to_owned())),
        Some(_) => return None,
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` strictly when `candidate` is a newer semver version than `current`.
#[must_use]
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (parse_semver_tuple(current), parse_semver_tuple(candidate))
    else {
        return false;
    };
    match (cand.major, cand.minor, cand.patch).cmp(&(cur.major, cur.minor, cur.patch)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&cur.pre, &cand.pre) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) => b > a,
            (None, None) => false,
        },
    }
}

/// Formats an ISO-8601 release date or timestamp (`"2026-12-30"` or `"2026-12-30T12:00:00Z"`)
/// into a concise display date (`"Dec 30, 2026"`).
#[must_use]
pub fn format_release_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let date_part = trimmed.split(['T', ' ']).next()?;
    let mut parts = date_part.split('-');
    let year: u32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=31).contains(&day) || year < 2000 {
        return None;
    }
    let month_name = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => return None,
    };
    Some(format!("{month_name} {day}, {year}"))
}

/// Formats byte sizes concisely for the update dialog, About, and Settings (`15.3 MB`, `512 KB`).
#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MB {
        format!("{:.0} KB", bytes as f64 / KB)
    } else if (bytes as f64) < GB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else {
        format!("{:.2} GB", bytes as f64 / GB)
    }
}

/// Returns the formatted build/platform summary shown on the About page and in Diagnostics.
#[must_use]
pub fn build_platform_label() -> String {
    format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn semver_comparison_enforces_strict_anti_downgrade() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.2.0-beta.1", "0.2.0"));
        assert!(is_newer_version("0.2.0-beta.1", "0.2.0-beta.2"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-beta.1"));
        assert_eq!(extract_semver_from_tag("v0.2.0").as_deref(), Some("0.2.0"));
        assert_eq!(
            extract_semver_from_tag("v26-12-29.4-v0.2.1").as_deref(),
            Some("0.2.1")
        );
    }

    #[test]
    fn nsh_manifest_check_detects_portable_zip_size_and_in_place_capability() {
        let cfg = nsh_updater_config("0.1.0");
        let newer = serde_json::json!({
            "id": "com.ecclesiamail.app",
            "version": "0.2.0",
            "pub_date": "2026-12-30T15:00:00Z",
            "notes": "In-place staging and visible download size.",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/EcclesiaMail-v0.2.0-win-x64.zip",
                    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "size": 16_043_212
                }
            }
        });
        let bytes = serde_json::to_vec(&newer).expect("serialize manifest");
        let outcome = evaluate_nsh_manifest(&cfg, &bytes, "windows-x86_64", "en", |_| None)
            .expect("valid manifest");
        match outcome {
            ReleaseCheckOutcome::Available(rel) => {
                assert_eq!(rel.version, "0.2.0");
                assert_eq!(rel.release_date.as_deref(), Some("Dec 30, 2026"));
                assert_eq!(
                    rel.asset_name.as_deref(),
                    Some("EcclesiaMail-v0.2.0-win-x64.zip")
                );
                assert_eq!(rel.expected_size, Some(16_043_212));
                assert!(rel.can_install_in_place);
                assert!(rel.can_install_in_app);
                assert_eq!(rel.source_label, "NSH Manifest");
            }
            other => panic!("expected Available release, got {other:?}"),
        }

        let same_cfg = nsh_updater_config("0.2.0");
        let same = evaluate_nsh_manifest(&same_cfg, &bytes, "windows-x86_64", "en", |_| None)
            .expect("same version is up to date");
        assert!(matches!(same, ReleaseCheckOutcome::UpToDate { .. }));
    }

    #[test]
    fn github_releases_fallback_prefers_zip_when_writable_and_msi_when_readonly() {
        let releases = vec![GitHubRelease {
            tag_name: "v0.2.0".to_owned(),
            published_at: Some("2026-12-30T15:30:00Z".to_owned()),
            body: Some("Stable release".to_owned()),
            html_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/tag/v0.2.0"
                .to_owned(),
            draft: false,
            prerelease: false,
            assets: vec![
                GitHubAsset {
                    name: "EcclesiaMail-v26-12-30.1-v0.2.0-win-x64.msi".to_owned(),
                    browser_download_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/EcclesiaMail-v26-12-30.1-v0.2.0-win-x64.msi".to_owned(),
                    size: 16_100_000,
                },
                GitHubAsset {
                    name: "EcclesiaMail-v0.2.0-win-x64.zip".to_owned(),
                    browser_download_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/EcclesiaMail-v0.2.0-win-x64.zip".to_owned(),
                    size: 15_400_000,
                },
                GitHubAsset {
                    name: "SHA256SUMS.txt".to_owned(),
                    browser_download_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/SHA256SUMS.txt".to_owned(),
                    size: 200,
                },
            ],
        }];

        let sums = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  EcclesiaMail-v26-12-30.1-v0.2.0-win-x64.msi\n\
                     bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  EcclesiaMail-v0.2.0-win-x64.zip\n";

        let writable = evaluate_github_releases(
            &releases,
            "0.1.0",
            UpdateChannel::Stable,
            "windows-x86_64",
            true,
            |_| Some(sums.to_vec()),
        )
        .expect("writable check");
        match writable {
            ReleaseCheckOutcome::Available(rel) => {
                assert_eq!(
                    rel.asset_name.as_deref(),
                    Some("EcclesiaMail-v0.2.0-win-x64.zip")
                );
                assert_eq!(rel.expected_size, Some(15_400_000));
                assert_eq!(
                    rel.expected_sha256.as_deref(),
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                );
                assert_eq!(rel.release_date.as_deref(), Some("Dec 30, 2026"));
                assert!(rel.can_install_in_place);
                assert!(rel.can_install_in_app);
            }
            other => panic!("expected writable zip, got {other:?}"),
        }

        let readonly = evaluate_github_releases(
            &releases,
            "0.1.0",
            UpdateChannel::Stable,
            "windows-x86_64",
            false,
            |_| Some(sums.to_vec()),
        )
        .expect("readonly check");
        match readonly {
            ReleaseCheckOutcome::Available(rel) => {
                assert_eq!(
                    rel.asset_name.as_deref(),
                    Some("EcclesiaMail-v26-12-30.1-v0.2.0-win-x64.msi")
                );
                assert_eq!(rel.expected_size, Some(16_100_000));
                assert_eq!(
                    rel.expected_sha256.as_deref(),
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                );
                assert!(!rel.can_install_in_place);
            }
            other => panic!("expected readonly msi, got {other:?}"),
        }
    }

    #[test]
    fn streaming_download_verifies_sha256_supports_cancel_and_rejects_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let payload = b"ecclesiamail-verified-release-payload";
        let expected_hash = hex::encode(Sha256::digest(payload));
        let part = dir.path().join("release.zip.part");
        let final_path = dir.path().join("release.zip");
        let mut cursor = Cursor::new(payload.as_slice());
        let mut seen_bytes = 0u64;
        let cancel = AtomicBool::new(false);

        let (ok_path, total) = stream_and_verify_reader(
            &mut cursor,
            &part,
            &final_path,
            Some(&expected_hash),
            Some(payload.len() as u64),
            Some(payload.len() as u64),
            &cancel,
            &mut |received, _| seen_bytes = received,
        )
        .expect("matching sha256 passes");
        assert_eq!(ok_path, final_path);
        assert_eq!(total, payload.len() as u64);
        assert_eq!(seen_bytes, payload.len() as u64);

        // Pre-cancelled download exits cleanly without erroring or leaving partial files.
        let cancel_flag = AtomicBool::new(true);
        let c_part = dir.path().join("cancel.zip.part");
        let c_final = dir.path().join("cancel.zip");
        let mut c_cursor = Cursor::new(payload.as_slice());
        let cancelled = stream_and_verify_reader(
            &mut c_cursor,
            &c_part,
            &c_final,
            Some(&expected_hash),
            Some(payload.len() as u64),
            Some(payload.len() as u64),
            &cancel_flag,
            &mut |_, _| {},
        );
        assert_eq!(cancelled, Err(DownloadFailure::Cancelled));
        assert!(!c_part.exists());
        assert!(!c_final.exists());

        // Tampered stream fails integrity check and removes temp files.
        let bad_part = dir.path().join("bad.zip.part");
        let bad_final = dir.path().join("bad.zip");
        let mut bad_cursor = Cursor::new(b"tampered-bytes".as_slice());
        let err = stream_and_verify_reader(
            &mut bad_cursor,
            &bad_part,
            &bad_final,
            Some(&expected_hash),
            Some(payload.len() as u64),
            Some(payload.len() as u64),
            &cancel,
            &mut |_, _| {},
        );
        assert!(matches!(err, Err(DownloadFailure::Failed(_))));
        assert!(!bad_final.exists());
    }

    #[test]
    fn once_per_version_announcement_and_byte_formatting() {
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(64 * 1024), "64 KB");
        assert_eq!(format_byte_size(16_043_212), "15.3 MB");

        let snap = UpdateSnapshot {
            phase: UpdatePhase::Available,
            available_version: Some(SharedString::from("0.2.0")),
            total_bytes: Some(16_043_212),
            ..UpdateSnapshot::default()
        };
        assert_eq!(
            should_announce_update(&snap, None, None),
            Some("0.2.0".to_owned())
        );
        assert_eq!(should_announce_update(&snap, Some("0.2.0"), None), None);
        assert_eq!(should_announce_update(&snap, None, Some("0.2.0")), None);
        assert_eq!(
            should_announce_update(&snap, Some("0.1.5"), Some("0.1.5")),
            Some("0.2.0".to_owned())
        );
    }

    #[test]
    fn release_date_formatting_handles_iso_timestamps_and_invalid_inputs() {
        assert_eq!(
            format_release_date("2026-12-30T15:04:05Z").as_deref(),
            Some("Dec 30, 2026")
        );
        assert_eq!(
            format_release_date("2026-01-05").as_deref(),
            Some("Jan 5, 2026")
        );
        assert_eq!(format_release_date(""), None);
        assert_eq!(format_release_date("2026-13-01"), None);
        assert_eq!(format_release_date("not-a-date"), None);
        assert_eq!(
            format_release_date(CURRENT_RELEASE_DATE).as_deref(),
            Some("Dec 31, 2026")
        );
    }

    #[test]
    fn about_follow_state_machine_handles_all_phases() {
        let asked = AboutUpdateCheck::Asked { ended: 2 };
        assert_eq!(
            follow_about_check(asked, UpdatePhase::Checking, 2),
            (asked, None)
        );
        assert_eq!(
            follow_about_check(asked, UpdatePhase::UpToDate, 2),
            (asked, None)
        );
        assert_eq!(
            follow_about_check(asked, UpdatePhase::UpToDate, 3),
            (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::UpToDate))
        );
        assert_eq!(
            follow_about_check(asked, UpdatePhase::Error, 3),
            (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::Failed))
        );
        assert_eq!(
            follow_about_check(asked, UpdatePhase::Available, 2),
            (AboutUpdateCheck::Idle, Some(AboutCheckOutcome::Found))
        );
        assert_eq!(
            follow_about_check(asked, UpdatePhase::ScheduledOnQuit, 3),
            (AboutUpdateCheck::Idle, None)
        );
    }

    #[test]
    fn refuses_in_place_update_inside_shared_or_mixed_user_folders() {
        let base = tempfile::tempdir().expect("tempdir");

        // 1. Clean dedicated EcclesiaMail install folder matching real MSI/ZIP layout -> allowed.
        let clean_dir = base.path().join("EcclesiaMail");
        fs::create_dir_all(&clean_dir).expect("mkdir clean");
        let exe = clean_dir.join("ecclesiamail.exe");
        fs::write(&exe, b"bin").expect("write exe");
        fs::write(clean_dir.join("ecclesiamail-cli.exe"), b"cli").expect("write cli");
        fs::write(clean_dir.join("vcruntime140.dll"), b"crt").expect("write crt");
        fs::write(clean_dir.join("msvcp140.dll"), b"crt").expect("write msvcp");
        fs::write(clean_dir.join("README.md"), b"readme").expect("write readme");
        fs::write(clean_dir.join("LICENSE"), b"mit").expect("write license");
        fs::write(clean_dir.join("THIRD_PARTY_NOTICES.md"), b"notices").expect("write notices");
        assert!(
            is_safe_in_place_install_dir(&clean_dir, &exe),
            "dedicated install dir with only app files must be allowed"
        );

        // 2. Same folder with an unrelated user document -> REFUSED.
        fs::write(clean_dir.join("my-thesis.docx"), b"important").expect("write thesis");
        assert!(
            !is_safe_in_place_install_dir(&clean_dir, &exe),
            "folder containing unrelated user file must refuse in-place directory swap"
        );
        fs::remove_file(clean_dir.join("my-thesis.docx")).expect("rm thesis");

        // 3. Same folder with an unrelated subdirectory (`Photos/`) -> REFUSED.
        fs::create_dir_all(clean_dir.join("Photos")).expect("mkdir Photos");
        assert!(
            !is_safe_in_place_install_dir(&clean_dir, &exe),
            "folder containing unrelated subdirectory must refuse in-place directory swap"
        );

        // 4. Shared user folder name (`Desktop` / `Downloads`) even with only the exe -> REFUSED.
        for shared_name in ["Desktop", "Downloads", "Documents"] {
            let shared = base.path().join(shared_name);
            fs::create_dir_all(&shared).expect("mkdir shared");
            let shared_exe = shared.join("ecclesiamail.exe");
            fs::write(&shared_exe, b"bin").expect("write shared exe");
            assert!(
                !is_safe_in_place_install_dir(&shared, &shared_exe),
                "{shared_name} must never allow destructive in-place directory swap"
            );
        }
    }
}
