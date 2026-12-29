//! Pure-Rust in-app release detection, streaming download with SHA-256 verification, and
//! installation built on `nsh-updater` (`0.11.1`) and GitHub Releases (`EccleSoftLabs/EcclesiaMail`).
//!
//! Primary checks read NSH's canonical `latest.json` manifest from GitHub Releases
//! (`releases/latest/download/latest.json`) and verify it via [`nsh_updater::Config::check`].
//! When a GitHub Release does not attach `latest.json` yet, or when the user opts into the Beta
//! channel, the updater falls back cleanly to the GitHub Releases REST API, enforcing strict
//! anti-downgrade version comparison and HTTPS-only asset URLs.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nsh_core::prelude::SharedString;
use nsh_updater::{
    Config as NshUpdaterConfig, Download as NshVerifiedDownload, notes_for, open_notes,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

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

const MANIFEST_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const USER_AGENT: &str = concat!("EcclesiaMail/", env!("CARGO_PKG_VERSION"));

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
    /// Downloading and hashing the release installer or archive.
    Downloading,
    /// Verified release asset is saved locally and ready to install.
    Ready,
    /// Launching the installer or swapping the packaged NSH bundle.
    Installing,
    /// Network, verification, or installation error occurred.
    Error,
}

/// Snapshot of live updater state projected to About and Settings -> Updates views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSnapshot {
    /// Active updater phase.
    pub phase: UpdatePhase,
    /// Detected newer version string (for example `"0.2.0"`).
    pub available_version: Option<SharedString>,
    /// Release notes body from `latest.json` or GitHub Release notes.
    pub release_notes: Option<SharedString>,
    /// Canonical HTTPS release page URL on GitHub.
    pub release_url: SharedString,
    /// Direct HTTPS download URL for the matched platform installer/archive.
    pub download_url: Option<SharedString>,
    /// Sanitized asset filename (single path segment).
    pub asset_name: Option<SharedString>,
    /// Optional expected lowercase hex SHA-256 checksum for verification.
    pub expected_sha256: Option<String>,
    /// Local path of a verified downloaded installer or archive.
    pub downloaded_path: Option<PathBuf>,
    /// Bytes received so far during download.
    pub received_bytes: u64,
    /// Total expected bytes when known.
    pub total_bytes: Option<u64>,
    /// Whether this run can download and launch an in-app install directly.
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
            release_notes: None,
            release_url: SharedString::from(GITHUB_RELEASES_URL),
            download_url: None,
            asset_name: None,
            expected_sha256: None,
            downloaded_path: None,
            received_bytes: 0,
            total_bytes: None,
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
        UpdatePhase::Idle | UpdatePhase::Installing => (AboutUpdateCheck::Idle, None),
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
    /// Release notes body (localized when available in NSH manifest).
    pub notes: Option<String>,
    /// Canonical HTTPS GitHub release URL.
    pub release_url: String,
    /// Direct HTTPS asset URL if a compatible platform installer or archive was matched.
    pub download_url: Option<String>,
    /// Sanitized single-segment asset filename.
    pub asset_name: Option<String>,
    /// Expected lowercase hex SHA-256 checksum when provided by manifest or `.sha256` sidecar.
    pub expected_sha256: Option<String>,
    /// Expected byte length when reported.
    pub expected_size: Option<u64>,
    /// Whether this platform can download and launch an in-app install for the matched asset.
    pub can_install_in_app: bool,
    /// Short label identifying the feed (`"NSH Manifest"` or `"GitHub Releases"`).
    pub source_label: String,
}

/// Action to execute after installing or staging a downloaded update.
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
/// `latest.json` asset exists yet or when the Beta channel is active.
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

    if channel == UpdateChannel::Stable {
        let cfg = nsh_updater_config(CURRENT_VERSION);
        let manifest_url = cfg.manifest_url();
        match fetch_bytes_optional(&agent, &manifest_url)? {
            Some(bytes) => {
                return evaluate_nsh_manifest(&cfg, &bytes, &platform_key, locale, |url| {
                    fetch_bytes_optional(&agent, url).ok().flatten()
                });
            }
            None => {
                // `latest.json` is not published on the latest release yet; fall back cleanly.
            }
        }
    }

    let api_url = match channel {
        UpdateChannel::Stable => {
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest")
        }
        UpdateChannel::Beta => {
            format!("https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=10")
        }
    };

    let Some(body) = fetch_bytes_optional(&agent, &api_url)? else {
        return Ok(ReleaseCheckOutcome::UpToDate {
            source_label: "GitHub Releases".to_owned(),
        });
    };

    match channel {
        UpdateChannel::Stable => {
            let release: GitHubRelease = serde_json::from_slice(&body)
                .map_err(|e| format!("Could not read release information: {e}"))?;
            evaluate_github_releases(&[release], CURRENT_VERSION, channel, &platform_key, |url| {
                fetch_bytes_optional(&agent, url).ok().flatten()
            })
        }
        UpdateChannel::Beta => {
            let releases: Vec<GitHubRelease> = serde_json::from_slice(&body)
                .map_err(|e| format!("Could not read releases list: {e}"))?;
            evaluate_github_releases(&releases, CURRENT_VERSION, channel, &platform_key, |url| {
                fetch_bytes_optional(&agent, url).ok().flatten()
            })
        }
    }
}

/// Evaluates an NSH `latest.json` manifest using [`nsh_updater::Config::check`].
pub(crate) fn evaluate_nsh_manifest(
    cfg: &NshUpdaterConfig,
    manifest_bytes: &[u8],
    platform_key: &str,
    locale: &str,
    fetch_sidecar: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<ReleaseCheckOutcome, String> {
    let available = cfg
        .check(manifest_bytes, None, platform_key)
        .map_err(|e| e.to_string())?;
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
    let can_install = asset_name
        .as_deref()
        .is_some_and(asset_supports_in_app_install);
    let release_url = format!("{GITHUB_RELEASES_URL}/tag/v{}", avail.version);

    Ok(ReleaseCheckOutcome::Available(AvailableRelease {
        version: avail.version,
        notes,
        release_url,
        download_url: Some(avail.url),
        asset_name,
        expected_sha256: avail.sha256.map(|h| h.to_ascii_lowercase()),
        expected_size: avail.size,
        can_install_in_app: can_install,
        source_label: "NSH Manifest".to_owned(),
    }))
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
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

    let matched = select_platform_asset(&rel.assets, platform_key);
    let (download_url, asset_name, expected_size, expected_sha256, can_install) =
        if let Some(asset) = matched {
            if is_allowed_https_url(&asset.browser_download_url) {
                let sha = find_sha256_sidecar(&rel.assets, &asset.name)
                    .and_then(|sidecar| fetch_sidecar(&sidecar.browser_download_url))
                    .and_then(|bytes| parse_sha256_sidecar(&bytes));
                let safe_name = sanitize_filename(&asset.name);
                let installable = safe_name
                    .as_deref()
                    .is_some_and(asset_supports_in_app_install);
                (
                    Some(asset.browser_download_url.clone()),
                    safe_name,
                    (asset.size > 0).then_some(asset.size),
                    sha,
                    installable,
                )
            } else {
                (None, None, None, None, false)
            }
        } else {
            (None, None, None, None, false)
        };

    Ok(ReleaseCheckOutcome::Available(AvailableRelease {
        version,
        notes: rel.body.clone().filter(|b| !b.trim().is_empty()),
        release_url,
        download_url,
        asset_name,
        expected_sha256,
        expected_size,
        can_install_in_app: can_install,
        source_label: "GitHub Releases".to_owned(),
    }))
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
    if !is_allowed_https_url(url) {
        return Err("Update download refused: URL must use HTTPS.".to_owned());
    }
    let safe_name =
        sanitize_filename(asset_name).ok_or_else(|| "Invalid update asset filename.".to_owned())?;
    let updates_dir = support_dir.join("updates");
    fs::create_dir_all(&updates_dir)
        .map_err(|e| format!("Could not create updates directory: {e}"))?;

    let final_path = updates_dir.join(&safe_name);
    let part_path = updates_dir.join(format!("{safe_name}.part"));
    let _ = fs::remove_file(&part_path);

    let agent = build_http_agent(DOWNLOAD_TIMEOUT);
    let response = agent
        .get(url)
        .header("User-Agent", USER_AGENT)
        .call()
        .map_err(|e| format!("Download failed: {e}"))?;

    let content_len = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or(expected_size);

    let mut reader = response.into_body().into_reader();
    let result = stream_and_verify_reader(
        &mut reader,
        &part_path,
        &final_path,
        expected_sha256,
        expected_size,
        content_len,
        &mut on_progress,
    );
    if result.is_err() {
        let _ = fs::remove_file(&part_path);
    }
    result
}

fn stream_and_verify_reader(
    reader: &mut impl Read,
    part_path: &Path,
    final_path: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    reported_total: Option<u64>,
    on_progress: &mut impl FnMut(u64, Option<u64>),
) -> Result<PathBuf, String> {
    let mut file =
        File::create(part_path).map_err(|e| format!("Could not create update file: {e}"))?;
    let mut verifier = expected_sha256.map(|hash| NshVerifiedDownload::new(hash, expected_size));
    let mut fallback_hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut buf = [0u8; 32 * 1024];

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Interrupted while downloading update: {e}"))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        file.write_all(chunk)
            .map_err(|e| format!("Could not write update data: {e}"))?;
        if let Some(v) = verifier.as_mut() {
            v.update(chunk).map_err(|e| e.to_string())?;
        } else {
            fallback_hasher.update(chunk);
        }
        received += n as u64;
        on_progress(received, reported_total);
    }
    file.sync_all()
        .map_err(|e| format!("Could not flush update file: {e}"))?;
    drop(file);

    if let Some(v) = verifier {
        v.finish().map_err(|e| e.to_string())?;
    } else if let Some(size) = expected_size
        && received != size
    {
        return Err(format!(
            "Downloaded file size mismatch ({received} bytes, expected {size})."
        ));
    } else {
        let _digest = hex::encode(fallback_hasher.finalize());
    }

    if final_path.exists() {
        let _ = fs::remove_file(final_path);
    }
    fs::rename(part_path, final_path)
        .map_err(|e| format!("Could not finalize downloaded update: {e}"))?;
    Ok(final_path.to_path_buf())
}

/// Installs a verified downloaded update asset (packaged NSH archive via `nsh-updater`, Windows
/// MSI via `msiexec.exe /i`, or browser handoff when in-app replacement is unsupported).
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

    // 1. Packaged NSH archive (.zip / .tar.gz): install natively through `nsh-updater`.
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "macos",
        windows
    ))]
    if has_ext_ci(&file_name, "zip") || has_double_ext_ci(&file_name, "tar", "gz") {
        let cfg = nsh_updater_config(CURRENT_VERSION);
        if let Ok(cfg_bytes) = serde_json::to_vec(&cfg)
            && let Some(inst) = nsh_updater::install::Installation::current(&cfg.id, &cfg_bytes)
            && inst.can_install()
        {
            inst.install(downloaded_path).map_err(|e| e.to_string())?;
            return Ok(InstallOutcome::RestartApp);
        }
    }

    // 2. Windows MSI installer: launch msiexec cleanly so Windows upgrades in place.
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
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .build()
        .into()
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
        .map_err(|e| format!("Could not reach GitHub Releases: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(format!("Update server returned HTTP {status}."));
    }
    let bytes = resp
        .body_mut()
        .read_to_vec()
        .map_err(|e| format!("Could not read update response: {e}"))?;
    Ok(Some(bytes))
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

fn asset_supports_in_app_install(asset_name: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        has_ext_ci(asset_name, "msi") || has_ext_ci(asset_name, "zip")
    }
    #[cfg(not(target_os = "windows"))]
    {
        has_double_ext_ci(asset_name, "tar", "gz") || has_ext_ci(asset_name, "zip")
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
) -> Option<&'a GitHubAsset> {
    let (os_key, arch_key) = platform_key.split_once('-').unwrap_or((platform_key, ""));
    let arch_aliases: &[&str] = match arch_key {
        "x86_64" => &["x64", "x86_64", "amd64"],
        "aarch64" => &["arm64", "aarch64"],
        other => &[other],
    };
    let preferred_exts: &[&str] = match os_key {
        "windows" => &["msi", "zip"],
        "macos" => &["tar.gz", "dmg", "zip"],
        _ => &["tar.gz", "appimage"],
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
            assets
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS"))
        })
}

fn parse_sha256_sidecar(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let token = text.split_whitespace().next()?.trim();
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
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
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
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

/// Formats byte progress concisely for the About and Updates UI (`4.2 MB / 13.4 MB`).
#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MB {
        format!("{:.1} KB", bytes as f64 / KB)
    } else {
        format!("{:.1} MB", bytes as f64 / MB)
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
    fn nsh_manifest_check_detects_newer_release_and_blocks_downgrade() {
        let cfg = nsh_updater_config("0.1.0");
        let newer = serde_json::json!({
            "id": "com.ecclesiamail.app",
            "version": "0.2.0",
            "notes": "Added nsh-ui polish and in-app updater.",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/EcclesiaMail-0.2.0-win-x64.msi",
                    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "size": 123456
                }
            }
        });
        let bytes = serde_json::to_vec(&newer).expect("serialize manifest");
        let outcome = evaluate_nsh_manifest(&cfg, &bytes, "windows-x86_64", "en", |_| None)
            .expect("valid manifest");
        match outcome {
            ReleaseCheckOutcome::Available(rel) => {
                assert_eq!(rel.version, "0.2.0");
                assert_eq!(
                    rel.asset_name.as_deref(),
                    Some("EcclesiaMail-0.2.0-win-x64.msi")
                );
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
    fn github_releases_fallback_filters_channels_and_matches_platform_assets() {
        let releases = vec![
            GitHubRelease {
                tag_name: "v0.3.0-beta.1".to_owned(),
                body: Some("Preview build".to_owned()),
                html_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/tag/v0.3.0-beta.1"
                    .to_owned(),
                draft: false,
                prerelease: true,
                assets: vec![GitHubAsset {
                    name: "EcclesiaMail-v26-12-30.1-v0.3.0-beta.1-win-x64.msi".to_owned(),
                    browser_download_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.3.0-beta.1/EcclesiaMail-v26-12-30.1-v0.3.0-beta.1-win-x64.msi".to_owned(),
                    size: 13_000_000,
                }],
            },
            GitHubRelease {
                tag_name: "v0.2.0".to_owned(),
                body: Some("Stable release".to_owned()),
                html_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/tag/v0.2.0"
                    .to_owned(),
                draft: false,
                prerelease: false,
                assets: vec![GitHubAsset {
                    name: "EcclesiaMail-v26-12-29.4-v0.2.0-win-x64.msi".to_owned(),
                    browser_download_url: "https://github.com/EccleSoftLabs/EcclesiaMail/releases/download/v0.2.0/EcclesiaMail-v26-12-29.4-v0.2.0-win-x64.msi".to_owned(),
                    size: 12_500_000,
                }],
            },
        ];

        let stable = evaluate_github_releases(
            &releases,
            "0.1.0",
            UpdateChannel::Stable,
            "windows-x86_64",
            |_| None,
        )
        .expect("stable check");
        match stable {
            ReleaseCheckOutcome::Available(rel) => assert_eq!(rel.version, "0.2.0"),
            other => panic!("expected stable 0.2.0, got {other:?}"),
        }

        let beta = evaluate_github_releases(
            &releases,
            "0.1.0",
            UpdateChannel::Beta,
            "windows-x86_64",
            |_| None,
        )
        .expect("beta check");
        match beta {
            ReleaseCheckOutcome::Available(rel) => assert_eq!(rel.version, "0.3.0-beta.1"),
            other => panic!("expected beta 0.3.0-beta.1, got {other:?}"),
        }
    }

    #[test]
    fn streaming_download_verifies_sha256_and_rejects_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let payload = b"ecclesiamail-verified-release-payload";
        let expected_hash = hex::encode(Sha256::digest(payload));
        let part = dir.path().join("release.msi.part");
        let final_path = dir.path().join("release.msi");
        let mut cursor = Cursor::new(payload.as_slice());
        let mut seen_bytes = 0u64;

        let ok = stream_and_verify_reader(
            &mut cursor,
            &part,
            &final_path,
            Some(&expected_hash),
            Some(payload.len() as u64),
            Some(payload.len() as u64),
            &mut |received, _| seen_bytes = received,
        )
        .expect("matching sha256 passes");
        assert_eq!(ok, final_path);
        assert_eq!(seen_bytes, payload.len() as u64);

        let bad_part = dir.path().join("bad.msi.part");
        let bad_final = dir.path().join("bad.msi");
        let mut bad_cursor = Cursor::new(b"tampered-bytes".as_slice());
        let err = stream_and_verify_reader(
            &mut bad_cursor,
            &bad_part,
            &bad_final,
            Some(&expected_hash),
            Some(payload.len() as u64),
            Some(payload.len() as u64),
            &mut |_, _| {},
        );
        assert!(err.is_err());
        assert!(!bad_final.exists());
    }

    #[test]
    fn about_follow_state_machine_matches_argus_contract() {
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
            follow_about_check(AboutUpdateCheck::Idle, UpdatePhase::UpToDate, 9),
            (AboutUpdateCheck::Idle, None)
        );
    }
}
