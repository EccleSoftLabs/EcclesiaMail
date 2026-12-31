//! Live CalDAV (RFC 4791) and CardDAV (RFC 6352) synchronization service for EcclesiaMail.
//!
//! Wraps [`ecclesiamail_sync::caldav`], [`ecclesiamail_sync::carddav`], and
//! [`ecclesiamail_sync::ics`] over `ureq` with provider URL presets (including local Aster Bridge
//! on `https://127.0.0.1:1081`) and strict TLS verification. Self-signed TLS trust is strictly
//! scoped to loopback endpoints (`127.0.0.1`, `::1`, `localhost`) and can never weaken TLS
//! verification for remote hosts.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use ecclesiamail_sync::caldav::{
    CalDavCalendar, DavWritePrecondition, build_caldav_propfind_xml,
    build_caldav_time_range_report_xml, dav_precondition_header,
    parse_caldav_collections_multistatus, parse_caldav_resources_multistatus,
};
use ecclesiamail_sync::carddav::{
    VCardContact, build_carddav_addressbook_query_xml, parse_carddav_multistatus, parse_vcard,
    serialize_vcard_4,
};
use ecclesiamail_sync::ics::{IcsEvent, parse_ics, serialize_ics_event};
use serde::{Deserialize, Serialize};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

/// Default Aster Bridge HTTPS DAV origin (`https://127.0.0.1:1081`).
pub const ASTER_BRIDGE_DAV_ORIGIN: &str = "https://127.0.0.1:1081";

/// Default per-request HTTP timeout in seconds for DAV synchronization.
pub const DEFAULT_DAV_TIMEOUT_SECS: u64 = 30;

/// Maximum response payload accepted from a DAV server (16 MiB).
const MAX_DAV_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum HTTP redirects followed manually while preserving strict TLS and auth boundaries.
const MAX_DAV_REDIRECTS: usize = 3;

const DAV_USER_AGENT: &str = concat!("EcclesiaMail-DAV/", env!("CARGO_PKG_VERSION"));

/// Errors returned while validating, connecting to, or parsing CalDAV/CardDAV endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DavSyncError {
    /// Configured or discovered DAV URL is missing or syntactically invalid.
    InvalidUrl(String),
    /// Refused an insecure scheme or forbidden TLS policy on a non-loopback host.
    InsecureTransport(String),
    /// Server rejected credentials (HTTP 401 or 403).
    AuthenticationFailed(String),
    /// Server returned an unexpected non-success HTTP status code.
    HttpStatus {
        /// HTTP status code returned by the DAV server.
        status: u16,
        /// Short human-readable summary of the error response.
        detail: String,
    },
    /// Network, DNS, TLS handshake, or I/O error while communicating with the DAV server.
    Transport(String),
    /// XML `207 Multi-Status`, RFC 5545 `.ics`, or RFC 6350 vCard parsing failed.
    Parse(String),
    /// Background blocking worker task panicked or was cancelled.
    TaskJoin(String),
}

impl fmt::Display for DavSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid DAV URL: {msg}"),
            Self::InsecureTransport(msg) => write!(f, "insecure DAV transport rejected: {msg}"),
            Self::AuthenticationFailed(msg) => write!(f, "DAV authentication failed: {msg}"),
            Self::HttpStatus { status, detail } => {
                write!(f, "DAV server returned HTTP {status}: {detail}")
            }
            Self::Transport(msg) => write!(f, "DAV transport error: {msg}"),
            Self::Parse(msg) => write!(f, "DAV response parse error: {msg}"),
            Self::TaskJoin(msg) => write!(f, "DAV sync worker failed: {msg}"),
        }
    }
}

impl std::error::Error for DavSyncError {}

/// Built-in CalDAV/CardDAV provider presets and endpoint URL templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DavProviderPreset {
    /// Local Aster Mail Bridge DAV gateway (`https://127.0.0.1:1081`).
    AsterBridge,
    /// Fastmail CalDAV (`caldav.fastmail.com`) and CardDAV (`carddav.fastmail.com`).
    Fastmail,
    /// Apple iCloud CalDAV (`caldav.icloud.com`) and CardDAV (`contacts.icloud.com`).
    ICloud,
    /// Google Calendar CalDAV and Google Contacts CardDAV APIs.
    Google,
    /// Zoho Calendar CalDAV and Zoho Contacts CardDAV.
    Zoho,
    /// Mailbox.org DAV (`dav.mailbox.org`).
    MailboxOrg,
    /// Posteo CalDAV (`posteo.de:8443`) and CardDAV (`posteo.de:8843`).
    Posteo,
    /// Self-hosted Nextcloud DAV (`/remote.php/dav/...`).
    Nextcloud,
    /// User-supplied custom CalDAV and/or CardDAV URLs.
    #[default]
    Custom,
}

impl DavProviderPreset {
    /// Every supported DAV preset in UI display order.
    pub const ALL: [Self; 9] = [
        Self::AsterBridge,
        Self::Fastmail,
        Self::ICloud,
        Self::Google,
        Self::Zoho,
        Self::MailboxOrg,
        Self::Posteo,
        Self::Nextcloud,
        Self::Custom,
    ];

    /// Stable persisted identifier stored in account profiles.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::AsterBridge => "aster_bridge",
            Self::Fastmail => "fastmail",
            Self::ICloud => "icloud",
            Self::Google => "google",
            Self::Zoho => "zoho",
            Self::MailboxOrg => "mailbox_org",
            Self::Posteo => "posteo",
            Self::Nextcloud => "nextcloud",
            Self::Custom => "custom",
        }
    }

    /// Parses a persisted preset identifier, defaulting to [`Self::Custom`].
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aster_bridge" | "aster" => Self::AsterBridge,
            "fastmail" => Self::Fastmail,
            "icloud" | "apple" => Self::ICloud,
            "google" | "gmail" => Self::Google,
            "zoho" => Self::Zoho,
            "mailbox_org" | "mailbox.org" | "mailbox" => Self::MailboxOrg,
            "posteo" => Self::Posteo,
            "nextcloud" => Self::Nextcloud,
            _ => Self::Custom,
        }
    }

    /// Localization key for this preset in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::AsterBridge => "dav.preset_aster_bridge",
            Self::Fastmail => "dav.preset_fastmail",
            Self::ICloud => "dav.preset_icloud",
            Self::Google => "dav.preset_google",
            Self::Zoho => "dav.preset_zoho",
            Self::MailboxOrg => "dav.preset_mailbox_org",
            Self::Posteo => "dav.preset_posteo",
            Self::Nextcloud => "dav.preset_nextcloud",
            Self::Custom => "dav.preset_custom",
        }
    }

    /// Human-readable English fallback name for diagnostics and non-localized contexts.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::AsterBridge => "Aster Bridge (Local)",
            Self::Fastmail => "Fastmail",
            Self::ICloud => "iCloud",
            Self::Google => "Google",
            Self::Zoho => "Zoho",
            Self::MailboxOrg => "Mailbox.org",
            Self::Posteo => "Posteo",
            Self::Nextcloud => "Nextcloud",
            Self::Custom => "Custom DAV URL",
        }
    }

    /// Returns `true` when this preset defaults to loopback-only self-signed TLS trust.
    ///
    /// Only [`Self::AsterBridge`] (`https://127.0.0.1:1081`) enables this by default.
    #[must_use]
    pub const fn defaults_to_loopback_self_signed_tls(self) -> bool {
        matches!(self, Self::AsterBridge)
    }

    /// Builds the default CalDAV collection or discovery URL for this preset.
    ///
    /// For [`Self::Nextcloud`], `custom_base_url` is the user's server origin (for example
    /// `https://cloud.example.org`). For [`Self::Custom`], `custom_base_url` is returned directly
    /// after validation.
    ///
    /// # Errors
    /// Returns [`DavSyncError::InvalidUrl`] or [`DavSyncError::InsecureTransport`] when required
    /// user inputs are missing or the resulting URL fails validation.
    pub fn build_caldav_url(
        self,
        username_or_email: &str,
        custom_base_url: Option<&str>,
    ) -> Result<String, DavSyncError> {
        let user = username_or_email.trim();
        let encoded_user = percent_encode_path_segment(user);
        let raw = match self {
            Self::AsterBridge => format!("{ASTER_BRIDGE_DAV_ORIGIN}/caldav/"),
            Self::Fastmail => {
                if encoded_user.is_empty() {
                    "https://caldav.fastmail.com/.well-known/caldav".to_owned()
                } else {
                    format!("https://caldav.fastmail.com/dav/calendars/user/{encoded_user}/")
                }
            }
            Self::ICloud => "https://caldav.icloud.com/".to_owned(),
            Self::Google => {
                if encoded_user.is_empty() {
                    return Err(DavSyncError::InvalidUrl(
                        "Google CalDAV requires an account email address".to_owned(),
                    ));
                }
                format!("https://apidata.googleusercontent.com/caldav/v2/{encoded_user}/events")
            }
            Self::Zoho => {
                if encoded_user.is_empty() {
                    "https://calendar.zoho.com/caldav/".to_owned()
                } else {
                    format!("https://calendar.zoho.com/caldav/{encoded_user}/events/")
                }
            }
            Self::MailboxOrg => "https://dav.mailbox.org/caldav/".to_owned(),
            Self::Posteo => {
                if encoded_user.is_empty() {
                    "https://posteo.de:8443/calendars/".to_owned()
                } else {
                    format!("https://posteo.de:8443/calendars/{encoded_user}/")
                }
            }
            Self::Nextcloud => {
                let base = require_non_empty_base(custom_base_url, "Nextcloud server URL")?;
                let trimmed_base = base.trim_end_matches('/');
                if encoded_user.is_empty() {
                    format!("{trimmed_base}/remote.php/dav/calendars/")
                } else {
                    format!("{trimmed_base}/remote.php/dav/calendars/{encoded_user}/")
                }
            }
            Self::Custom => require_non_empty_base(custom_base_url, "custom CalDAV URL")?,
        };
        let validated = validate_dav_endpoint_url(&raw)?;
        Ok(validated.into())
    }

    /// Builds the default CardDAV addressbook or discovery URL for this preset.
    ///
    /// For [`Self::Nextcloud`], `custom_base_url` is the user's server origin. For
    /// [`Self::Custom`], `custom_base_url` is returned directly after validation.
    ///
    /// # Errors
    /// Returns [`DavSyncError::InvalidUrl`] or [`DavSyncError::InsecureTransport`] when required
    /// user inputs are missing or the resulting URL fails validation.
    pub fn build_carddav_url(
        self,
        username_or_email: &str,
        custom_base_url: Option<&str>,
    ) -> Result<String, DavSyncError> {
        let user = username_or_email.trim();
        let encoded_user = percent_encode_path_segment(user);
        let raw = match self {
            Self::AsterBridge => format!("{ASTER_BRIDGE_DAV_ORIGIN}/carddav/"),
            Self::Fastmail => {
                if encoded_user.is_empty() {
                    "https://carddav.fastmail.com/.well-known/carddav".to_owned()
                } else {
                    format!("https://carddav.fastmail.com/dav/addressbooks/user/{encoded_user}/")
                }
            }
            Self::ICloud => "https://contacts.icloud.com/".to_owned(),
            Self::Google => {
                if encoded_user.is_empty() {
                    return Err(DavSyncError::InvalidUrl(
                        "Google CardDAV requires an account email address".to_owned(),
                    ));
                }
                format!(
                    "https://www.googleapis.com/carddav/v1/principals/{encoded_user}/lists/default/"
                )
            }
            Self::Zoho => {
                if encoded_user.is_empty() {
                    "https://contacts.zoho.com/carddav/".to_owned()
                } else {
                    format!("https://contacts.zoho.com/carddav/{encoded_user}/")
                }
            }
            Self::MailboxOrg => "https://dav.mailbox.org/carddav/".to_owned(),
            Self::Posteo => {
                if encoded_user.is_empty() {
                    "https://posteo.de:8843/addressbooks/".to_owned()
                } else {
                    format!("https://posteo.de:8843/addressbooks/{encoded_user}/")
                }
            }
            Self::Nextcloud => {
                let base = require_non_empty_base(custom_base_url, "Nextcloud server URL")?;
                let trimmed_base = base.trim_end_matches('/');
                if encoded_user.is_empty() {
                    format!("{trimmed_base}/remote.php/dav/addressbooks/users/")
                } else {
                    format!("{trimmed_base}/remote.php/dav/addressbooks/users/{encoded_user}/")
                }
            }
            Self::Custom => require_non_empty_base(custom_base_url, "custom CardDAV URL")?,
        };
        let validated = validate_dav_endpoint_url(&raw)?;
        Ok(validated.into())
    }
}

/// Authentication credentials for a CalDAV/CardDAV endpoint.
///
/// Secrets are redacted from [`fmt::Debug`] and zeroized in memory on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DavAuth {
    /// HTTP Basic authentication (`Authorization: Basic ...`).
    Basic {
        /// Login username or email address.
        username: String,
        /// Password or app-specific password.
        password: String,
    },
    /// OAuth 2.0 Bearer access token (`Authorization: Bearer ...`).
    Bearer {
        /// OAuth2 bearer access token.
        token: String,
    },
}

impl DavAuth {
    /// Formats the HTTP `Authorization` header value inside a zeroizing buffer.
    #[must_use]
    pub fn authorization_header(&self) -> Zeroizing<String> {
        match self {
            Self::Basic { username, password } => {
                let raw = Zeroizing::new(format!("{username}:{password}"));
                let encoded = BASE64_STANDARD.encode(raw.as_bytes());
                Zeroizing::new(format!("Basic {encoded}"))
            }
            Self::Bearer { token } => Zeroizing::new(format!("Bearer {}", token.trim())),
        }
    }
}

impl fmt::Debug for DavAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("DavAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish_non_exhaustive(),
            Self::Bearer { .. } => f
                .debug_struct("DavAuth::Bearer")
                .field("token", &"[REDACTED]")
                .finish_non_exhaustive(),
        }
    }
}

impl Drop for DavAuth {
    fn drop(&mut self) {
        match self {
            Self::Basic { password, .. } => password.zeroize(),
            Self::Bearer { token } => token.zeroize(),
        }
    }
}

/// Complete configuration for synchronizing one CalDAV/CardDAV account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavAccountConfig {
    /// Selected provider preset controlling URL templates and defaults.
    pub preset: DavProviderPreset,
    /// Account username or email address used in preset URL templates.
    pub username: String,
    /// Authentication credentials (redacted from `Debug` and zeroized on drop).
    pub auth: DavAuth,
    /// Optional explicit CalDAV URL (or Nextcloud server base URL).
    #[serde(default)]
    pub caldav_url: Option<String>,
    /// Optional explicit CardDAV URL (or Nextcloud server base URL).
    #[serde(default)]
    pub carddav_url: Option<String>,
    /// Permits self-signed TLS certificates strictly on loopback hosts (`127.0.0.1`, `::1`,
    /// `localhost`). Ignored for all remote hosts so remote TLS verification is never weakened.
    #[serde(default)]
    pub allow_loopback_self_signed_tls: bool,
    /// Request timeout in seconds (defaults to [`DEFAULT_DAV_TIMEOUT_SECS`]).
    #[serde(default = "default_dav_timeout_secs")]
    pub timeout_secs: u64,
}

const fn default_dav_timeout_secs() -> u64 {
    DEFAULT_DAV_TIMEOUT_SECS
}

impl fmt::Debug for DavAccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DavAccountConfig")
            .field("preset", &self.preset)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("caldav_url", &self.caldav_url)
            .field("carddav_url", &self.carddav_url)
            .field(
                "allow_loopback_self_signed_tls",
                &self.allow_loopback_self_signed_tls,
            )
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl DavAccountConfig {
    /// Creates a [`DavAccountConfig`] pre-configured for local Aster Bridge on
    /// `https://127.0.0.1:1081` with loopback-only self-signed TLS enabled.
    #[must_use]
    pub fn for_aster_bridge(username: impl Into<String>, password: impl Into<String>) -> Self {
        let user = username.into();
        Self {
            preset: DavProviderPreset::AsterBridge,
            username: user.clone(),
            auth: DavAuth::Basic {
                username: user,
                password: password.into(),
            },
            caldav_url: None,
            carddav_url: None,
            allow_loopback_self_signed_tls: true,
            timeout_secs: DEFAULT_DAV_TIMEOUT_SECS,
        }
    }

    /// Creates a [`DavAccountConfig`] for any [`DavProviderPreset`].
    #[must_use]
    pub fn for_preset(
        preset: DavProviderPreset,
        username: impl Into<String>,
        auth: DavAuth,
    ) -> Self {
        Self {
            preset,
            username: username.into(),
            auth,
            caldav_url: None,
            carddav_url: None,
            allow_loopback_self_signed_tls: preset.defaults_to_loopback_self_signed_tls(),
            timeout_secs: DEFAULT_DAV_TIMEOUT_SECS,
        }
    }

    /// Resolves and validates the effective CalDAV endpoint URL for this account.
    ///
    /// # Errors
    /// Returns [`DavSyncError::InvalidUrl`] or [`DavSyncError::InsecureTransport`] if the endpoint
    /// cannot be resolved or fails HTTPS/loopback validation.
    pub fn resolve_caldav_url(&self) -> Result<String, DavSyncError> {
        if let Some(explicit) = self
            .caldav_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !matches!(
                self.preset,
                DavProviderPreset::Nextcloud | DavProviderPreset::Custom
            )
        {
            let parsed = validate_dav_endpoint_url(explicit)?;
            return Ok(parsed.into());
        }
        self.preset
            .build_caldav_url(&self.username, self.caldav_url.as_deref())
    }

    /// Resolves and validates the effective CardDAV endpoint URL for this account.
    ///
    /// # Errors
    /// Returns [`DavSyncError::InvalidUrl`] or [`DavSyncError::InsecureTransport`] if the endpoint
    /// cannot be resolved or fails HTTPS/loopback validation.
    pub fn resolve_carddav_url(&self) -> Result<String, DavSyncError> {
        let base_hint = self.carddav_url.as_deref().or(self.caldav_url.as_deref());
        if let Some(explicit) = self
            .carddav_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !matches!(
                self.preset,
                DavProviderPreset::Nextcloud | DavProviderPreset::Custom
            )
        {
            let parsed = validate_dav_endpoint_url(explicit)?;
            return Ok(parsed.into());
        }
        self.preset.build_carddav_url(&self.username, base_hint)
    }

    /// Returns `true` when self-signed TLS is permitted for `raw_url` under this account config.
    ///
    /// Strictly enforces loopback-only scope (`127.0.0.1`, `::1`, `localhost`).
    #[must_use]
    pub fn trusts_self_signed_tls_for(&self, raw_url: &str) -> bool {
        should_trust_self_signed_tls(raw_url, self.allow_loopback_self_signed_tls)
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.clamp(5, 120))
    }
}

/// Synchronized CalDAV event paired with its collection metadata and ETag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedCalendarEvent {
    /// Owning calendar collection `href`.
    pub calendar_href: String,
    /// Owning calendar display name.
    pub calendar_name: String,
    /// Individual `.ics` resource `href`.
    pub resource_href: String,
    /// Remote HTTP `ETag` for optimistic concurrency updates.
    pub etag: Option<String>,
    /// Parsed RFC 5545 `VEVENT`.
    pub event: IcsEvent,
}

/// Synchronized CardDAV contact paired with its resource path and ETag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedContact {
    /// Individual `.vcf` resource `href`.
    pub resource_href: String,
    /// Remote HTTP `ETag` for optimistic concurrency updates.
    pub etag: Option<String>,
    /// Parsed RFC 6350 vCard contact.
    pub card: VCardContact,
}

impl SyncedContact {
    /// Returns the contact's primary email address, if any.
    #[must_use]
    pub fn primary_email(&self) -> Option<&str> {
        self.card.emails.first().map(String::as_str)
    }

    /// Returns the contact's display name (`FN`), falling back to the primary email address.
    #[must_use]
    pub fn display_name(&self) -> &str {
        if !self.card.formatted_name.trim().is_empty() {
            &self.card.formatted_name
        } else {
            self.primary_email().unwrap_or("")
        }
    }
}

/// Aggregated result of a CalDAV and/or CardDAV synchronization pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavSyncOutcome {
    /// Discovered CalDAV calendar collections.
    pub calendars: Vec<CalDavCalendar>,
    /// Synchronized calendar events within the requested time range.
    pub events: Vec<SyncedCalendarEvent>,
    /// Synchronized CardDAV contacts.
    pub contacts: Vec<SyncedContact>,
    /// UTC timestamp when synchronization finished.
    pub synced_at_utc: DateTime<Utc>,
    /// Non-fatal warnings (such as an individual malformed `.ics` or `.vcf` entry skipped).
    pub warnings: Vec<String>,
}

/// Returns `true` strictly when `raw_url` targets `127.0.0.1`, `::1`, or `localhost`.
///
/// Any remote domain (including lookalikes like `localhost.example.com`) or non-loopback IP
/// returns `false`.
#[must_use]
pub fn is_loopback_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    is_loopback_parsed(&parsed)
}

fn is_loopback_parsed(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Returns `true` only when self-signed TLS trust is explicitly requested AND the URL targets a
/// strict loopback host (`127.0.0.1`, `::1`, or `localhost`).
///
/// Always returns `false` for remote hosts regardless of `allow_loopback_self_signed`.
#[must_use]
pub fn should_trust_self_signed_tls(raw_url: &str, allow_loopback_self_signed: bool) -> bool {
    allow_loopback_self_signed && is_loopback_url(raw_url)
}

/// Validates a DAV endpoint URL, enforcing HTTPS for all remote hosts and forbidding embedded
/// URL credentials.
///
/// # Errors
/// Returns [`DavSyncError::InvalidUrl`] for malformed URLs or embedded credentials, and
/// [`DavSyncError::InsecureTransport`] when a non-loopback URL does not use `https://`.
pub fn validate_dav_endpoint_url(raw_url: &str) -> Result<Url, DavSyncError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(DavSyncError::InvalidUrl("URL is empty".to_owned()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| DavSyncError::InvalidUrl(format!("malformed URL `{trimmed}`: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DavSyncError::InvalidUrl(
            "DAV URL must not embed credentials; pass credentials via DavAuth".to_owned(),
        ));
    }
    if parsed.host().is_none() {
        return Err(DavSyncError::InvalidUrl(format!(
            "DAV URL `{trimmed}` is missing a host"
        )));
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_parsed(&parsed) => Ok(parsed),
        other => Err(DavSyncError::InsecureTransport(format!(
            "scheme `{other}` is not allowed for non-loopback DAV hosts; use https://"
        ))),
    }
}

/// Resolves a relative or absolute WebDAV `href` against a collection base URL.
///
/// # Errors
/// Returns [`DavSyncError::InvalidUrl`] or [`DavSyncError::InsecureTransport`] if joining produces
/// an invalid or insecure URL.
pub fn resolve_dav_href(base_url: &str, href: &str) -> Result<String, DavSyncError> {
    let base = validate_dav_endpoint_url(base_url)?;
    let joined = base
        .join(href.trim())
        .map_err(|err| DavSyncError::InvalidUrl(format!("invalid DAV href `{href}`: {err}")))?;
    let validated = validate_dav_endpoint_url(joined.as_str())?;
    Ok(validated.into())
}

/// Parses a CalDAV `REPORT` `207 Multi-Status` XML body into [`SyncedCalendarEvent`] entries and
/// non-fatal parse warnings for individual malformed `.ics` items.
///
/// # Errors
/// Returns [`DavSyncError::Parse`] if the outer WebDAV Multi-Status XML is malformed.
pub fn parse_caldav_report_events(
    calendar_href: &str,
    calendar_name: &str,
    multistatus_xml: &str,
) -> Result<(Vec<SyncedCalendarEvent>, Vec<String>), DavSyncError> {
    let resources = parse_caldav_resources_multistatus(multistatus_xml)
        .map_err(|err| DavSyncError::Parse(err.to_string()))?;

    let mut events = Vec::new();
    let mut warnings = Vec::new();
    for res in resources {
        let Some(ics_raw) = res.calendar_data.as_deref() else {
            continue;
        };
        match parse_ics(ics_raw) {
            Ok(parsed_events) => {
                for ev in parsed_events {
                    events.push(SyncedCalendarEvent {
                        calendar_href: calendar_href.to_owned(),
                        calendar_name: calendar_name.to_owned(),
                        resource_href: res.href.clone(),
                        etag: res.etag.clone(),
                        event: ev,
                    });
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "skipped malformed calendar object `{}`: {err}",
                    res.href
                ));
            }
        }
    }
    Ok((events, warnings))
}

/// Parses a CardDAV `REPORT` `207 Multi-Status` XML body into [`SyncedContact`] entries and
/// non-fatal parse warnings for individual malformed vCard items.
///
/// # Errors
/// Returns [`DavSyncError::Parse`] if the outer WebDAV Multi-Status XML is malformed.
pub fn parse_carddav_report_contacts(
    multistatus_xml: &str,
) -> Result<(Vec<SyncedContact>, Vec<String>), DavSyncError> {
    let resources = parse_carddav_multistatus(multistatus_xml)
        .map_err(|err| DavSyncError::Parse(err.to_string()))?;

    let mut contacts = Vec::new();
    let mut warnings = Vec::new();
    for res in resources {
        let Some(vcard_raw) = res.address_data.as_deref() else {
            continue;
        };
        match parse_vcard(vcard_raw) {
            Ok(card) => contacts.push(SyncedContact {
                resource_href: res.href,
                etag: res.etag,
                card,
            }),
            Err(err) => {
                warnings.push(format!("skipped malformed vCard `{}`: {err}", res.href));
            }
        }
    }
    Ok((contacts, warnings))
}

/// Extracts CardDAV addressbook collection `href` values from a `PROPFIND` `207 Multi-Status`
/// XML response.
#[must_use]
pub fn parse_carddav_addressbook_hrefs(multistatus_xml: &str) -> Vec<String> {
    let mut hrefs = Vec::new();
    let lower = multistatus_xml.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(resp_start) = find_xml_open_tag(&lower, cursor, "response") {
        let Some(resp_end) = find_xml_close_tag(&lower, resp_start, "response") else {
            break;
        };
        let block = &multistatus_xml[resp_start..resp_end];
        let block_lower = &lower[resp_start..resp_end];
        if (block_lower.contains(":addressbook") || block_lower.contains("<addressbook"))
            && let Some(href) = extract_xml_element_text(block, block_lower, "href")
        {
            let cleaned = unescape_basic_xml(href.trim());
            if !cleaned.is_empty() && !hrefs.contains(&cleaned) {
                hrefs.push(cleaned);
            }
        }
        cursor = resp_end;
    }

    hrefs
}

/// Synchronizes CalDAV calendars and `VEVENT`s in `[window_start, window_end]` asynchronously.
///
/// Discovers collections via RFC 4791 `PROPFIND` (`Depth: 1`) and queries each calendar with
/// `REPORT` (`calendar-query`), falling back to a direct `REPORT` when the configured URL already
/// points straight to a single calendar collection (such as Google CalDAV).
///
/// # Errors
/// Returns [`DavSyncError`] if URL validation, authentication, network I/O, or XML parsing fails.
pub async fn sync_caldav_events(
    config: &DavAccountConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Result<DavSyncOutcome, DavSyncError> {
    if window_end < window_start {
        return Err(DavSyncError::InvalidUrl(
            "CalDAV sync window_end must be >= window_start".to_owned(),
        ));
    }
    let caldav_url = config.resolve_caldav_url()?;
    let cfg = config.clone();

    tokio::task::spawn_blocking(move || {
        sync_caldav_blocking(&cfg, &caldav_url, window_start, window_end)
    })
    .await
    .map_err(|err| DavSyncError::TaskJoin(err.to_string()))?
}

/// Synchronizes CardDAV addressbook contacts asynchronously via RFC 6352 `REPORT`
/// (`addressbook-query`), discovering child addressbook collections via `PROPFIND` when needed.
///
/// # Errors
/// Returns [`DavSyncError`] if URL validation, authentication, network I/O, or XML parsing fails.
pub async fn sync_carddav_contacts(
    config: &DavAccountConfig,
) -> Result<DavSyncOutcome, DavSyncError> {
    let carddav_url = config.resolve_carddav_url()?;
    let cfg = config.clone();

    tokio::task::spawn_blocking(move || sync_carddav_blocking(&cfg, &carddav_url))
        .await
        .map_err(|err| DavSyncError::TaskJoin(err.to_string()))?
}

/// Runs both CalDAV and CardDAV synchronization for one configured account and merges the results.
///
/// # Errors
/// Returns [`DavSyncError`] if both CalDAV and CardDAV fail; if one succeeds and the other is
/// unavailable, records the failure in [`DavSyncOutcome::warnings`].
pub async fn sync_dav_account(
    config: &DavAccountConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Result<DavSyncOutcome, DavSyncError> {
    let cal_res = sync_caldav_events(config, window_start, window_end).await;
    let card_res = sync_carddav_contacts(config).await;

    match (cal_res, card_res) {
        (Ok(mut cal), Ok(card)) => {
            cal.contacts = card.contacts;
            cal.warnings.extend(card.warnings);
            cal.synced_at_utc = Utc::now();
            Ok(cal)
        }
        (Ok(mut cal), Err(err)) => {
            cal.warnings.push(format!("CardDAV sync skipped: {err}"));
            Ok(cal)
        }
        (Err(err), Ok(mut card)) => {
            card.warnings.push(format!("CalDAV sync skipped: {err}"));
            Ok(card)
        }
        (Err(cal_err), Err(_)) => Err(cal_err),
    }
}

/// Uploads or updates one RFC 5545 calendar event via CalDAV `PUT` with optimistic concurrency
/// (`If-None-Match: *` or `If-Match: <etag>`). Returns the new `ETag` if supplied by the server.
///
/// # Errors
/// Returns [`DavSyncError`] on validation, authentication, conflict (HTTP 412), or transport error.
pub async fn put_caldav_event(
    config: &DavAccountConfig,
    resource_url: &str,
    event: &IcsEvent,
    precondition: DavWritePrecondition,
) -> Result<Option<String>, DavSyncError> {
    let validated = validate_dav_endpoint_url(resource_url)?;
    let url_str: String = validated.into();
    let cfg = config.clone();
    let ics_body = serialize_ics_event(event, Utc::now());

    tokio::task::spawn_blocking(move || {
        let (cond_name, cond_val) = dav_precondition_header(&precondition);
        let resp = execute_dav_request(
            &cfg,
            "PUT",
            &url_str,
            &[
                ("Content-Type", "text/calendar; charset=utf-8"),
                (cond_name, cond_val.as_str()),
            ],
            &ics_body,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(DavSyncError::HttpStatus {
                status: resp.status,
                detail: summarize_body(&resp.body),
            });
        }
        Ok(resp.etag)
    })
    .await
    .map_err(|err| DavSyncError::TaskJoin(err.to_string()))?
}

/// Uploads or updates one RFC 6350 vCard 4.0 contact via CardDAV `PUT` with optimistic
/// concurrency (`If-None-Match: *` or `If-Match: <etag>`). Returns the new `ETag` if supplied.
///
/// # Errors
/// Returns [`DavSyncError`] on validation, authentication, conflict (HTTP 412), or transport error.
pub async fn put_carddav_contact(
    config: &DavAccountConfig,
    resource_url: &str,
    contact: &VCardContact,
    precondition: DavWritePrecondition,
) -> Result<Option<String>, DavSyncError> {
    let validated = validate_dav_endpoint_url(resource_url)?;
    let url_str: String = validated.into();
    let cfg = config.clone();
    let vcard_body = serialize_vcard_4(contact);

    tokio::task::spawn_blocking(move || {
        let (cond_name, cond_val) = dav_precondition_header(&precondition);
        let resp = execute_dav_request(
            &cfg,
            "PUT",
            &url_str,
            &[
                ("Content-Type", "text/vcard; charset=utf-8"),
                (cond_name, cond_val.as_str()),
            ],
            &vcard_body,
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(DavSyncError::HttpStatus {
                status: resp.status,
                detail: summarize_body(&resp.body),
            });
        }
        Ok(resp.etag)
    })
    .await
    .map_err(|err| DavSyncError::TaskJoin(err.to_string()))?
}

fn sync_caldav_blocking(
    config: &DavAccountConfig,
    caldav_url: &str,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Result<DavSyncOutcome, DavSyncError> {
    let mut warnings = Vec::new();
    let propfind_xml = build_caldav_propfind_xml();
    let propfind_resp = execute_dav_request(
        config,
        "PROPFIND",
        caldav_url,
        &[
            ("Depth", "1"),
            ("Content-Type", "application/xml; charset=utf-8"),
        ],
        &propfind_xml,
    )?;

    let calendars = if propfind_resp.status == 207 || (200..300).contains(&propfind_resp.status) {
        parse_caldav_collections_multistatus(&propfind_resp.body)
            .map_err(|err| DavSyncError::Parse(err.to_string()))?
    } else if propfind_resp.status == 405 {
        warnings.push("CalDAV server declined PROPFIND; querying endpoint directly".to_owned());
        Vec::new()
    } else {
        return Err(DavSyncError::HttpStatus {
            status: propfind_resp.status,
            detail: summarize_body(&propfind_resp.body),
        });
    };

    let report_xml = build_caldav_time_range_report_xml(window_start, window_end);
    let mut all_events = Vec::new();

    if calendars.is_empty() {
        let report_resp = execute_dav_request(
            config,
            "REPORT",
            caldav_url,
            &[
                ("Depth", "1"),
                ("Content-Type", "application/xml; charset=utf-8"),
            ],
            &report_xml,
        )?;
        if report_resp.status != 207 && !(200..300).contains(&report_resp.status) {
            return Err(DavSyncError::HttpStatus {
                status: report_resp.status,
                detail: summarize_body(&report_resp.body),
            });
        }
        let (events, parse_warns) =
            parse_caldav_report_events(caldav_url, "Calendar", &report_resp.body)?;
        all_events.extend(events);
        warnings.extend(parse_warns);
    } else {
        for cal in &calendars {
            let target_url = match resolve_dav_href(caldav_url, &cal.href) {
                Ok(u) => u,
                Err(err) => {
                    warnings.push(format!("skipped calendar `{}`: {err}", cal.display_name));
                    continue;
                }
            };
            let report_resp = match execute_dav_request(
                config,
                "REPORT",
                &target_url,
                &[
                    ("Depth", "1"),
                    ("Content-Type", "application/xml; charset=utf-8"),
                ],
                &report_xml,
            ) {
                Ok(r) => r,
                Err(err) => {
                    warnings.push(format!(
                        "could not query calendar `{}`: {err}",
                        cal.display_name
                    ));
                    continue;
                }
            };
            if report_resp.status != 207 && !(200..300).contains(&report_resp.status) {
                warnings.push(format!(
                    "calendar `{}` returned HTTP {}",
                    cal.display_name, report_resp.status
                ));
                continue;
            }
            let (events, parse_warns) =
                parse_caldav_report_events(&cal.href, &cal.display_name, &report_resp.body)?;
            all_events.extend(events);
            warnings.extend(parse_warns);
        }
    }

    Ok(DavSyncOutcome {
        calendars,
        events: all_events,
        contacts: Vec::new(),
        synced_at_utc: Utc::now(),
        warnings,
    })
}

fn sync_carddav_blocking(
    config: &DavAccountConfig,
    carddav_url: &str,
) -> Result<DavSyncOutcome, DavSyncError> {
    let mut warnings = Vec::new();
    let query_xml = build_carddav_addressbook_query_xml();
    let direct_resp = execute_dav_request(
        config,
        "REPORT",
        carddav_url,
        &[
            ("Depth", "1"),
            ("Content-Type", "application/xml; charset=utf-8"),
        ],
        &query_xml,
    )?;

    if direct_resp.status == 207 || (200..300).contains(&direct_resp.status) {
        let (contacts, parse_warns) = parse_carddav_report_contacts(&direct_resp.body)?;
        if !contacts.is_empty() {
            warnings.extend(parse_warns);
            return Ok(DavSyncOutcome {
                calendars: Vec::new(),
                events: Vec::new(),
                contacts,
                synced_at_utc: Utc::now(),
                warnings,
            });
        }
    }

    // Fall back to discovering child CardDAV addressbook collections via PROPFIND.
    let propfind_xml = build_carddav_propfind_xml();
    let propfind_resp = execute_dav_request(
        config,
        "PROPFIND",
        carddav_url,
        &[
            ("Depth", "1"),
            ("Content-Type", "application/xml; charset=utf-8"),
        ],
        propfind_xml,
    )?;
    if propfind_resp.status != 207 && !(200..300).contains(&propfind_resp.status) {
        if direct_resp.status != 207 && !(200..300).contains(&direct_resp.status) {
            return Err(DavSyncError::HttpStatus {
                status: direct_resp.status,
                detail: summarize_body(&direct_resp.body),
            });
        }
        return Ok(DavSyncOutcome {
            calendars: Vec::new(),
            events: Vec::new(),
            contacts: Vec::new(),
            synced_at_utc: Utc::now(),
            warnings,
        });
    }

    let addressbooks = parse_carddav_addressbook_hrefs(&propfind_resp.body);
    let mut all_contacts = Vec::new();
    for href in addressbooks {
        let target_url = match resolve_dav_href(carddav_url, &href) {
            Ok(u) => u,
            Err(err) => {
                warnings.push(format!("skipped addressbook `{href}`: {err}"));
                continue;
            }
        };
        let report_resp = match execute_dav_request(
            config,
            "REPORT",
            &target_url,
            &[
                ("Depth", "1"),
                ("Content-Type", "application/xml; charset=utf-8"),
            ],
            &query_xml,
        ) {
            Ok(r) => r,
            Err(err) => {
                warnings.push(format!("could not query addressbook `{href}`: {err}"));
                continue;
            }
        };
        if report_resp.status != 207 && !(200..300).contains(&report_resp.status) {
            warnings.push(format!(
                "addressbook `{href}` returned HTTP {}",
                report_resp.status
            ));
            continue;
        }
        let (contacts, parse_warns) = parse_carddav_report_contacts(&report_resp.body)?;
        all_contacts.extend(contacts);
        warnings.extend(parse_warns);
    }

    Ok(DavSyncOutcome {
        calendars: Vec::new(),
        events: Vec::new(),
        contacts: all_contacts,
        synced_at_utc: Utc::now(),
        warnings,
    })
}

struct DavHttpResponse {
    status: u16,
    etag: Option<String>,
    body: String,
}

fn execute_dav_request(
    config: &DavAccountConfig,
    method: &str,
    initial_url: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<DavHttpResponse, DavSyncError> {
    let mut current_url = validate_dav_endpoint_url(initial_url)?;
    let initial_origin = origin_key(&current_url);
    let auth_header = config.auth.authorization_header();

    for redirect_hop in 0..=MAX_DAV_REDIRECTS {
        let trust_self_signed = should_trust_self_signed_tls(
            current_url.as_str(),
            config.allow_loopback_self_signed_tls,
        );
        let agent = build_dav_agent(&current_url, trust_self_signed, config.timeout());

        let mut req_builder = ureq::http::Request::builder()
            .method(method)
            .uri(current_url.as_str())
            .header("User-Agent", DAV_USER_AGENT);

        // Never forward credentials across different origins on redirects.
        if origin_key(&current_url) == initial_origin {
            req_builder = req_builder.header("Authorization", auth_header.as_str());
        }
        for &(name, value) in headers {
            req_builder = req_builder.header(name, value);
        }

        let request = req_builder.body(body).map_err(|err| {
            DavSyncError::InvalidUrl(format!("could not build DAV request: {err}"))
        })?;

        let mut response = agent
            .run(request)
            .map_err(|err| DavSyncError::Transport(err.to_string()))?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if redirect_hop == MAX_DAV_REDIRECTS {
                return Err(DavSyncError::Transport(
                    "DAV server exceeded maximum redirect limit".to_owned(),
                ));
            }
            let Some(loc) = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(DavSyncError::HttpStatus {
                    status,
                    detail: "redirect response missing Location header".to_owned(),
                });
            };
            let next_url = resolve_dav_href(current_url.as_str(), loc)?;
            current_url = validate_dav_endpoint_url(&next_url)?;
            continue;
        }

        if status == 401 || status == 403 {
            return Err(DavSyncError::AuthenticationFailed(format!(
                "HTTP {status} from {}",
                current_url.host_str().unwrap_or("DAV host")
            )));
        }

        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let resp_body = response
            .body_mut()
            .with_config()
            .limit(MAX_DAV_RESPONSE_BYTES)
            .lossy_utf8(true)
            .read_to_string()
            .map_err(|err| DavSyncError::Transport(format!("could not read DAV body: {err}")))?;

        return Ok(DavHttpResponse {
            status,
            etag,
            body: resp_body,
        });
    }

    Err(DavSyncError::Transport(
        "DAV request did not complete".to_owned(),
    ))
}

fn build_dav_agent(url: &Url, trust_loopback_self_signed: bool, timeout: Duration) -> ureq::Agent {
    let is_loopback = is_loopback_parsed(url);
    // Security invariant: never disable TLS certificate verification for any non-loopback host.
    let tls_config = if is_loopback && trust_loopback_self_signed {
        TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .disable_verification(true)
            .build()
    } else {
        TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .build()
    };

    ureq::Agent::config_builder()
        .tls_config(tls_config)
        .https_only(!is_loopback)
        .allow_non_standard_methods(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(timeout))
        .user_agent(DAV_USER_AGENT)
        .build()
        .new_agent()
}

fn origin_key(url: &Url) -> (String, String, Option<u16>) {
    (
        url.scheme().to_ascii_lowercase(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default(),
    )
}

fn build_carddav_propfind_xml() -> &'static str {
    r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
  </D:prop>
</D:propfind>"#
}

fn require_non_empty_base(raw: Option<&str>, label: &str) -> Result<String, DavSyncError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(DavSyncError::InvalidUrl(format!("missing {label}")));
    };
    Ok(val.to_owned())
}

fn percent_encode_path_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'@') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    out
}

fn summarize_body(body: &str) -> String {
    let compact: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        "empty response".to_owned()
    } else if compact.chars().count() > 160 {
        let truncated: String = compact.chars().take(160).collect();
        format!("{truncated}...")
    } else {
        compact
    }
}

fn find_xml_open_tag(lower: &str, start: usize, local_name: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    let mut idx = start;
    while idx < bytes.len() {
        let rel = lower[idx..].find('<')?;
        let pos = idx + rel;
        let rest = &lower[pos + 1..];
        if !rest.starts_with('/') && !rest.starts_with('!') && !rest.starts_with('?') {
            let tag_end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                .unwrap_or(rest.len());
            let tag_name = &rest[..tag_end];
            let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
            if local == local_name {
                return Some(pos);
            }
        }
        idx = pos + 1;
    }
    None
}

fn find_xml_close_tag(lower: &str, start: usize, local_name: &str) -> Option<usize> {
    let mut idx = start;
    while idx < lower.len() {
        let rel = lower[idx..].find("</")?;
        let pos = idx + rel;
        let rest = &lower[pos + 2..];
        let close_gt = rest.find('>')?;
        let tag_name = rest[..close_gt].trim();
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if local == local_name {
            return Some(pos + 2 + close_gt + 1);
        }
        idx = pos + 2;
    }
    None
}

fn extract_xml_element_text<'a>(
    original: &'a str,
    lower: &str,
    local_name: &str,
) -> Option<&'a str> {
    let open_pos = find_xml_open_tag(lower, 0, local_name)?;
    let open_gt = lower[open_pos..].find('>')? + open_pos;
    if original.as_bytes().get(open_gt.saturating_sub(1)) == Some(&b'/') {
        return None;
    }
    let close_end = find_xml_close_tag(lower, open_gt + 1, local_name)?;
    let close_start = lower[open_gt + 1..close_end].rfind("</")? + open_gt + 1;
    Some(&original[open_gt + 1..close_start])
}

fn unescape_basic_xml(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<DavAccountConfig>();
    assert_send::<DavSyncOutcome>();
    assert_send::<SyncedContact>();
    assert_send::<SyncedCalendarEvent>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_presets_build_expected_caldav_and_carddav_urls() {
        let aster_cal = DavProviderPreset::AsterBridge
            .build_caldav_url("user@aster.example", None)
            .expect("aster caldav url");
        let aster_card = DavProviderPreset::AsterBridge
            .build_carddav_url("user@aster.example", None)
            .expect("aster carddav url");
        assert_eq!(aster_cal, "https://127.0.0.1:1081/caldav/");
        assert_eq!(aster_card, "https://127.0.0.1:1081/carddav/");
        assert!(DavProviderPreset::AsterBridge.defaults_to_loopback_self_signed_tls());

        let fastmail_cal = DavProviderPreset::Fastmail
            .build_caldav_url("alice@fastmail.com", None)
            .expect("fastmail caldav");
        assert_eq!(
            fastmail_cal,
            "https://caldav.fastmail.com/dav/calendars/user/alice@fastmail.com/"
        );

        let icloud_card = DavProviderPreset::ICloud
            .build_carddav_url("alice@icloud.com", None)
            .expect("icloud carddav");
        assert_eq!(icloud_card, "https://contacts.icloud.com/");

        let google_cal = DavProviderPreset::Google
            .build_caldav_url("alice@gmail.com", None)
            .expect("google caldav");
        assert_eq!(
            google_cal,
            "https://apidata.googleusercontent.com/caldav/v2/alice@gmail.com/events"
        );

        let zoho_cal = DavProviderPreset::Zoho
            .build_caldav_url("alice@zoho.com", None)
            .expect("zoho caldav");
        assert_eq!(
            zoho_cal,
            "https://calendar.zoho.com/caldav/alice@zoho.com/events/"
        );

        let mailbox_cal = DavProviderPreset::MailboxOrg
            .build_caldav_url("alice@mailbox.org", None)
            .expect("mailbox.org caldav");
        assert_eq!(mailbox_cal, "https://dav.mailbox.org/caldav/");

        let posteo_card = DavProviderPreset::Posteo
            .build_carddav_url("alice@posteo.de", None)
            .expect("posteo carddav");
        assert_eq!(
            posteo_card,
            "https://posteo.de:8843/addressbooks/alice@posteo.de/"
        );

        let nextcloud_cal = DavProviderPreset::Nextcloud
            .build_caldav_url("alice", Some("https://cloud.example.org/"))
            .expect("nextcloud caldav");
        assert_eq!(
            nextcloud_cal,
            "https://cloud.example.org/remote.php/dav/calendars/alice/"
        );

        let custom_card = DavProviderPreset::Custom
            .build_carddav_url("alice", Some("https://dav.internal.example/books/default/"))
            .expect("custom carddav");
        assert_eq!(custom_card, "https://dav.internal.example/books/default/");
    }

    #[test]
    fn self_signed_tls_trust_is_strictly_restricted_to_loopback_hosts() {
        assert!(should_trust_self_signed_tls(
            "https://127.0.0.1:1081/caldav/",
            true
        ));
        assert!(should_trust_self_signed_tls(
            "https://[::1]:1081/carddav/",
            true
        ));
        assert!(should_trust_self_signed_tls(
            "https://localhost:1081/caldav/",
            true
        ));
        assert!(!should_trust_self_signed_tls(
            "https://127.0.0.1:1081/caldav/",
            false
        ));

        // Remote hosts and lookalike hostnames must NEVER disable TLS verification.
        for remote in [
            "https://caldav.fastmail.com/",
            "https://localhost.attacker.example:1081/",
            "https://127.0.0.2:1081/",
            "https://192.168.1.50:1081/",
            "https://10.0.0.1/caldav/",
        ] {
            assert!(
                !should_trust_self_signed_tls(remote, true),
                "remote host must never allow self-signed TLS: {remote}"
            );
        }
    }

    #[test]
    fn validate_dav_endpoint_rejects_remote_plaintext_http_and_embedded_creds() {
        let err = validate_dav_endpoint_url("http://caldav.example.org/dav/")
            .expect_err("remote http must be rejected");
        assert!(matches!(err, DavSyncError::InsecureTransport(_)));

        let cred_err = validate_dav_endpoint_url("https://user:secret@caldav.example.org/dav/")
            .expect_err("embedded credentials must be rejected");
        assert!(matches!(cred_err, DavSyncError::InvalidUrl(_)));

        assert!(validate_dav_endpoint_url("https://127.0.0.1:1081/caldav/").is_ok());
    }

    #[test]
    fn dav_auth_redacts_secrets_in_debug_output() {
        let auth = DavAuth::Basic {
            username: "alice@example.org".to_owned(),
            password: "super-secret-password".to_owned(),
        };
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-password"));

        let header = auth.authorization_header();
        assert!(header.starts_with("Basic "));
    }

    #[test]
    fn parses_caldav_report_multistatus_and_isolates_malformed_events() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/caldav/work/evt-1.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"etag-evt-1"</D:getetag>
        <C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:evt-1@ecclesiamail.org
DTSTART:20261231T150000Z
DTEND:20261231T160000Z
SUMMARY:Architecture Review
LOCATION:Room 4B
END:VEVENT
END:VCALENDAR</C:calendar-data>
      </D:prop>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/caldav/work/broken.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"etag-broken"</D:getetag>
        <C:calendar-data>NOT A VALID ICS</C:calendar-data>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let (events, warnings) = parse_caldav_report_events("/caldav/work/", "Work", xml)
            .expect("caldav multistatus parses");
        assert_eq!(events.len(), 1);
        assert_eq!(warnings.len(), 1);
        assert_eq!(events[0].calendar_name, "Work");
        assert_eq!(events[0].etag.as_deref(), Some("\"etag-evt-1\""));
        assert_eq!(events[0].event.uid, "evt-1@ecclesiamail.org");
        assert_eq!(events[0].event.summary, "Architecture Review");
        assert_eq!(events[0].event.location.as_deref(), Some("Room 4B"));
    }

    #[test]
    fn parses_carddav_report_multistatus_and_addressbook_discovery() {
        let propfind_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
  <D:response>
    <D:href>/carddav/users/alice/contacts/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/><CR:addressbook/></D:resourcetype>
        <D:displayname>Contacts</D:displayname>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let books = parse_carddav_addressbook_hrefs(propfind_xml);
        assert_eq!(books, vec!["/carddav/users/alice/contacts/".to_owned()]);

        let report_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:CR="urn:ietf:params:xml:ns:carddav">
  <D:response>
    <D:href>/carddav/users/alice/contacts/bob.vcf</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"vcf-42"</D:getetag>
        <CR:address-data>BEGIN:VCARD
VERSION:4.0
UID:bob-uid-42
FN:Bob Example
N:Example;Bob;;;
EMAIL:Bob@Example.ORG
TEL:+1-555-0100
ORG:EccleSoft Labs
END:VCARD</CR:address-data>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let (contacts, warnings) =
            parse_carddav_report_contacts(report_xml).expect("carddav report parses");
        assert!(warnings.is_empty());
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].display_name(), "Bob Example");
        assert_eq!(contacts[0].primary_email(), Some("bob@example.org"));
        assert_eq!(contacts[0].etag.as_deref(), Some("\"vcf-42\""));
        assert_eq!(
            contacts[0].card.organization.as_deref(),
            Some("EccleSoft Labs")
        );
    }

    #[test]
    fn resolves_relative_dav_hrefs_against_aster_bridge_origin() {
        let resolved = resolve_dav_href(
            "https://127.0.0.1:1081/caldav/",
            "/caldav/personal/team.ics",
        )
        .expect("relative href resolves");
        assert_eq!(resolved, "https://127.0.0.1:1081/caldav/personal/team.ics");
    }
}
