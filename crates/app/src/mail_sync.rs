//! Real multi-protocol network bridge connecting `crates/app` to `crates/protocols`
//! (`ImapAdapter`, `send_via_esmtp_with_tls_config`, `JmapAdapter`, `GmailRestAdapter`,
//! `GraphEwsEasAdapter`, `Pop3Adapter`, bridgeless `ProtonDirectAdapter`, bridgeless
//! `AsterDirectAdapter`, and localhost Proton Mail Bridge / Aster Bridge transports).
//!
//! All credentials are stored AEAD-encrypted inside `VaultPool`'s `accounts.credentials_enc`
//! column as JSON-encoded [`AccountConnectionProfile`] records, zeroized on drop, and redacted
//! from `Debug` output and diagnostics.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::Utc;
use ecclesiamail_core::{
    AccountId, AccountRecord, BridgeTransportMode, MailboxRole, MessageFlags, ProviderKind,
};
use ecclesiamail_protocols::aster_direct::{
    ASTER_BRIDGE_DEFAULT_IMAP_PORT, ASTER_BRIDGE_DEFAULT_JMAP_PORT, ASTER_BRIDGE_DEFAULT_SMTP_PORT,
    AsterDeviceIdentity, AsterDirectAdapter, AsterDirectConfig, DEFAULT_ASTER_API_BASE,
};
use ecclesiamail_protocols::discovery::{
    DiscoveredAccountConfig, DiscoveredTransport, IspdbKind, TlsMode,
    build_loopback_bridge_tls_config, extract_domain, is_loopback_host, lookup_ispdb,
};
use ecclesiamail_protocols::dispatch::{EsmtpConfig, SmtpAuth, send_via_esmtp_with_tls_config};
use ecclesiamail_protocols::gmail::{DEFAULT_GMAIL_API_BASE, GmailConfig, GmailRestAdapter};
use ecclesiamail_protocols::graph_ews_eas::{
    DEFAULT_GRAPH_API_BASE, GraphEwsEasAdapter, GraphEwsEasConfig,
};
use ecclesiamail_protocols::imap::{ImapAdapter, ImapAuth, ImapConfig};
use ecclesiamail_protocols::jmap::{JmapAdapter, JmapConfig};
use ecclesiamail_protocols::pop3::{LeaveOnServerPolicy, Pop3Adapter, Pop3Config, Pop3UidlLedger};
use ecclesiamail_protocols::proton::{
    ProtonAuthClient, ProtonDirectAdapter, ProtonDirectConfig, ProtonError, ProtonSession,
};
use ecclesiamail_protocols::{
    EmailProvider, FlagChange, FlagSet, MessageFlag, OutboundMessage, ProtocolError, SendReceipt,
    SyncCursor,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::oauth_flow::{
    OAuthProviderPreset, OAuthTokenSet, builtin_oauth_client,
    refresh_oauth2_access_token_with_secret,
};
use crate::sync_worker::{
    PersistedSyncCursors, RemoteSyncMutation, prioritize_remote_mailboxes,
    push_mutation_to_provider, resolve_remote_mailbox_for_role, watch_provider_push,
};

/// Default maximum messages fetched per mailbox on an interactive sync pass.
pub const DEFAULT_SYNC_FETCH_LIMIT: usize = 30;

/// Proactive refresh threshold for Proton Direct access tokens (10 hours; Proton access tokens
/// typically expire after ~12-24 hours, so rotating proactively avoids 401 interruptions).
const PROTON_PROACTIVE_REFRESH_AGE_MS: i64 = 10 * 60 * 60 * 1000;

/// Callback invoked immediately whenever a Proton Direct session is refreshed or rotated so
/// single-use `RefreshToken` values are persisted atomically to the encrypted vault even if a
/// subsequent mailbox request fails.
pub type ProtonSessionPersistHook = Arc<dyn Fn(&StoredProtonSession) + Send + Sync>;

/// Per-account mutex registry serializing Proton Direct `/auth/v4/refresh` calls so concurrent
/// sync, test, send, or mutation tasks never race to spend the same single-use `RefreshToken`.
fn proton_account_refresh_lock(account_id: &AccountId) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let map_mutex = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(
        map.entry(account_id.as_str().to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// Returns `true` when an error message represents a temporary server rate limit rather than a
/// permanent invalid-password rejection.
#[must_use]
pub fn is_rate_limit_error_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("slow down")
        || lower.contains("rate limit")
        || lower.contains("[limit]")
        || lower.contains("too many")
        || lower.contains("try again later")
}

/// Result of a live background push / IMAP IDLE watch pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushWatchOutcome {
    /// Server reported new mail, flag updates, or expunges; trigger an incremental sync.
    Changed,
    /// Persistent IDLE/SSE watch completed its window cleanly with no changes.
    IdleTimeout,
    /// Server asked us to throttle connections; back off for at least `retry_after_secs`.
    RateLimited {
        /// Minimum cooldown interval in seconds.
        retry_after_secs: u64,
    },
    /// Transient transport or authentication failure; back off exponentially before retrying.
    Error(String),
}

/// Serializable mirror of [`ProtonSession`] kept inside the AEAD-encrypted account credential blob.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredProtonSession {
    /// Session UID sent in `x-pm-uid`.
    pub uid: String,
    /// Bearer access token.
    pub access_token: String,
    /// Refresh token.
    pub refresh_token: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Verified SRP server proof.
    pub server_proof: String,
    /// Whether this Proton account uses Two-Password Mode (`PasswordMode == 2`).
    #[serde(default)]
    pub two_password_mode: bool,
    /// Optional merged HTTP session cookies returned by Proton auth endpoints.
    #[serde(default)]
    pub session_cookies: Option<String>,
    /// Unix timestamp in milliseconds when this access token was minted or last refreshed.
    #[serde(default)]
    pub refreshed_at_ms: i64,
}

impl fmt::Debug for StoredProtonSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredProtonSession")
            .field("uid", &self.uid)
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("two_password_mode", &self.two_password_mode)
            .field("refreshed_at_ms", &self.refreshed_at_ms)
            .field(
                "session_cookies",
                &self.session_cookies.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for StoredProtonSession {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        if let Some(cookies) = &mut self.session_cookies {
            cookies.zeroize();
        }
    }
}

impl From<&ProtonSession> for StoredProtonSession {
    fn from(s: &ProtonSession) -> Self {
        Self {
            uid: s.uid.clone(),
            access_token: s.access_token.as_str().to_owned(),
            refresh_token: s.refresh_token.as_str().to_owned(),
            scopes: s.scopes.clone(),
            server_proof: s.server_proof.clone(),
            two_password_mode: s.two_password_mode,
            session_cookies: s.session_cookies.as_ref().map(|c| c.as_str().to_owned()),
            refreshed_at_ms: Utc::now().timestamp_millis(),
        }
    }
}

impl StoredProtonSession {
    /// Returns `true` when this session has a recorded timestamp and is old enough (>= 10 hours)
    /// to proactively rotate via `/auth/v4/refresh` before Proton's access token expires.
    #[must_use]
    pub fn should_proactively_refresh(&self, now_ms: i64) -> bool {
        !self.refresh_token.trim().is_empty()
            && self.refreshed_at_ms > 0
            && now_ms.saturating_sub(self.refreshed_at_ms) >= PROTON_PROACTIVE_REFRESH_AGE_MS
    }

    /// Converts this stored session back into a runtime [`ProtonSession`].
    #[must_use]
    pub fn to_runtime(&self) -> ProtonSession {
        ProtonSession {
            uid: self.uid.clone(),
            access_token: Zeroizing::new(self.access_token.clone()),
            refresh_token: Zeroizing::new(self.refresh_token.clone()),
            scopes: self.scopes.clone(),
            two_factor_pending: false,
            fido2_only: false,
            two_password_mode: self.two_password_mode,
            server_proof: self.server_proof.clone(),
            session_cookies: self.session_cookies.clone().map(Zeroizing::new),
        }
    }
}

/// Controls how an ephemeral one-time password / 2FA code entered alongside the password is
/// delivered during initial sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OtpDeliveryMode {
    /// Automatically uses Proton's dedicated `/auth/v4/2fa` step for Proton Direct, and combines
    /// `password + OTP` in one sweep for IMAP/SMTP/POP3/JMAP/Aster servers.
    #[default]
    Auto,
    /// Sends the OTP only in a separate API 2FA challenge step (Proton Direct) without altering
    /// the raw password sent to IMAP/SMTP/JMAP.
    SeparateStep,
    /// Appends the OTP directly to the password (`passwordOTP`) during login.
    AppendDirect,
    /// Appends the OTP separated by a comma (`password,OTP`, common on Duo/PAM gateways).
    AppendComma,
    /// Appends the OTP separated by a colon (`password:OTP`).
    AppendColon,
}

impl OtpDeliveryMode {
    /// All selectable OTP delivery modes in Onboarding display order.
    pub const ALL: [Self; 5] = [
        Self::Auto,
        Self::SeparateStep,
        Self::AppendDirect,
        Self::AppendComma,
        Self::AppendColon,
    ];

    /// Stable identifier used in Select items and serialization.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SeparateStep => "separate",
            Self::AppendDirect => "append",
            Self::AppendComma => "comma",
            Self::AppendColon => "colon",
        }
    }

    /// Parses a mode identifier back into an [`OtpDeliveryMode`].
    #[must_use]
    pub fn from_id(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "separate" => Self::SeparateStep,
            "append" => Self::AppendDirect,
            "comma" => Self::AppendComma,
            "colon" => Self::AppendColon,
            _ => Self::Auto,
        }
    }
}

/// Complete server connection profile and secret material sealed into `accounts.credentials_enc`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountConnectionProfile {
    /// Normalized account email address.
    pub email: String,
    /// Active protocol family.
    pub provider: ProviderKind,
    /// Inbound IMAP or POP3 hostname.
    #[serde(default)]
    pub inbound_host: Option<String>,
    /// Inbound IMAP or POP3 port (`993` / `143` / `995` / `110`).
    #[serde(default)]
    pub inbound_port: Option<u16>,
    /// Inbound TLS mode (`ImplicitTls` or `StartTls`).
    #[serde(default)]
    pub inbound_tls: Option<TlsMode>,
    /// Outbound SMTP submission hostname.
    #[serde(default)]
    pub smtp_host: Option<String>,
    /// Outbound SMTP submission port (`465` or `587`).
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// Outbound SMTP TLS mode.
    #[serde(default)]
    pub smtp_tls: Option<TlsMode>,
    /// JMAP RFC 8620 session URL.
    #[serde(default)]
    pub jmap_session_url: Option<String>,
    /// REST API root URL (Gmail / Microsoft Graph / Proton).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Optional Exchange EWS SOAP URL.
    #[serde(default)]
    pub ews_url: Option<String>,
    /// Optional Exchange ActiveSync URL.
    #[serde(default)]
    pub eas_url: Option<String>,
    /// Login username (defaults to `email` when omitted).
    #[serde(default)]
    pub username: Option<String>,
    /// Password, app-specific password, or OAuth2 bearer access token.
    #[serde(default)]
    pub secret: String,
    /// Optional separate Proton mailbox password (only needed when Proton Two-Password Mode is enabled).
    #[serde(default)]
    pub mailbox_password: Option<String>,
    /// Whether `secret` is an OAuth2 bearer token (`AUTH XOAUTH2`) rather than a password.
    #[serde(default)]
    pub use_xoauth2: bool,
    /// Optional Bring-Your-Own OAuth2 `client_id`.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    /// Optional OAuth2 Desktop `client_secret` (required by Google Cloud Desktop OAuth clients).
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
    /// Sealed OAuth2 access + refresh token bundle for silent background renewal.
    #[serde(default)]
    pub oauth_tokens: Option<OAuthTokenSet>,
    /// Cached Proton Direct session obtained via SRP-6a.
    #[serde(default)]
    pub proton_session: Option<StoredProtonSession>,
    /// Paired post-quantum Aster Mail Direct device identity (`Ed25519 + ML-KEM-768 + X25519`).
    #[serde(default)]
    pub aster_device_identity: Option<AsterDeviceIdentity>,
    /// Direct vs official localhost desktop bridge transport (`127.0.0.1`) for Proton / Aster.
    #[serde(default)]
    pub bridge_mode: BridgeTransportMode,
    /// Optional pinned SHA-256 certificate fingerprint for a localhost bridge (`127.0.0.1`).
    #[serde(default)]
    pub bridge_tls_sha256: Option<String>,
    /// Ephemeral 6-digit 2FA TOTP / OTP code used only during initial one-sweep sign-in (never stored).
    #[serde(skip_serializing, default)]
    pub two_factor_code: Option<String>,
    /// Ephemeral Proton `x-pm-human-verification-token-type` used only when retrying after visible
    /// user verification on `verify.proton.me` (never persisted to disk).
    #[serde(skip_serializing, default)]
    pub proton_hv_token_type: Option<String>,
    /// Ephemeral Proton `x-pm-human-verification-token` used only when retrying after visible
    /// user verification on `verify.proton.me` (never persisted to disk).
    #[serde(skip_serializing, default)]
    pub proton_hv_token: Option<String>,
    /// How an ephemeral OTP / 2FA code should be combined with the password during login.
    #[serde(default)]
    pub otp_delivery_mode: OtpDeliveryMode,
}

impl AccountConnectionProfile {
    /// Returns the ephemeral `(token_type, token)` pair for retrying Proton `/auth/v4` after
    /// the user completes visible human verification on `https://verify.proton.me`.
    #[must_use]
    pub fn proton_hv_pair(&self) -> Option<(&str, &str)> {
        let token = self
            .proton_hv_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let token_type = self
            .proton_hv_token_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("captcha");
        Some((token_type, token))
    }
    /// Returns the zeroizing Proton mailbox unlocking password, preferring `mailbox_password`
    /// when Two-Password Mode is configured and falling back to the primary account password.
    #[must_use]
    pub fn effective_mailbox_password(&self) -> Zeroizing<String> {
        if let Some(mb_pw) = self.mailbox_password.as_deref().filter(|s| !s.is_empty()) {
            Zeroizing::new(mb_pw.to_owned())
        } else {
            Zeroizing::new(self.secret.clone())
        }
    }
}

impl fmt::Debug for AccountConnectionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConnectionProfile")
            .field("email", &self.email)
            .field("provider", &self.provider)
            .field("bridge_mode", &self.bridge_mode)
            .field("inbound_host", &self.inbound_host)
            .field("inbound_port", &self.inbound_port)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("jmap_session_url", &self.jmap_session_url)
            .field("secret", &"[REDACTED]")
            .field(
                "mailbox_password",
                &self.mailbox_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "two_factor_code",
                &self.two_factor_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("use_xoauth2", &self.use_xoauth2)
            .finish_non_exhaustive()
    }
}

impl Drop for AccountConnectionProfile {
    fn drop(&mut self) {
        self.secret.zeroize();
        if let Some(mb_pw) = &mut self.mailbox_password {
            mb_pw.zeroize();
        }
        if let Some(sec) = &mut self.oauth_client_secret {
            sec.zeroize();
        }
        if let Some(code) = &mut self.two_factor_code {
            code.zeroize();
        }
    }
}

/// Optional manual server overrides entered by the user in the Add Account form.
#[derive(Debug, Clone, Default)]
pub struct ManualServerOverrides {
    /// Optional separate IMAP / SMTP / POP3 login username when it differs from `email`
    /// (for example EtherMail `0x...@ethermail.io` wallet login when sending from a custom alias,
    /// or corporate/university usernames).
    pub username: Option<String>,
    /// Optional separate Proton mailbox decryption password (only for Two-Password Mode).
    pub mailbox_password: Option<String>,
    /// Custom incoming server host or JMAP session URL.
    pub inbound_host: Option<String>,
    /// Custom incoming server port.
    pub inbound_port: Option<u16>,
    /// Custom outgoing SMTP server host.
    pub smtp_host: Option<String>,
    /// Custom outgoing SMTP server port.
    pub smtp_port: Option<u16>,
    /// Optional Bring-Your-Own OAuth `client_id`.
    pub oauth_client_id: Option<String>,
    /// Optional OAuth2 Desktop `client_secret` (required by Google Cloud Desktop OAuth clients).
    pub oauth_client_secret: Option<String>,
    /// Optional OAuth2 token bundle obtained via one-click browser PKCE sign-in.
    pub oauth_tokens: Option<OAuthTokenSet>,
    /// Whether the provided credential should be treated as an OAuth2 bearer token.
    pub use_xoauth2: bool,
    /// Direct vs official localhost desktop bridge mode (`127.0.0.1`).
    pub bridge_mode: BridgeTransportMode,
    /// Optional SHA-256 certificate fingerprint for localhost bridges.
    pub bridge_tls_sha256: Option<String>,
    /// Optional 6-digit TOTP / OTP 2FA code for one-sweep sign-in (ephemeral, never persisted).
    pub two_factor_code: Option<String>,
    /// How an ephemeral OTP / 2FA code should be delivered during initial sign-in.
    pub otp_delivery_mode: OtpDeliveryMode,
    /// Optional custom HTTPS API root URL (e.g., self-hosted Aster Mail instance).
    pub api_base_url: Option<String>,
    /// Optional paired post-quantum Aster Mail Direct device identity.
    pub aster_device_identity: Option<AsterDeviceIdentity>,
}

impl AccountConnectionProfile {
    /// Builds a complete [`AccountConnectionProfile`] from 5-tier discovery, embedded ISPDB
    /// defaults, and optional manual user overrides.
    #[must_use]
    pub fn build(
        email: &str,
        provider: ProviderKind,
        discovered: Option<&DiscoveredAccountConfig>,
        secret: &str,
        overrides: &ManualServerOverrides,
    ) -> Self {
        let clean_email = email.trim().to_ascii_lowercase();
        let domain = extract_domain(&clean_email)
            .unwrap_or("example.com")
            .to_owned();

        let has_oauth_tokens = overrides
            .oauth_tokens
            .as_ref()
            .is_some_and(|t| !t.access_token.is_empty());
        let use_xoauth2 = overrides.use_xoauth2 || has_oauth_tokens;

        let custom_username = overrides
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                if u.starts_with("0x") || u.starts_with("0X") {
                    u.to_ascii_lowercase()
                } else {
                    u.to_owned()
                }
            });

        let mut profile = Self {
            email: clean_email.clone(),
            provider,
            inbound_host: None,
            inbound_port: None,
            inbound_tls: Some(TlsMode::ImplicitTls),
            smtp_host: None,
            smtp_port: None,
            smtp_tls: Some(TlsMode::ImplicitTls),
            jmap_session_url: None,
            api_base_url: None,
            ews_url: None,
            eas_url: None,
            username: custom_username.or_else(|| Some(clean_email)),
            secret: overrides
                .oauth_tokens
                .as_ref()
                .map(|t| t.access_token.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| secret.trim_matches(['\r', '\n']).to_owned()),
            mailbox_password: overrides
                .mailbox_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            use_xoauth2,
            oauth_client_id: overrides
                .oauth_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            oauth_client_secret: overrides
                .oauth_client_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            oauth_tokens: overrides.oauth_tokens.clone(),
            proton_session: None,
            aster_device_identity: overrides.aster_device_identity.clone(),
            bridge_mode: overrides.bridge_mode,
            bridge_tls_sha256: overrides
                .bridge_tls_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            two_factor_code: overrides
                .two_factor_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            proton_hv_token_type: None,
            proton_hv_token: None,
            otp_delivery_mode: overrides.otp_delivery_mode,
        };

        if let Some(cfg) = discovered {
            profile.apply_discovered_transport(&cfg.transport);
        } else if let Some(entry) = lookup_ispdb(&domain) {
            profile.apply_ispdb_entry(entry);
        }

        // Apply official localhost Bridge defaults when the user chooses a Bridge transport.
        match overrides.bridge_mode {
            BridgeTransportMode::AsterBridgeJmap => {
                profile.jmap_session_url = Some(format!(
                    "https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap"
                ));
            }
            BridgeTransportMode::AsterBridgeImap => {
                profile.inbound_host = Some("127.0.0.1".to_owned());
                profile.inbound_port = Some(ASTER_BRIDGE_DEFAULT_IMAP_PORT);
                profile.inbound_tls = Some(TlsMode::StartTls);
                profile.smtp_host = Some("127.0.0.1".to_owned());
                profile.smtp_port = Some(ASTER_BRIDGE_DEFAULT_SMTP_PORT);
                profile.smtp_tls = Some(TlsMode::StartTls);
            }
            BridgeTransportMode::ProtonBridge => {
                profile.inbound_host = Some("127.0.0.1".to_owned());
                profile.inbound_port = Some(1143);
                profile.inbound_tls = Some(TlsMode::StartTls);
                profile.smtp_host = Some("127.0.0.1".to_owned());
                profile.smtp_port = Some(1025);
                profile.smtp_tls = Some(TlsMode::StartTls);
            }
            BridgeTransportMode::Direct => {}
        }

        // Fill sensible domain defaults when IMAP/POP3 hosts were not discovered.
        match profile.provider {
            ProviderKind::Imap => {
                if profile.inbound_host.is_none() {
                    profile.inbound_host = Some(format!("imap.{domain}"));
                    profile.inbound_port = Some(993);
                    profile.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                if profile.smtp_host.is_none() {
                    profile.smtp_host = Some(format!("smtp.{domain}"));
                    profile.smtp_port = Some(465);
                    profile.smtp_tls = Some(TlsMode::ImplicitTls);
                }
            }
            ProviderKind::Pop3 => {
                if profile.inbound_host.is_none() {
                    profile.inbound_host = Some(format!("pop.{domain}"));
                    profile.inbound_port = Some(995);
                    profile.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                if profile.smtp_host.is_none() {
                    profile.smtp_host = Some(format!("smtp.{domain}"));
                    profile.smtp_port = Some(465);
                    profile.smtp_tls = Some(TlsMode::ImplicitTls);
                }
            }
            ProviderKind::Jmap => {
                if profile.jmap_session_url.is_none() {
                    profile.jmap_session_url = Some(format!("https://{domain}/.well-known/jmap"));
                }
            }
            ProviderKind::Gmail => {
                if profile.api_base_url.is_none() {
                    profile.api_base_url = Some(DEFAULT_GMAIL_API_BASE.to_owned());
                }
                if !profile.use_xoauth2 {
                    if profile.inbound_host.is_none() {
                        profile.inbound_host = Some("imap.gmail.com".to_owned());
                        profile.inbound_port = Some(993);
                        profile.inbound_tls = Some(TlsMode::ImplicitTls);
                    }
                    if profile.smtp_host.is_none() {
                        profile.smtp_host = Some("smtp.gmail.com".to_owned());
                        profile.smtp_port = Some(465);
                        profile.smtp_tls = Some(TlsMode::ImplicitTls);
                    }
                }
            }
            ProviderKind::MicrosoftGraph => {
                if profile.api_base_url.is_none() {
                    profile.api_base_url = Some(DEFAULT_GRAPH_API_BASE.to_owned());
                }
                if !profile.use_xoauth2 {
                    if profile.inbound_host.is_none() {
                        profile.inbound_host = Some("outlook.office365.com".to_owned());
                        profile.inbound_port = Some(993);
                        profile.inbound_tls = Some(TlsMode::ImplicitTls);
                    }
                    if profile.smtp_host.is_none() {
                        profile.smtp_host = Some("smtp.office365.com".to_owned());
                        profile.smtp_port = Some(587);
                        profile.smtp_tls = Some(TlsMode::StartTls);
                    }
                }
            }
            ProviderKind::AsterPack if profile.bridge_mode == BridgeTransportMode::Direct => {
                if profile.api_base_url.is_none() {
                    profile.api_base_url = Some(DEFAULT_ASTER_API_BASE.to_owned());
                }
            }
            _ => {}
        }

        if let Some(base) = overrides
            .api_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            profile.api_base_url = Some(base.to_owned());
        }

        // Apply explicit manual user overrides last.
        if let Some(host) = overrides
            .inbound_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if (profile.provider == ProviderKind::Jmap
                || profile.bridge_mode == BridgeTransportMode::AsterBridgeJmap)
                && (host.starts_with("https://") || host.starts_with("http://"))
            {
                profile.jmap_session_url = Some(host.to_owned());
            } else {
                profile.inbound_host = Some(host.to_owned());
            }
        }
        if let Some(port) = overrides.inbound_port.filter(|&p| p > 0) {
            profile.inbound_port = Some(port);
            profile.inbound_tls = Some(if matches!(port, 143 | 110 | 1143) {
                TlsMode::StartTls
            } else {
                TlsMode::ImplicitTls
            });
            if profile.bridge_mode == BridgeTransportMode::AsterBridgeJmap {
                profile.jmap_session_url =
                    Some(format!("https://127.0.0.1:{port}/.well-known/jmap"));
            }
        }
        if let Some(host) = overrides
            .smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            profile.smtp_host = Some(host.to_owned());
        }
        if let Some(port) = overrides.smtp_port.filter(|&p| p > 0) {
            profile.smtp_port = Some(port);
            profile.smtp_tls = Some(if matches!(port, 587 | 25 | 1025) {
                TlsMode::StartTls
            } else {
                TlsMode::ImplicitTls
            });
        }

        profile.sanitize_profile_hosts();
        profile
    }

    /// Repairs accidental HTTPS REST API URLs (`https://gmail.googleapis.com/gmail/v1`,
    /// `https://graph.microsoft.com/v1.0`) stored in `inbound_host` / `smtp_host` so IMAP/SMTP
    /// connections always target real mail server hostnames and standard ports.
    pub fn sanitize_profile_hosts(&mut self) {
        let is_url_or_api_host = |raw: &str, api_host: &str| -> bool {
            let trimmed = raw.trim();
            trimmed.is_empty()
                || trimmed.contains("://")
                || trimmed.contains('/')
                || trimmed.eq_ignore_ascii_case(api_host)
        };
        match self.provider {
            ProviderKind::Gmail => {
                if self.api_base_url.is_none() {
                    self.api_base_url = Some(DEFAULT_GMAIL_API_BASE.to_owned());
                }
                if self
                    .inbound_host
                    .as_deref()
                    .is_none_or(|h| is_url_or_api_host(h, "gmail.googleapis.com"))
                {
                    self.inbound_host = Some("imap.gmail.com".to_owned());
                    self.inbound_port = Some(993);
                    self.inbound_tls = Some(TlsMode::ImplicitTls);
                } else if self.inbound_port == Some(443) {
                    self.inbound_port = Some(993);
                    self.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                if self
                    .smtp_host
                    .as_deref()
                    .is_none_or(|h| is_url_or_api_host(h, "gmail.googleapis.com"))
                {
                    self.smtp_host = Some("smtp.gmail.com".to_owned());
                    self.smtp_port = Some(465);
                    self.smtp_tls = Some(TlsMode::ImplicitTls);
                }
            }
            ProviderKind::MicrosoftGraph => {
                if self.api_base_url.is_none() {
                    self.api_base_url = Some(DEFAULT_GRAPH_API_BASE.to_owned());
                }
                if self
                    .inbound_host
                    .as_deref()
                    .is_none_or(|h| is_url_or_api_host(h, "graph.microsoft.com"))
                {
                    self.inbound_host = Some("outlook.office365.com".to_owned());
                    self.inbound_port = Some(993);
                    self.inbound_tls = Some(TlsMode::ImplicitTls);
                } else if self.inbound_port == Some(443) {
                    self.inbound_port = Some(993);
                    self.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                if self
                    .smtp_host
                    .as_deref()
                    .is_none_or(|h| is_url_or_api_host(h, "graph.microsoft.com"))
                {
                    self.smtp_host = Some("smtp.office365.com".to_owned());
                    self.smtp_port = Some(587);
                    self.smtp_tls = Some(TlsMode::StartTls);
                }
            }
            ProviderKind::Imap | ProviderKind::Pop3 => {
                if let Some(raw) = self.inbound_host.clone()
                    && raw.contains("://")
                    && let Ok(parsed) = url::Url::parse(&raw)
                    && let Some(h) = parsed.host_str()
                {
                    self.inbound_host = Some(h.to_owned());
                }
                if let Some(raw) = self.smtp_host.clone()
                    && raw.contains("://")
                    && let Ok(parsed) = url::Url::parse(&raw)
                    && let Some(h) = parsed.host_str()
                {
                    self.smtp_host = Some(h.to_owned());
                }
                let domain = extract_domain(&self.email).unwrap_or("");
                // Heal previously saved EtherMail profiles from closed SMTP 465 to live 587 STARTTLS.
                if (domain == "ethermail.io"
                    || self
                        .smtp_host
                        .as_deref()
                        .is_some_and(|h| h.eq_ignore_ascii_case("mail.ethermail.io")))
                    && self.smtp_port == Some(465)
                {
                    self.smtp_port = Some(587);
                    self.smtp_tls = Some(TlsMode::StartTls);
                }
                // Heal previously saved Runbox profiles from slow SMTP 587 to live 465 ImplicitTls.
                if self
                    .smtp_host
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case("mail.runbox.com"))
                    && self.smtp_port == Some(587)
                {
                    self.smtp_port = Some(465);
                    self.smtp_tls = Some(TlsMode::ImplicitTls);
                }
                // Heal previously saved personal @zoho.com / @zohomail.com profiles off org-only pro hosts.
                if matches!(domain, "zoho.com" | "zohomail.com") {
                    if self
                        .inbound_host
                        .as_deref()
                        .is_some_and(|h| h.eq_ignore_ascii_case("imappro.zoho.com"))
                    {
                        self.inbound_host = Some("imap.zoho.com".to_owned());
                    }
                    if self
                        .smtp_host
                        .as_deref()
                        .is_some_and(|h| h.eq_ignore_ascii_case("smtppro.zoho.com"))
                    {
                        self.smtp_host = Some("smtp.zoho.com".to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    fn apply_discovered_transport(&mut self, transport: &DiscoveredTransport) {
        match transport {
            DiscoveredTransport::ImapSmtp {
                imap_host,
                imap_port,
                imap_tls,
                smtp_host,
                smtp_port,
                smtp_tls,
            } => {
                self.inbound_host = Some(imap_host.clone());
                self.inbound_port = Some(*imap_port);
                self.inbound_tls = Some(*imap_tls);
                self.smtp_host = Some(smtp_host.clone());
                self.smtp_port = Some(*smtp_port);
                self.smtp_tls = Some(*smtp_tls);
            }
            DiscoveredTransport::Pop3Smtp {
                pop3_host,
                pop3_port,
                pop3_tls,
                smtp_host,
                smtp_port,
                smtp_tls,
            } => {
                self.inbound_host = Some(pop3_host.clone());
                self.inbound_port = Some(*pop3_port);
                self.inbound_tls = Some(*pop3_tls);
                self.smtp_host = Some(smtp_host.clone());
                self.smtp_port = Some(*smtp_port);
                self.smtp_tls = Some(*smtp_tls);
            }
            DiscoveredTransport::Jmap { session_url } => {
                self.jmap_session_url = Some(session_url.clone());
            }
            DiscoveredTransport::GmailRest { api_base_url } => {
                self.api_base_url = Some(api_base_url.clone());
            }
            DiscoveredTransport::MicrosoftGraph { api_base_url } => {
                self.api_base_url = Some(api_base_url.clone());
            }
            DiscoveredTransport::ExchangeEwsEas { ews_url, eas_url } => {
                self.ews_url = ews_url.clone();
                self.eas_url = eas_url.clone();
            }
            DiscoveredTransport::ProtonDirect { api_base_url } => {
                self.api_base_url = Some(api_base_url.clone());
            }
            _ => {}
        }
    }

    fn apply_ispdb_entry(&mut self, entry: &ecclesiamail_protocols::discovery::IspdbEntry) {
        match entry.kind {
            IspdbKind::Jmap => {
                self.jmap_session_url = Some(entry.inbound_host.to_owned());
            }
            IspdbKind::GmailRest | IspdbKind::MicrosoftGraph | IspdbKind::ProtonDirect => {
                self.api_base_url = Some(entry.inbound_host.to_owned());
            }
            IspdbKind::ImapSmtp => {
                self.inbound_host = Some(entry.inbound_host.to_owned());
                self.inbound_port = Some(entry.inbound_port);
                self.inbound_tls = Some(entry.inbound_tls);
                if !entry.smtp_host.is_empty() {
                    self.smtp_host = Some(entry.smtp_host.to_owned());
                    self.smtp_port = Some(entry.smtp_port);
                    self.smtp_tls = Some(entry.smtp_tls);
                }
            }
            _ => {}
        }
    }

    /// Decodes a stored `accounts.credentials_enc` payload into an [`AccountConnectionProfile`],
    /// supporting both JSON profiles and legacy raw-password byte slices.
    #[must_use]
    pub fn decode_from_vault_bytes(
        email: &str,
        provider: ProviderKind,
        raw: Option<&[u8]>,
    ) -> Self {
        if let Some(bytes) = raw {
            if let Ok(mut profile) = serde_json::from_slice::<Self>(bytes) {
                profile.sanitize_profile_hosts();
                return profile;
            }
            let legacy_secret = String::from_utf8_lossy(bytes).into_owned();
            return Self::build(
                email,
                provider,
                None,
                &legacy_secret,
                &ManualServerOverrides::default(),
            );
        }
        Self::build(email, provider, None, "", &ManualServerOverrides::default())
    }

    /// Serializes this connection profile into a zeroizing JSON byte buffer for sealed storage.
    #[must_use]
    pub fn encode_to_vault_bytes(&self) -> Option<Zeroizing<Vec<u8>>> {
        serde_json::to_vec(self).ok().map(Zeroizing::new)
    }

    fn effective_username(&self) -> String {
        let raw = self
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.email.trim());
        if raw.starts_with("0x") || raw.starts_with("0X") {
            raw.to_ascii_lowercase()
        } else {
            raw.to_owned()
        }
    }

    /// Returns the zeroizing login secret for password-based protocols, combining any ephemeral
    /// one-time code according to [`OtpDeliveryMode`] while leaving OAuth2 tokens and Proton
    /// Direct separate-step SRP logins untouched.
    #[must_use]
    pub fn effective_login_secret(&self) -> Zeroizing<String> {
        if self.use_xoauth2 {
            return Zeroizing::new(self.secret.clone());
        }
        let Some(otp) = self
            .two_factor_code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        else {
            return Zeroizing::new(self.secret.clone());
        };
        match self.otp_delivery_mode {
            OtpDeliveryMode::SeparateStep => Zeroizing::new(self.secret.clone()),
            OtpDeliveryMode::Auto => {
                if self.provider == ProviderKind::ProtonDirect
                    && self.bridge_mode == BridgeTransportMode::Direct
                {
                    Zeroizing::new(self.secret.clone())
                } else {
                    Zeroizing::new(format!("{}{otp}", self.secret))
                }
            }
            OtpDeliveryMode::AppendDirect => Zeroizing::new(format!("{}{otp}", self.secret)),
            OtpDeliveryMode::AppendComma => Zeroizing::new(format!("{},{otp}", self.secret)),
            OtpDeliveryMode::AppendColon => Zeroizing::new(format!("{}:{otp}", self.secret)),
        }
    }

    /// Returns the wire password for IMAP/SMTP `LOGIN` / `AUTH PLAIN`, removing accidental
    /// pasted CR/LF line breaks, automatically stripping decorative copy-paste spaces from
    /// 16-character provider App Passwords (`"abcd efgh ijkl mnop"` -> `"abcdefghijklmnop"`), and
    /// trimming outer whitespace on Apple iCloud (`xxxx-xxxx-xxxx-xxxx`) and Fastmail (`fmu1-...`)
    /// tokens while preserving intentional spaces inside custom passphrases.
    #[must_use]
    pub fn normalized_imap_smtp_password(&self) -> Zeroizing<String> {
        let raw = self.effective_login_secret();
        if self.use_xoauth2 {
            return raw;
        }
        let cleaned = raw.trim_matches(['\r', '\n']);
        let domain = extract_domain(&self.email).unwrap_or("");
        let strips_app_password_spaces = self.provider == ProviderKind::Gmail
            || matches!(
                domain,
                "gmail.com"
                    | "googlemail.com"
                    | "yahoo.com"
                    | "ymail.com"
                    | "rocketmail.com"
                    | "yahoo.co.uk"
                    | "yahoo.fr"
                    | "yahoo.de"
                    | "aol.com"
                    | "aim.com"
                    | "verizon.net"
                    | "att.net"
                    | "sbcglobal.net"
                    | "bellsouth.net"
                    | "sky.com"
                    | "fastmail.com"
                    | "fastmail.fm"
                    | "fastmail.org"
                    | "messagingengine.com"
                    | "zoho.com"
                    | "zohomail.com"
                    | "zoho.eu"
                    | "zoho.in"
                    | "zoho.com.au"
                    | "yandex.com"
                    | "yandex.ru"
                    | "ya.ru"
                    | "qq.com"
                    | "foxmail.com"
                    | "163.com"
                    | "126.com"
            );
        let trimmed = cleaned.trim();
        if strips_app_password_spaces
            && trimmed.contains(' ')
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ' ')
        {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.len() == 16 {
                return Zeroizing::new(compact);
            }
        }
        if matches!(
            domain,
            "icloud.com"
                | "me.com"
                | "mac.com"
                | "fastmail.com"
                | "fastmail.fm"
                | "fastmail.org"
                | "messagingengine.com"
        ) {
            return Zeroizing::new(trimmed.to_owned());
        }
        Zeroizing::new(cleaned.to_owned())
    }
}

/// Checks whether a provider explicitly forbids combining a normal account password with a 6-digit
/// 2FA OTP code over IMAP/SMTP (Gmail, Yahoo/AOL, Outlook/Hotmail, iCloud) and returns an
/// immediate, actionable plain-language guide before attempting a doomed `LOGIN`.
pub fn validate_otp_provider_compatibility(
    profile: &AccountConnectionProfile,
) -> Result<(), String> {
    if profile.use_xoauth2 {
        return Ok(());
    }
    let has_otp = profile
        .two_factor_code
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty());
    if !has_otp {
        return Ok(());
    }
    let domain = extract_domain(&profile.email).unwrap_or("");
    if profile.provider == ProviderKind::Gmail || matches!(domain, "gmail.com" | "googlemail.com") {
        return Err(
            "Gmail does not accept your normal Google password + 2FA OTP code over IMAP. Click 'Sign in with Browser (OAuth2)' or generate a 16-character Google App Password (https://myaccount.google.com/apppasswords) and leave the OTP box empty."
                .to_owned(),
        );
    }
    if matches!(
        domain,
        "yahoo.com"
            | "ymail.com"
            | "rocketmail.com"
            | "yahoo.co.uk"
            | "yahoo.fr"
            | "yahoo.de"
            | "aol.com"
    ) {
        return Err(
            "Yahoo Mail does not accept your normal Yahoo password + 2FA OTP code over IMAP. Click 'Get App Password' to generate a 16-character Yahoo App Password (https://login.yahoo.com/myaccount/security/app-password/) and leave the OTP box empty."
                .to_owned(),
        );
    }
    if profile.provider == ProviderKind::MicrosoftGraph
        || matches!(
            domain,
            "outlook.com" | "hotmail.com" | "live.com" | "msn.com" | "passport.com"
        )
    {
        return Err(
            "Microsoft disabled basic password + OTP login on Outlook/Hotmail. Click 'Sign in with Browser (OAuth2)' to sign in with your Microsoft account."
                .to_owned(),
        );
    }
    if matches!(domain, "icloud.com" | "me.com" | "mac.com") {
        return Err(
            "iCloud Mail requires an Apple app-specific password (https://account.apple.com/account/manage) with the OTP box left empty."
                .to_owned(),
        );
    }
    Ok(())
}

fn provider_auth_hint(profile: &AccountConnectionProfile) -> Option<&'static str> {
    if profile.use_xoauth2 {
        return None;
    }
    let domain = extract_domain(&profile.email).unwrap_or("");
    if profile.provider == ProviderKind::Gmail || matches!(domain, "gmail.com" | "googlemail.com") {
        return Some(
            "Tip: Gmail requires either Browser OAuth2 sign-in or a 16-character Google App Password (not your normal Google password) with 2-Step Verification enabled.",
        );
    }
    if matches!(
        domain,
        "yahoo.com"
            | "ymail.com"
            | "rocketmail.com"
            | "yahoo.co.uk"
            | "yahoo.fr"
            | "yahoo.de"
            | "aol.com"
    ) {
        return Some(
            "Tip: Yahoo Mail requires a 16-character Yahoo App Password (Account Security -> Generate app password), not your regular Yahoo login password.",
        );
    }
    if profile.provider == ProviderKind::MicrosoftGraph
        || matches!(
            domain,
            "outlook.com" | "hotmail.com" | "live.com" | "msn.com" | "passport.com"
        )
    {
        return Some(
            "Tip: Outlook and Hotmail require Browser OAuth2 sign-in (Microsoft retired basic password IMAP login).",
        );
    }
    if matches!(domain, "icloud.com" | "me.com" | "mac.com") {
        return Some(
            "Tip: iCloud Mail requires an Apple app-specific password (xxxx-xxxx-xxxx-xxxx) generated at account.apple.com.",
        );
    }
    if domain == "ethermail.io" {
        return Some(
            "Tip: For EtherMail IMAP/SMTP (mail.ethermail.io:993 / 587 STARTTLS), log into https://ethermail.io, open Settings -> Email Preferences -> Email Encryption, turn default encryption Off, set your personal IMAP password, and sign in with your full @ethermail.io address (alias or 0x wallet address).",
        );
    }
    if matches!(
        domain,
        "fastmail.com" | "fastmail.fm" | "fastmail.org" | "messagingengine.com"
    ) || profile
        .jmap_session_url
        .as_deref()
        .is_some_and(|u| u.contains("fastmail.com"))
    {
        return Some(
            "Tip: Fastmail accepts either a JMAP API Token (fmu1-...) or a 16-character Fastmail App Password created in Settings -> Privacy & Security -> Integrations.",
        );
    }
    if matches!(
        domain,
        "zoho.com" | "zohomail.com" | "zoho.eu" | "zoho.in" | "zoho.com.au"
    ) {
        return Some(
            "Tip: Enable IMAP Access in Zoho Mail (Settings -> Mail Accounts -> IMAP Access). If 2FA is enabled, generate an App-Specific Password at accounts.zoho.com; custom domain accounts use imappro.zoho.com.",
        );
    }
    if matches!(
        domain,
        "gmx.com" | "gmx.net" | "gmx.de" | "web.de" | "mail.com" | "email.com" | "usa.com"
    ) {
        return Some(
            "Tip: GMX, WEB.DE, and Mail.com disable IMAP by default. Enable POP3 & IMAP access inside your webmail Settings -> Email -> POP3/IMAP first.",
        );
    }
    if matches!(domain, "yandex.com" | "yandex.ru" | "ya.ru") {
        return Some(
            "Tip: Enable IMAP in Yandex Mail (All settings -> Email clients) and use a Yandex App Password created at id.yandex.com/security/app-passwords.",
        );
    }
    if matches!(domain, "mail.ru" | "bk.ru" | "inbox.ru" | "list.ru") {
        return Some(
            "Tip: Mail.ru requires an External App Password created at account.mail.ru/user/2-step-auth/passwords/.",
        );
    }
    if matches!(domain, "qq.com" | "foxmail.com" | "163.com" | "126.com") {
        return Some(
            "Tip: Enable IMAP/SMTP in webmail Settings and paste the 16-character Authorization Code instead of your regular login password.",
        );
    }
    if matches!(
        domain,
        "att.net" | "sbcglobal.net" | "bellsouth.net" | "sky.com"
    ) {
        return Some(
            "Tip: AT&T and Sky Mail require a 16-character Secure Mail Key / App Password generated in your account security settings.",
        );
    }
    if matches!(domain, "rediffmail.com" | "rediffmailpro.com") {
        return Some(
            "Tip: Free Rediffmail accounts restrict IMAP; switch protocol to POP3 (pop.rediffmail.com:995) or use a Rediffmail Pro IMAP account.",
        );
    }
    None
}

/// Returns `true` when a Fastmail JMAP profile was given a non-OAuth2 App Password (rather than a
/// `fmu1-...` JMAP API token), so EcclesiaMail can seamlessly route to `imap.fastmail.com:993`
/// without failing with JMAP HTTP 401.
#[must_use]
pub fn is_fastmail_app_password_profile(profile: &AccountConnectionProfile) -> bool {
    if profile.provider != ProviderKind::Jmap || profile.use_xoauth2 {
        return false;
    }
    let is_fastmail = profile
        .jmap_session_url
        .as_deref()
        .is_some_and(|u| u.to_ascii_lowercase().contains("fastmail.com"))
        || matches!(
            extract_domain(&profile.email).unwrap_or(""),
            "fastmail.com" | "fastmail.fm" | "fastmail.org" | "messagingengine.com"
        );
    let trimmed = profile.secret.trim();
    is_fastmail && !trimmed.is_empty() && !trimmed.starts_with("fmu1-")
}

fn fastmail_imap_fallback_profile(profile: &AccountConnectionProfile) -> AccountConnectionProfile {
    let mut imap_profile = profile.clone();
    imap_profile.provider = ProviderKind::Imap;
    imap_profile.inbound_host = Some("imap.fastmail.com".to_owned());
    imap_profile.inbound_port = Some(993);
    imap_profile.inbound_tls = Some(TlsMode::ImplicitTls);
    if imap_profile.smtp_host.is_none() {
        imap_profile.smtp_host = Some("smtp.fastmail.com".to_owned());
        imap_profile.smtp_port = Some(465);
        imap_profile.smtp_tls = Some(TlsMode::ImplicitTls);
    }
    imap_profile
}

fn format_provider_protocol_error(
    profile: &AccountConnectionProfile,
    err: &ProtocolError,
) -> String {
    let base = plain_protocol_error(err);
    if matches!(err, ProtocolError::AuthenticationFailed(_))
        && let Some(hint) = provider_auth_hint(profile)
    {
        return format!("{base} {hint}");
    }
    base
}

/// One raw RFC 5322 message downloaded during a live remote sync pass.
#[derive(Debug, Clone)]
pub struct FetchedRemoteMessage {
    /// Server-native message identifier.
    pub remote_id: String,
    /// Remote mailbox identifier (used for bidirectional flag/move pushback).
    pub remote_mailbox_id: String,
    /// Optional server UID.
    pub remote_uid: Option<u64>,
    /// Target local mailbox role.
    pub mailbox_role: MailboxRole,
    /// Optional custom remote folder display name when `mailbox_role == MailboxRole::Custom`.
    pub custom_folder_name: Option<String>,
    /// Canonical RFC 5322 `Message-ID`.
    pub canonical_msg_id: String,
    /// Mapped message status flags.
    pub flags: MessageFlags,
    /// Complete raw RFC 5322 wire bytes.
    pub raw_rfc5322: Vec<u8>,
}

/// Result of syncing one external account on the background Tokio runtime.
#[derive(Debug, Clone)]
pub struct SyncAccountOutcome {
    /// Account that was synced.
    pub account_id: AccountId,
    /// Account email address.
    pub account_email: String,
    /// Newly downloaded raw RFC 5322 messages.
    pub fetched: Vec<FetchedRemoteMessage>,
    /// Updated per-mailbox delta cursors to persist in `VaultPool` (only for mailboxes where
    /// every unseen message in the delta was fetched cleanly).
    pub updated_cursors: Vec<SyncCursor>,
    /// Remote mailboxes whose cursors caught up completely in this pass so temporary catch-up ID
    /// sets can be cleared.
    pub completed_mailboxes: Vec<String>,
    /// `(remote_mailbox_id, remote_id)` pairs that were successfully fetched in this pass so
    /// partial multi-pass catch-ups never re-download or skip messages.
    pub fetched_remote_ids: Vec<(String, String)>,
    /// Remote server flag changes (`(remote_mailbox_id, FlagChange)`) received via delta sync
    /// for bidirectional reconciliation into the local vault.
    pub flag_changes: Vec<(String, FlagChange)>,
    /// Remote server message removals (`(remote_mailbox_id, remote_id)`) received via delta sync
    /// (QRESYNC `VANISHED`, JMAP `destroyed`, Gmail `messagesDeleted`) to unlink locally.
    pub vanished_ids: Vec<(String, String)>,
    /// Custom remote folder names discovered on the mail server.
    pub discovered_folders: Vec<String>,
    /// Refreshed Proton session tokens to persist when SRP login or refresh ran.
    pub updated_proton_session: Option<StoredProtonSession>,
    /// Refreshed Aster Mail Direct device identity tokens to persist when device login ran.
    pub updated_aster_device_identity: Option<AsterDeviceIdentity>,
    /// Silently renewed OAuth2 token bundle to persist when refresh succeeded.
    pub updated_oauth_tokens: Option<OAuthTokenSet>,
    /// Updated POP3 `UIDL` ledger recording only messages actually downloaded in this pass.
    pub updated_pop3_ledger: Option<Pop3UidlLedger>,
}

/// Returns a clear, human-friendly provider label suitable for Settings and badges.
#[must_use]
pub const fn provider_display_label(provider: ProviderKind) -> &'static str {
    match provider {
        ProviderKind::LocalOnly => "On this computer only",
        ProviderKind::Imap => "IMAP + SMTP",
        ProviderKind::Jmap => "JMAP",
        ProviderKind::Gmail => "Gmail",
        ProviderKind::MicrosoftGraph => "Microsoft 365",
        ProviderKind::ExchangeEws => "Exchange (EWS)",
        ProviderKind::ExchangeEas => "Exchange (ActiveSync)",
        ProviderKind::Pop3 => "POP3 + SMTP",
        ProviderKind::ProtonDirect => "Proton Mail",
        ProviderKind::AsterPack => "Aster Mail",
        ProviderKind::TutaPack => "Tuta",
    }
}

/// Converts a [`ProtocolError`] into a plain-language diagnostic safe to show in the UI.
#[must_use]
pub fn plain_protocol_error(err: &ProtocolError) -> String {
    match err {
        ProtocolError::AuthenticationFailed(detail) => {
            let clean: String = detail
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                "Sign-in was refused by the mail server. Check your password, app password, or token."
                    .to_owned()
            } else {
                let excerpt: String = trimmed.chars().take(160).collect();
                format!("Sign-in was refused by the mail server ({excerpt}).")
            }
        }
        ProtocolError::RateLimited { .. } => {
            "The mail server asked us to slow down. Please try again in a moment.".to_owned()
        }
        ProtocolError::Transport(detail) => {
            format!("Could not reach the mail server ({detail}).")
        }
        ProtocolError::LintFailed(detail) => {
            format!("Message check failed before sending: {detail}")
        }
        ProtocolError::Proton(perr) => plain_proton_error(perr),
        other => other.to_string(),
    }
}

fn plain_proton_error(err: &ProtonError) -> String {
    match err {
        ProtonError::EntitlementRequired { required_plan, .. } => {
            format!(
                "Proton Mail direct sign-in requires a paid Proton plan ({required_plan}). If you use Proton Mail Bridge on this computer, edit the account and switch to Proton Mail Bridge (127.0.0.1:1143)."
            )
        }
        ProtonError::HumanVerificationRequired {
            verification_url, ..
        } => format!(
            "Proton asked for human verification. Complete verification at {verification_url} or switch to Proton Mail Bridge (127.0.0.1:1143)."
        ),
        ProtonError::TwoFactorRequired => {
            "Proton Mail two-factor authentication (2FA) is required. Enter your 6-digit authenticator code and try again."
                .to_owned()
        }
        ProtonError::KeyringLocked(detail) => format!(
            "Could not unlock your Proton Mail OpenPGP mailbox key ({detail}). Check your Proton password (or switch to Proton Mail Bridge if you use Two-Password Mode)."
        ),
        ProtonError::AuthenticationFailed(_) | ProtonError::ServerProofMismatch => {
            let suffix = match err {
                ProtonError::AuthenticationFailed(d) if !d.trim().is_empty() => {
                    format!(" ({d})")
                }
                _ => String::new(),
            };
            format!(
                "Proton Mail direct sign-in was refused{suffix}. Check your password/2FA code, or switch this account to Proton Mail Bridge (127.0.0.1:1143) with your Bridge password."
            )
        }
        ProtonError::ApiError { code: 401, .. } => {
            "Your Proton Mail session expired and could not be renewed automatically. Click Reconnect to sign in again."
                .to_owned()
        }
        other => format!(
            "{other}. Tip: For full Proton Mail desktop sync, edit this account and select Proton Mail Bridge (127.0.0.1:1143)."
        ),
    }
}

fn map_proto_flags(flags: &FlagSet) -> MessageFlags {
    let mut out = MessageFlags::empty();
    if flags.contains(MessageFlag::Seen) {
        out.insert(MessageFlags::SEEN);
    }
    if flags.contains(MessageFlag::Answered) {
        out.insert(MessageFlags::ANSWERED);
    }
    if flags.contains(MessageFlag::Flagged) {
        out.insert(MessageFlags::FLAGGED);
    }
    if flags.contains(MessageFlag::Deleted) {
        out.insert(MessageFlags::DELETED);
    }
    if flags.contains(MessageFlag::Draft) {
        out.insert(MessageFlags::DRAFT);
    }
    out
}

async fn ensure_fresh_oauth_token(
    provider: ProviderKind,
    profile: &mut AccountConnectionProfile,
) -> Result<Option<OAuthTokenSet>, String> {
    let Some(tok) = profile.oauth_tokens.clone() else {
        return Ok(None);
    };
    let now_ms = Utc::now().timestamp_millis();
    if !tok.is_expired_or_soon(now_ms) {
        if profile.secret.is_empty() && !tok.access_token.is_empty() {
            profile.secret = tok.access_token.clone();
        }
        return Ok(None);
    }
    let Some(refresh_token) = tok
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let domain = extract_domain(&profile.email).unwrap_or("");
    let preset = match provider {
        ProviderKind::Gmail => OAuthProviderPreset::Gmail,
        ProviderKind::MicrosoftGraph | ProviderKind::ExchangeEws | ProviderKind::ExchangeEas => {
            OAuthProviderPreset::Microsoft
        }
        _ if matches!(
            domain,
            "yahoo.com" | "ymail.com" | "rocketmail.com" | "yahoo.co.uk" | "yahoo.fr" | "yahoo.de"
        ) =>
        {
            OAuthProviderPreset::Yahoo
        }
        _ => OAuthProviderPreset::Fastmail,
    };
    let builtin = builtin_oauth_client(preset);
    let Some(client_id) = profile
        .oauth_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| builtin.map(|(id, _)| id))
    else {
        return Ok(None);
    };
    let client_secret = profile
        .oauth_client_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| builtin.and_then(|(_, sec)| sec));
    let token_url = tok.token_url.as_deref().unwrap_or(preset.token_url());
    let refreshed =
        refresh_oauth2_access_token_with_secret(token_url, client_id, client_secret, refresh_token)
            .await?;
    profile.secret = refreshed.access_token.clone();
    profile.use_xoauth2 = true;
    profile.oauth_tokens = Some(refreshed.clone());
    Ok(Some(refreshed))
}

struct ProviderSyncBatch {
    fetched: Vec<FetchedRemoteMessage>,
    updated_cursors: Vec<SyncCursor>,
    completed_mailboxes: Vec<String>,
    fetched_remote_ids: Vec<(String, String)>,
    flag_changes: Vec<(String, FlagChange)>,
    vanished_ids: Vec<(String, String)>,
    discovered_folders: Vec<String>,
}

async fn sync_via_provider(
    provider: &dyn EmailProvider,
    account_id: &AccountId,
    cursors: &PersistedSyncCursors,
    max_messages: usize,
    max_custom_folders: usize,
) -> Result<ProviderSyncBatch, String> {
    let empty_known: HashMap<MailboxRole, HashSet<u32>> = HashMap::new();
    sync_via_provider_with_known_uids(
        provider,
        account_id,
        cursors,
        &empty_known,
        max_messages,
        max_custom_folders,
    )
    .await
}

fn is_uid_locally_known(
    known_remote_uids: &HashMap<MailboxRole, HashSet<u32>>,
    role: MailboxRole,
    remote_uid: Option<u64>,
) -> bool {
    let Some(uid_u32) = remote_uid.and_then(|u| u32::try_from(u).ok()) else {
        return false;
    };
    known_remote_uids
        .get(&role)
        .is_some_and(|set| set.contains(&uid_u32))
}

async fn sync_via_provider_with_known_uids(
    provider: &dyn EmailProvider,
    account_id: &AccountId,
    cursors: &PersistedSyncCursors,
    known_remote_uids: &HashMap<MailboxRole, HashSet<u32>>,
    max_messages: usize,
    max_custom_folders: usize,
) -> Result<ProviderSyncBatch, String> {
    let mailboxes = provider
        .list_mailboxes()
        .await
        .map_err(|e| plain_protocol_error(&e))?;

    let targets = prioritize_remote_mailboxes(&mailboxes, max_custom_folders);
    let mut discovered_folders = Vec::new();
    for (_, _, custom_name) in &targets {
        if let Some(name) = custom_name
            && !name.trim().is_empty()
            && !discovered_folders
                .iter()
                .any(|n: &String| n.eq_ignore_ascii_case(name))
        {
            discovered_folders.push(name.clone());
        }
    }

    let mut fetched = Vec::new();
    let mut updated_cursors = Vec::new();
    let mut completed_mailboxes = Vec::new();
    let mut fetched_remote_ids = Vec::new();
    let mut flag_changes = Vec::new();
    let mut vanished_ids = Vec::new();
    for (mb_id, role, custom_folder_name) in targets {
        if fetched.len() >= max_messages {
            break;
        }
        let cursor = cursors.get_cursor(account_id, &mb_id);
        let delta = match provider.sync_delta(&cursor).await {
            Ok(d) => d,
            Err(err) => {
                if role == MailboxRole::Inbox {
                    return Err(plain_protocol_error(&err));
                }
                log::warn!("skipping folder {mb_id} during sync: {err}");
                continue;
            }
        };

        for change in delta.flag_changes {
            flag_changes.push((mb_id.clone(), change));
        }
        for gone in delta.vanished_ids {
            vanished_ids.push((mb_id.clone(), gone));
        }

        // Exclude items already downloaded during an earlier partial pass or already present in
        // local SQLite (`known_remote_uids`), and sort newest-first so latest mail arrives first.
        let mut unseen: Vec<_> = delta
            .upserted
            .into_iter()
            .filter(|env| {
                !cursors.is_remote_id_fetched(account_id, &mb_id, &env.remote_id)
                    && !is_uid_locally_known(known_remote_uids, role, env.remote_uid)
            })
            .collect();
        unseen.sort_by(|a, b| {
            b.remote_uid
                .cmp(&a.remote_uid)
                .then_with(|| b.date.cmp(&a.date))
                .then_with(|| b.remote_id.cmp(&a.remote_id))
        });

        let total_unseen = unseen.len();
        let remaining = max_messages.saturating_sub(fetched.len());
        let batch_envs: Vec<_> = unseen.into_iter().take(remaining).collect();
        let mut fetched_in_mb = 0usize;
        let mut had_fetch_error = false;

        if !batch_envs.is_empty() {
            let batch_ids: Vec<String> = batch_envs.iter().map(|e| e.remote_id.clone()).collect();
            let env_by_id: HashMap<String, _> = batch_envs
                .into_iter()
                .map(|e| (e.remote_id.clone(), e))
                .collect();

            match provider.fetch_messages_batch(&mb_id, &batch_ids).await {
                Ok(batch_results) => {
                    for (remote_id, msg_res) in batch_results {
                        let Some(env) = env_by_id.get(&remote_id) else {
                            continue;
                        };
                        match msg_res {
                            Ok(raw_msg) => {
                                fetched_remote_ids.push((mb_id.clone(), env.remote_id.clone()));
                                fetched.push(FetchedRemoteMessage {
                                    remote_id: env.remote_id.clone(),
                                    remote_mailbox_id: mb_id.clone(),
                                    remote_uid: env.remote_uid,
                                    mailbox_role: role,
                                    custom_folder_name: custom_folder_name.clone(),
                                    canonical_msg_id: env.canonical_msg_id.clone(),
                                    flags: map_proto_flags(&env.flags),
                                    raw_rfc5322: raw_msg.raw_rfc5322,
                                });
                                fetched_in_mb += 1;
                            }
                            Err(err) => {
                                had_fetch_error = true;
                                log::warn!(
                                    "retrying message {} on next sync: {err}",
                                    env.remote_id
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    had_fetch_error = true;
                    log::warn!("batch fetch failed for folder {mb_id}: {err}");
                }
            }
        }

        // Advance the incremental cursor ONLY when every unseen message in this delta was
        // downloaded cleanly; never skip unfetched or transiently failed items.
        if !had_fetch_error && fetched_in_mb == total_unseen && !delta.has_more {
            updated_cursors.push(delta.next_cursor);
            completed_mailboxes.push(mb_id);
        }
    }
    Ok(ProviderSyncBatch {
        fetched,
        updated_cursors,
        completed_mailboxes,
        fetched_remote_ids,
        flag_changes,
        vanished_ids,
        discovered_folders,
    })
}

/// Synchronizes all prioritized IMAP folders (`LIST` + per-folder `SELECT`/`sync_delta` +
/// pipelined `fetch_messages_batch`) over ONE single authenticated TCP+TLS [`ImapSyncSession`],
/// collapsing 15-25 network handshakes into a single round-trip handshake.
async fn sync_via_imap_session(
    adapter: &ImapAdapter,
    account_id: &AccountId,
    cursors: &PersistedSyncCursors,
    known_remote_uids: &HashMap<MailboxRole, HashSet<u32>>,
    max_messages: usize,
    max_custom_folders: usize,
) -> Result<ProviderSyncBatch, String> {
    let mut session = adapter
        .open_sync_session()
        .await
        .map_err(|e| plain_protocol_error(&e))?;

    let mailboxes = match session.list_mailboxes().await {
        Ok(mbs) => mbs,
        Err(err) => {
            session.logout().await;
            return Err(plain_protocol_error(&err));
        }
    };

    let targets = prioritize_remote_mailboxes(&mailboxes, max_custom_folders);
    let mut discovered_folders = Vec::new();
    for (_, _, custom_name) in &targets {
        if let Some(name) = custom_name
            && !name.trim().is_empty()
            && !discovered_folders
                .iter()
                .any(|n: &String| n.eq_ignore_ascii_case(name))
        {
            discovered_folders.push(name.clone());
        }
    }

    let mut fetched = Vec::new();
    let mut updated_cursors = Vec::new();
    let mut completed_mailboxes = Vec::new();
    let mut fetched_remote_ids = Vec::new();
    let mut flag_changes = Vec::new();
    let mut vanished_ids = Vec::new();

    for (mb_id, role, custom_folder_name) in targets {
        if fetched.len() >= max_messages {
            break;
        }
        let cursor = cursors.get_cursor(account_id, &mb_id);
        let delta = match session.sync_delta(&mb_id, &cursor).await {
            Ok(d) => d,
            Err(err) => {
                if role == MailboxRole::Inbox {
                    session.logout().await;
                    return Err(plain_protocol_error(&err));
                }
                log::warn!("skipping IMAP folder {mb_id} during single-session sync: {err}");
                continue;
            }
        };

        for change in delta.flag_changes {
            flag_changes.push((mb_id.clone(), change));
        }
        for gone in delta.vanished_ids {
            vanished_ids.push((mb_id.clone(), gone));
        }

        let mut unseen: Vec<_> = delta
            .upserted
            .into_iter()
            .filter(|env| {
                !cursors.is_remote_id_fetched(account_id, &mb_id, &env.remote_id)
                    && !is_uid_locally_known(known_remote_uids, role, env.remote_uid)
            })
            .collect();
        unseen.sort_by(|a, b| {
            b.remote_uid
                .cmp(&a.remote_uid)
                .then_with(|| b.date.cmp(&a.date))
                .then_with(|| b.remote_id.cmp(&a.remote_id))
        });

        let total_unseen = unseen.len();
        let remaining = max_messages.saturating_sub(fetched.len());
        let batch_envs: Vec<_> = unseen.into_iter().take(remaining).collect();
        let mut fetched_in_mb = 0usize;
        let mut had_fetch_error = false;

        if !batch_envs.is_empty() {
            let batch_ids: Vec<String> = batch_envs.iter().map(|e| e.remote_id.clone()).collect();
            let env_by_id: HashMap<String, _> = batch_envs
                .into_iter()
                .map(|e| (e.remote_id.clone(), e))
                .collect();

            match session.fetch_messages_batch(&mb_id, &batch_ids).await {
                Ok(batch_results) => {
                    for (remote_id, msg_res) in batch_results {
                        let Some(env) = env_by_id.get(&remote_id) else {
                            continue;
                        };
                        match msg_res {
                            Ok(raw_msg) => {
                                fetched_remote_ids.push((mb_id.clone(), env.remote_id.clone()));
                                fetched.push(FetchedRemoteMessage {
                                    remote_id: env.remote_id.clone(),
                                    remote_mailbox_id: mb_id.clone(),
                                    remote_uid: env.remote_uid,
                                    mailbox_role: role,
                                    custom_folder_name: custom_folder_name.clone(),
                                    canonical_msg_id: env.canonical_msg_id.clone(),
                                    flags: map_proto_flags(&env.flags),
                                    raw_rfc5322: raw_msg.raw_rfc5322,
                                });
                                fetched_in_mb += 1;
                            }
                            Err(err) => {
                                had_fetch_error = true;
                                log::warn!(
                                    "retrying IMAP message {} on next sync: {err}",
                                    env.remote_id
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    had_fetch_error = true;
                    log::warn!("IMAP batch fetch failed for folder {mb_id}: {err}");
                }
            }
        }

        if !had_fetch_error && fetched_in_mb == total_unseen && !delta.has_more {
            updated_cursors.push(delta.next_cursor);
            completed_mailboxes.push(mb_id);
        }
    }

    session.logout().await;
    Ok(ProviderSyncBatch {
        fetched,
        updated_cursors,
        completed_mailboxes,
        fetched_remote_ids,
        flag_changes,
        vanished_ids,
        discovered_folders,
    })
}

fn build_imap_adapter(profile: &AccountConnectionProfile) -> Result<ImapAdapter, String> {
    let host = profile
        .inbound_host
        .clone()
        .filter(|h| !h.trim().is_empty())
        .ok_or_else(|| "Missing IMAP server host for this account.".to_owned())?;
    let port = profile.inbound_port.unwrap_or(993);
    let tls_mode = profile
        .inbound_tls
        .unwrap_or(if matches!(port, 143 | 1143) {
            TlsMode::StartTls
        } else {
            TlsMode::ImplicitTls
        });
    if profile.secret.is_empty() {
        return Err("Missing password or token for this account.".to_owned());
    }
    let auth = if profile.use_xoauth2 {
        ImapAuth::XOAuth2 {
            email: profile.email.clone(),
            access_token: Zeroizing::new(profile.secret.clone()),
        }
    } else {
        ImapAuth::Login {
            username: profile.effective_username(),
            password: profile.normalized_imap_smtp_password(),
        }
    };
    let mut adapter = ImapAdapter::new(ImapConfig {
        host: host.clone(),
        port,
        tls_mode,
        auth,
        enable_compress_deflate: true,
    });
    if is_loopback_host(&host) {
        let bridge_tls =
            build_loopback_bridge_tls_config(&host, profile.bridge_tls_sha256.as_deref())
                .map_err(|e| plain_protocol_error(&e))?;
        adapter = adapter.with_tls_config(bridge_tls);
    }
    Ok(adapter)
}

fn build_jmap_adapter(
    profile: &AccountConnectionProfile,
    session_url: String,
) -> Result<JmapAdapter, String> {
    if profile.secret.is_empty() {
        return Err("Missing JMAP API token or Bridge password for this account.".to_owned());
    }
    let cfg = JmapConfig {
        session_url: session_url.clone(),
        bearer_token: profile.effective_login_secret(),
        account_id: None,
    };
    let is_local = url::Url::parse(&session_url)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    if is_local {
        JmapAdapter::new_for_loopback_bridge(cfg).map_err(|e| plain_protocol_error(&e))
    } else {
        JmapAdapter::new(cfg).map_err(|e| plain_protocol_error(&e))
    }
}

fn build_aster_direct_adapter(
    profile: &AccountConnectionProfile,
) -> Result<AsterDirectAdapter, String> {
    if let Some(ref device_id) = profile.aster_device_identity
        && device_id.is_paired()
    {
        let cfg = AsterDirectConfig::new_with_device(
            profile.effective_username(),
            device_id.clone(),
            profile.api_base_url.as_deref(),
        )
        .map_err(|e| plain_protocol_error(&e))?;
        return AsterDirectAdapter::new(cfg).map_err(|e| plain_protocol_error(&e));
    }
    let secret = profile.effective_login_secret();
    let cfg = AsterDirectConfig::new(
        profile.effective_username(),
        secret.as_str(),
        profile.api_base_url.as_deref(),
        profile.jmap_session_url.clone(),
    )
    .map_err(|e| plain_protocol_error(&e))?;
    AsterDirectAdapter::new(cfg).map_err(|e| plain_protocol_error(&e))
}

fn build_esmtp_config(profile: &AccountConnectionProfile) -> Result<EsmtpConfig, String> {
    let host = profile
        .smtp_host
        .clone()
        .filter(|h| !h.trim().is_empty())
        .ok_or_else(|| "Missing SMTP server host for this account.".to_owned())?;
    let port = profile.smtp_port.unwrap_or(465);
    let tls_mode = profile
        .smtp_tls
        .unwrap_or(if matches!(port, 587 | 25 | 1025) {
            TlsMode::StartTls
        } else {
            TlsMode::ImplicitTls
        });
    if profile.secret.is_empty() {
        return Err("Missing SMTP password or token for this account.".to_owned());
    }
    let ehlo_domain = extract_domain(&profile.email)
        .ok()
        .filter(|d| {
            d.rsplit('.')
                .next()
                .is_none_or(|tld| !tld.eq_ignore_ascii_case("local"))
                && *d != "localhost"
        })
        .unwrap_or("ecclesiamail.org")
        .to_owned();
    let auth = if profile.use_xoauth2 {
        SmtpAuth::XOAuth2 {
            email: profile.email.clone(),
            access_token: Zeroizing::new(profile.secret.clone()),
        }
    } else {
        SmtpAuth::Plain {
            username: profile.effective_username(),
            password: profile.normalized_imap_smtp_password(),
        }
    };
    Ok(EsmtpConfig {
        host,
        port,
        tls_mode,
        ehlo_domain,
        auth,
    })
}

async fn send_esmtp_for_profile(
    profile: &AccountConnectionProfile,
    outbound: &OutboundMessage,
) -> Result<SendReceipt, String> {
    let smtp = build_esmtp_config(profile)?;
    let custom_tls = if is_loopback_host(&smtp.host) {
        Some(
            build_loopback_bridge_tls_config(&smtp.host, profile.bridge_tls_sha256.as_deref())
                .map_err(|e| plain_protocol_error(&e))?,
        )
    } else {
        None
    };
    send_via_esmtp_with_tls_config(&smtp, outbound, custom_tls)
        .await
        .map_err(|e| plain_protocol_error(&e))
}

async fn resolve_proton_session_raw(
    profile: &AccountConnectionProfile,
) -> Result<(ProtonSession, Option<StoredProtonSession>), ProtonError> {
    if let Some(cached) = &profile.proton_session {
        return Ok((cached.to_runtime(), None));
    }
    if profile.secret.is_empty() {
        return Err(ProtonError::AuthenticationFailed(
            "Missing Proton Mail password for this account.".to_owned(),
        ));
    }
    let auth_client = ProtonAuthClient::new(profile.api_base_url.as_deref(), None)?;
    let mut session = auth_client
        .login_srp(
            &profile.effective_username(),
            profile.secret.as_bytes(),
            profile.proton_hv_pair(),
        )
        .await?;
    if session.fido2_only {
        return Err(ProtonError::AuthenticationFailed(
            "Your Proton account requires a hardware security key (FIDO2/WebAuthn) with no authenticator app (TOTP) configured. Enable TOTP 2FA in Proton Security settings or switch to Proton Mail Bridge (127.0.0.1:1143)."
                .to_owned(),
        ));
    }
    if session.two_factor_pending {
        let Some(code) = profile
            .two_factor_code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        else {
            return Err(ProtonError::TwoFactorRequired);
        };
        auth_client.submit_totp(&mut session, code).await?;
    }
    let stored = StoredProtonSession::from(&session);
    Ok((session, Some(stored)))
}

async fn resolve_proton_session(
    profile: &AccountConnectionProfile,
) -> Result<(ProtonSession, Option<StoredProtonSession>), String> {
    resolve_proton_session_raw(profile)
        .await
        .map_err(|e| plain_proton_error(&e))
}

fn is_proton_unauthorized_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("401")
        || lower.contains("invalid access token")
        || lower.contains("session expired")
        || lower.contains("authentication failed")
}

/// Refreshes an expired Proton Direct session via `POST /auth/v4/refresh` (with full `State` and
/// `AccessToken` fields matching `go-proton-api`), falling back to a single clean SRP re-login
/// when the refresh token itself was previously revoked and the account does not block on 2FA/HV.
async fn refresh_or_relogin_proton_session(
    profile: &AccountConnectionProfile,
    current: &ProtonSession,
) -> Result<(ProtonSession, StoredProtonSession), ProtonError> {
    let auth_client = ProtonAuthClient::new(profile.api_base_url.as_deref(), None)?;
    let mut refresh_err: Option<ProtonError> = None;

    if !current.refresh_token.trim().is_empty() {
        match auth_client.refresh_session(current).await {
            Ok(refreshed) => {
                let stored = StoredProtonSession::from(&refreshed);
                return Ok((refreshed, stored));
            }
            Err(err) => {
                log::warn!("proton /auth/v4/refresh failed: {err}");
                refresh_err = Some(err);
            }
        }
    }

    // If refresh was rejected due to an already-revoked token (e.g., older single-use rotation)
    // and we still hold the account's password, attempt one clean SRP re-login to self-heal
    // non-2FA accounts automatically without interrupting the user.
    let should_try_relogin = !profile.secret.is_empty()
        && refresh_err
            .as_ref()
            .is_none_or(|e| !matches!(e, ProtonError::Transport(_)));
    if should_try_relogin {
        match auth_client
            .login_srp(
                &profile.effective_username(),
                profile.secret.as_bytes(),
                profile.proton_hv_pair(),
            )
            .await
        {
            Ok(mut fresh) => {
                if !fresh.fido2_only && !fresh.two_factor_pending {
                    let stored = StoredProtonSession::from(&fresh);
                    return Ok((fresh, stored));
                }
                if fresh.two_factor_pending
                    && let Some(code) = profile
                        .two_factor_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|c| !c.is_empty())
                    && auth_client.submit_totp(&mut fresh, code).await.is_ok()
                {
                    let stored = StoredProtonSession::from(&fresh);
                    return Ok((fresh, stored));
                }
            }
            Err(ProtonError::HumanVerificationRequired {
                verification_url,
                token_type,
                verification_token,
                methods,
            }) => {
                return Err(ProtonError::HumanVerificationRequired {
                    verification_url,
                    token_type,
                    verification_token,
                    methods,
                });
            }
            Err(err) => {
                log::debug!("proton silent SRP self-heal did not complete: {err}");
            }
        }
    }

    Err(refresh_err.unwrap_or_else(|| ProtonError::ApiError {
        code: 401,
        message: "Invalid access token".to_owned(),
    }))
}

async fn sync_proton_direct_with_refresh(
    account_id: &AccountId,
    profile: &AccountConnectionProfile,
    cursors: &PersistedSyncCursors,
    max_messages: usize,
    proton_persist: Option<&ProtonSessionPersistHook>,
) -> Result<(ProviderSyncBatch, Option<StoredProtonSession>), String> {
    let lock = proton_account_refresh_lock(account_id);
    let (mut session, mut new_stored) = {
        let _guard = lock.lock().await;
        let (mut sess, mut stored_opt) = resolve_proton_session(profile).await?;
        if let Some(ref stored) = stored_opt
            && let Some(hook) = proton_persist
        {
            hook(stored);
        }
        // Proactively rotate cached sessions >= 10 hours old so access tokens never expire mid-use.
        if let Some(cached) = &profile.proton_session
            && stored_opt.is_none()
            && cached.should_proactively_refresh(Utc::now().timestamp_millis())
            && let Ok((refreshed, stored)) = refresh_or_relogin_proton_session(profile, &sess).await
        {
            if let Some(hook) = proton_persist {
                hook(&stored);
            }
            sess = refreshed;
            stored_opt = Some(stored);
        }
        (sess, stored_opt)
    };

    let cfg = ProtonDirectConfig::new(session.clone(), profile.api_base_url.as_deref(), None)
        .map_err(|e| plain_proton_error(&e))?;
    let mut adapter = ProtonDirectAdapter::new(cfg).map_err(|e| plain_proton_error(&e))?;
    let mailbox_pw = profile.effective_mailbox_password();
    let unlock_res = adapter
        .unlock_openpgp_keyring_live(mailbox_pw.as_bytes())
        .await;
    let (first_attempt, needs_refresh) = match unlock_res {
        Ok(_) => match sync_via_provider(&adapter, account_id, cursors, max_messages, 8).await {
            Ok(batch) => (Ok(batch), false),
            Err(err) => {
                let unauth = is_proton_unauthorized_message(&err);
                (Err(err), unauth)
            }
        },
        Err(err) => {
            let unauth = err.is_unauthorized();
            (Err(plain_proton_error(&err)), unauth)
        }
    };
    match first_attempt {
        Ok(batch) => Ok((batch, new_stored)),
        Err(first_err) if needs_refresh && profile.proton_session.is_some() => {
            let (refreshed, stored) = {
                let _guard = lock.lock().await;
                let (refreshed, stored) = refresh_or_relogin_proton_session(profile, &session)
                    .await
                    .map_err(|refresh_err| plain_proton_error(&refresh_err))?;
                // Persist immediately so Proton's rotated single-use RefreshToken is never lost
                // even if a subsequent mailbox download fails!
                if let Some(hook) = proton_persist {
                    hook(&stored);
                }
                (refreshed, stored)
            };
            session = refreshed;
            new_stored = Some(stored);
            let retry_cfg = ProtonDirectConfig::new(session, profile.api_base_url.as_deref(), None)
                .map_err(|e| plain_proton_error(&e))?;
            let mut retry_adapter =
                ProtonDirectAdapter::new(retry_cfg).map_err(|e| plain_proton_error(&e))?;
            retry_adapter
                .unlock_openpgp_keyring_live(mailbox_pw.as_bytes())
                .await
                .map_err(|e| plain_proton_error(&e))?;
            let batch = sync_via_provider(&retry_adapter, account_id, cursors, max_messages, 8)
                .await
                .map_err(|retry_err| {
                    if retry_err.is_empty() {
                        first_err
                    } else {
                        retry_err
                    }
                })?;
            Ok((batch, new_stored))
        }
        Err(err) => Err(err),
    }
}

/// Synchronizes one connected external account over its real protocol adapter using persisted
/// incremental delta cursors across all standard folders and up to 12 custom folders.
///
/// # Errors
/// Returns a plain-language error string when authentication, DNS/TLS, or protocol sync fails.
pub async fn sync_account_live(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    cursors: &PersistedSyncCursors,
    max_messages: usize,
) -> Result<SyncAccountOutcome, String> {
    let empty_known: HashMap<MailboxRole, HashSet<u32>> = HashMap::new();
    sync_account_live_with_known_uids(account, profile, cursors, &empty_known, max_messages).await
}

/// Synchronizes one connected external account while pre-filtering against locally known remote
/// UIDs (`known_remote_uids`) so already-stored messages are never re-downloaded over the wire,
/// and routing all IMAP-backed providers over a single persistent [`ImapSyncSession`].
///
/// # Errors
/// Returns a plain-language error string when authentication, DNS/TLS, or protocol sync fails.
pub async fn sync_account_live_with_known_uids(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    cursors: &PersistedSyncCursors,
    known_remote_uids: &HashMap<MailboxRole, HashSet<u32>>,
    max_messages: usize,
) -> Result<SyncAccountOutcome, String> {
    sync_account_live_with_known_uids_and_hooks(
        account,
        profile,
        cursors,
        known_remote_uids,
        max_messages,
        None,
    )
    .await
}

/// Synchronizes one connected external account with an optional [`ProtonSessionPersistHook`] that
/// persists rotated single-use Proton refresh tokens atomically as soon as `/auth/v4/refresh`
/// succeeds.
///
/// # Errors
/// Returns a plain-language error string when authentication, DNS/TLS, or protocol sync fails.
pub async fn sync_account_live_with_known_uids_and_hooks(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    cursors: &PersistedSyncCursors,
    known_remote_uids: &HashMap<MailboxRole, HashSet<u32>>,
    max_messages: usize,
    proton_persist: Option<ProtonSessionPersistHook>,
) -> Result<SyncAccountOutcome, String> {
    let mut effective_profile = profile.clone();
    effective_profile.sanitize_profile_hosts();
    validate_otp_provider_compatibility(&effective_profile)?;
    let updated_oauth_tokens =
        ensure_fresh_oauth_token(account.provider, &mut effective_profile).await?;
    let mut updated_proton_session = None;
    let mut updated_aster_device_identity = None;
    let mut updated_pop3_ledger = None;
    let batch = match account.provider {
        ProviderKind::LocalOnly => ProviderSyncBatch {
            fetched: Vec::new(),
            updated_cursors: Vec::new(),
            completed_mailboxes: Vec::new(),
            fetched_remote_ids: Vec::new(),
            flag_changes: Vec::new(),
            vanished_ids: Vec::new(),
            discovered_folders: Vec::new(),
        },
        ProviderKind::Imap => {
            let adapter = build_imap_adapter(&effective_profile)?;
            sync_via_imap_session(
                &adapter,
                &account.id,
                cursors,
                known_remote_uids,
                max_messages,
                12,
            )
            .await?
        }
        ProviderKind::Jmap => {
            if is_fastmail_app_password_profile(&effective_profile) {
                let imap_profile = fastmail_imap_fallback_profile(&effective_profile);
                let adapter = build_imap_adapter(&imap_profile)?;
                sync_via_imap_session(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            } else {
                let session_url = effective_profile
                    .jmap_session_url
                    .clone()
                    .ok_or_else(|| "Missing JMAP session URL for this account.".to_owned())?;
                let adapter = build_jmap_adapter(&effective_profile, session_url)?;
                sync_via_provider_with_known_uids(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            }
        }
        ProviderKind::Gmail => {
            if !effective_profile.use_xoauth2 {
                if effective_profile.inbound_host.is_none() {
                    effective_profile.inbound_host = Some("imap.gmail.com".to_owned());
                    effective_profile.inbound_port = Some(993);
                    effective_profile.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                let adapter = build_imap_adapter(&effective_profile)?;
                sync_via_imap_session(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            } else {
                if effective_profile.secret.is_empty() {
                    return Err("Missing Gmail OAuth2 access token for this account.".to_owned());
                }
                let adapter = GmailRestAdapter::new(GmailConfig {
                    api_base_url: effective_profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GMAIL_API_BASE.to_owned()),
                    access_token: Zeroizing::new(effective_profile.secret.clone()),
                    user_id: "me".to_owned(),
                })
                .map_err(|e| plain_protocol_error(&e))?;
                sync_via_provider_with_known_uids(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            }
        }
        ProviderKind::MicrosoftGraph | ProviderKind::ExchangeEws | ProviderKind::ExchangeEas => {
            if !effective_profile.use_xoauth2 && effective_profile.inbound_host.is_some() {
                let adapter = build_imap_adapter(&effective_profile)?;
                sync_via_imap_session(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            } else {
                if effective_profile.secret.is_empty() {
                    return Err(
                        "Missing Microsoft OAuth2 access token for this account.".to_owned()
                    );
                }
                let adapter = GraphEwsEasAdapter::new(GraphEwsEasConfig {
                    graph_base_url: effective_profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GRAPH_API_BASE.to_owned()),
                    ews_url: effective_profile.ews_url.clone(),
                    eas_url: effective_profile.eas_url.clone(),
                    access_token: Zeroizing::new(effective_profile.secret.clone()),
                    shared_mailbox: None,
                })
                .map_err(|e| plain_protocol_error(&e))?;
                sync_via_provider_with_known_uids(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            }
        }
        ProviderKind::Pop3 => {
            let host = effective_profile
                .inbound_host
                .clone()
                .ok_or_else(|| "Missing POP3 server host for this account.".to_owned())?;
            if effective_profile.secret.is_empty() {
                return Err("Missing POP3 password for this account.".to_owned());
            }
            let mut pop3_ledger = cursors.pop3_ledger(&account.id);
            let mut adapter = Pop3Adapter::new(
                Pop3Config {
                    host: host.clone(),
                    port: effective_profile.inbound_port.unwrap_or(995),
                    tls_mode: effective_profile
                        .inbound_tls
                        .unwrap_or(TlsMode::ImplicitTls),
                    username: effective_profile.effective_username(),
                    password: effective_profile.effective_login_secret(),
                    leave_policy: LeaveOnServerPolicy::AlwaysKeep,
                },
                pop3_ledger.clone(),
            );
            if is_loopback_host(&host) {
                let bridge_tls = build_loopback_bridge_tls_config(
                    &host,
                    effective_profile.bridge_tls_sha256.as_deref(),
                )
                .map_err(|e| plain_protocol_error(&e))?;
                adapter = adapter.with_tls_config(bridge_tls);
            }
            let pop_batch = sync_via_provider_with_known_uids(
                &adapter,
                &account.id,
                cursors,
                known_remote_uids,
                max_messages,
                0,
            )
            .await?;
            let now = Utc::now();
            for msg in &pop_batch.fetched {
                pop3_ledger.record_downloaded(msg.remote_id.clone(), now);
            }
            updated_pop3_ledger = Some(pop3_ledger);
            pop_batch
        }
        ProviderKind::ProtonDirect => {
            if effective_profile.bridge_mode == BridgeTransportMode::ProtonBridge {
                let adapter = build_imap_adapter(&effective_profile)?;
                sync_via_imap_session(
                    &adapter,
                    &account.id,
                    cursors,
                    known_remote_uids,
                    max_messages,
                    12,
                )
                .await?
            } else {
                let (sync_batch, new_stored) = sync_proton_direct_with_refresh(
                    &account.id,
                    &effective_profile,
                    cursors,
                    max_messages,
                    proton_persist.as_ref(),
                )
                .await?;
                updated_proton_session = new_stored;
                sync_batch
            }
        }
        ProviderKind::AsterPack => {
            match effective_profile.bridge_mode {
                BridgeTransportMode::AsterBridgeJmap => {
                    let session_url = effective_profile.jmap_session_url.clone().unwrap_or_else(|| {
                    format!("https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap")
                });
                    let adapter = build_jmap_adapter(&effective_profile, session_url)?;
                    sync_via_provider_with_known_uids(
                        &adapter,
                        &account.id,
                        cursors,
                        known_remote_uids,
                        max_messages,
                        12,
                    )
                    .await?
                }
                BridgeTransportMode::AsterBridgeImap => {
                    let adapter = build_imap_adapter(&effective_profile)?;
                    sync_via_imap_session(
                        &adapter,
                        &account.id,
                        cursors,
                        known_remote_uids,
                        max_messages,
                        12,
                    )
                    .await?
                }
                BridgeTransportMode::Direct | BridgeTransportMode::ProtonBridge => {
                    let adapter = build_aster_direct_adapter(&effective_profile)?;
                    if adapter.has_paired_device() {
                        let refreshed = adapter
                            .login_device_live()
                            .await
                            .map_err(|e| plain_protocol_error(&e))?;
                        updated_aster_device_identity = Some(refreshed);
                    }
                    sync_via_provider_with_known_uids(
                        &adapter,
                        &account.id,
                        cursors,
                        known_remote_uids,
                        max_messages,
                        12,
                    )
                    .await?
                }
            }
        }
        ProviderKind::TutaPack => {
            return Err(
                "Tuta uses a closed proprietary protocol without public IMAP/JMAP access. Connect a local IMAP gateway via Custom IMAP, or await official Tuta partner API access."
                    .to_owned(),
            );
        }
    };

    Ok(SyncAccountOutcome {
        account_id: account.id.clone(),
        account_email: account.email.clone(),
        fetched: batch.fetched,
        updated_cursors: batch.updated_cursors,
        completed_mailboxes: batch.completed_mailboxes,
        fetched_remote_ids: batch.fetched_remote_ids,
        flag_changes: batch.flag_changes,
        vanished_ids: batch.vanished_ids,
        discovered_folders: batch.discovered_folders,
        updated_proton_session,
        updated_aster_device_identity,
        updated_oauth_tokens,
        updated_pop3_ledger,
    })
}

/// Pushes a local triage mutation (Read/Unread, Star/Unstar, Archive, Trash, Spam, Folder move)
/// back to the remote mail server for bidirectional sync.
///
/// # Errors
/// Returns a plain-language error string if the server rejects the flag or move operation.
pub async fn push_remote_mutation_live(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    mutation: &RemoteSyncMutation,
) -> Result<Option<OAuthTokenSet>, String> {
    push_remote_mutation_live_with_hooks(account, profile, mutation, None).await
}

/// Pushes a local triage mutation back to the remote mail server, invoking `proton_persist`
/// immediately if a Proton Direct access token needed silent refresh before pushing.
///
/// # Errors
/// Returns a plain-language error string if the server rejects the flag or move operation.
pub async fn push_remote_mutation_live_with_hooks(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    mutation: &RemoteSyncMutation,
    proton_persist: Option<ProtonSessionPersistHook>,
) -> Result<Option<OAuthTokenSet>, String> {
    let mut effective_profile = profile.clone();
    effective_profile.sanitize_profile_hosts();
    let updated_oauth = ensure_fresh_oauth_token(account.provider, &mut effective_profile).await?;
    match account.provider {
        ProviderKind::LocalOnly | ProviderKind::Pop3 | ProviderKind::TutaPack => {}
        ProviderKind::Imap => {
            let adapter = build_imap_adapter(&effective_profile)?;
            push_mutation_to_provider(&adapter, mutation).await?;
        }
        ProviderKind::Jmap => {
            if is_fastmail_app_password_profile(&effective_profile) {
                let imap_profile = fastmail_imap_fallback_profile(&effective_profile);
                let adapter = build_imap_adapter(&imap_profile)?;
                push_mutation_to_provider(&adapter, mutation).await?;
            } else {
                let session_url = effective_profile
                    .jmap_session_url
                    .clone()
                    .ok_or_else(|| "Missing JMAP session URL.".to_owned())?;
                let adapter = build_jmap_adapter(&effective_profile, session_url)?;
                push_mutation_to_provider(&adapter, mutation).await?;
            }
        }
        ProviderKind::Gmail => {
            if !effective_profile.use_xoauth2 {
                if effective_profile.inbound_host.is_none() {
                    effective_profile.inbound_host = Some("imap.gmail.com".to_owned());
                    effective_profile.inbound_port = Some(993);
                    effective_profile.inbound_tls = Some(TlsMode::ImplicitTls);
                }
                let adapter = build_imap_adapter(&effective_profile)?;
                push_mutation_to_provider(&adapter, mutation).await?;
            } else {
                if effective_profile.secret.is_empty() {
                    return Err("Missing Gmail OAuth2 access token.".to_owned());
                }
                let adapter = GmailRestAdapter::new(GmailConfig {
                    api_base_url: effective_profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GMAIL_API_BASE.to_owned()),
                    access_token: Zeroizing::new(effective_profile.secret.clone()),
                    user_id: "me".to_owned(),
                })
                .map_err(|e| plain_protocol_error(&e))?;
                push_mutation_to_provider(&adapter, mutation).await?;
            }
        }
        ProviderKind::MicrosoftGraph | ProviderKind::ExchangeEws | ProviderKind::ExchangeEas => {
            if !effective_profile.use_xoauth2 && effective_profile.inbound_host.is_some() {
                let adapter = build_imap_adapter(&effective_profile)?;
                push_mutation_to_provider(&adapter, mutation).await?;
            } else {
                if effective_profile.secret.is_empty() {
                    return Err("Missing Microsoft OAuth2 access token.".to_owned());
                }
                let adapter = GraphEwsEasAdapter::new(GraphEwsEasConfig {
                    graph_base_url: effective_profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GRAPH_API_BASE.to_owned()),
                    ews_url: effective_profile.ews_url.clone(),
                    eas_url: effective_profile.eas_url.clone(),
                    access_token: Zeroizing::new(effective_profile.secret.clone()),
                    shared_mailbox: None,
                })
                .map_err(|e| plain_protocol_error(&e))?;
                push_mutation_to_provider(&adapter, mutation).await?;
            }
        }
        ProviderKind::ProtonDirect => {
            if effective_profile.bridge_mode == BridgeTransportMode::ProtonBridge {
                let adapter = build_imap_adapter(&effective_profile)?;
                push_mutation_to_provider(&adapter, mutation).await?;
            } else {
                let lock = proton_account_refresh_lock(&account.id);
                let session = {
                    let _guard = lock.lock().await;
                    let (mut sess, stored_opt) = resolve_proton_session(&effective_profile).await?;
                    if let Some(ref stored) = stored_opt
                        && let Some(ref hook) = proton_persist
                    {
                        hook(stored);
                    }
                    if let Some(cached) = &effective_profile.proton_session
                        && stored_opt.is_none()
                        && cached.should_proactively_refresh(Utc::now().timestamp_millis())
                        && let Ok((refreshed, stored)) =
                            refresh_or_relogin_proton_session(&effective_profile, &sess).await
                    {
                        if let Some(ref hook) = proton_persist {
                            hook(&stored);
                        }
                        sess = refreshed;
                    }
                    sess
                };
                let cfg = ProtonDirectConfig::new(
                    session.clone(),
                    effective_profile.api_base_url.as_deref(),
                    None,
                )
                .map_err(|e| plain_proton_error(&e))?;
                let adapter = ProtonDirectAdapter::new(cfg).map_err(|e| plain_proton_error(&e))?;
                if let Err(err) = push_mutation_to_provider(&adapter, mutation).await {
                    if is_proton_unauthorized_message(&err)
                        && effective_profile.proton_session.is_some()
                    {
                        let refreshed = {
                            let _guard = lock.lock().await;
                            let (refreshed, stored) =
                                refresh_or_relogin_proton_session(&effective_profile, &session)
                                    .await
                                    .map_err(|e| plain_proton_error(&e))?;
                            if let Some(ref hook) = proton_persist {
                                hook(&stored);
                            }
                            refreshed
                        };
                        let retry_cfg = ProtonDirectConfig::new(
                            refreshed,
                            effective_profile.api_base_url.as_deref(),
                            None,
                        )
                        .map_err(|e| plain_proton_error(&e))?;
                        let retry_adapter = ProtonDirectAdapter::new(retry_cfg)
                            .map_err(|e| plain_proton_error(&e))?;
                        push_mutation_to_provider(&retry_adapter, mutation).await?;
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        ProviderKind::AsterPack => {
            match effective_profile.bridge_mode {
                BridgeTransportMode::AsterBridgeJmap => {
                    let session_url = effective_profile.jmap_session_url.clone().unwrap_or_else(|| {
                    format!("https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap")
                });
                    let adapter = build_jmap_adapter(&effective_profile, session_url)?;
                    push_mutation_to_provider(&adapter, mutation).await?;
                }
                BridgeTransportMode::AsterBridgeImap => {
                    let adapter = build_imap_adapter(&effective_profile)?;
                    push_mutation_to_provider(&adapter, mutation).await?;
                }
                BridgeTransportMode::Direct | BridgeTransportMode::ProtonBridge => {
                    let adapter = build_aster_direct_adapter(&effective_profile)?;
                    if adapter.has_paired_device() {
                        let _ = adapter
                            .login_device_live()
                            .await
                            .map_err(|e| plain_protocol_error(&e))?;
                    }
                    push_mutation_to_provider(&adapter, mutation).await?;
                }
            }
        }
    }
    Ok(updated_oauth)
}

fn map_watch_error(err: ProtocolError) -> PushWatchOutcome {
    match err {
        ProtocolError::RateLimited { retry_after, .. } => PushWatchOutcome::RateLimited {
            retry_after_secs: retry_after.map_or(180, |d| d.as_secs()).max(120),
        },
        other => {
            let msg = plain_protocol_error(&other);
            if is_rate_limit_error_message(&msg) {
                PushWatchOutcome::RateLimited {
                    retry_after_secs: 180,
                }
            } else {
                PushWatchOutcome::Error(msg)
            }
        }
    }
}

async fn watch_imap_persistent(adapter: &ImapAdapter, cycle_timeout: Duration) -> PushWatchOutcome {
    // Keep ONE authenticated IMAP connection alive across 6 RFC 2177 IDLE cycles (~24 minutes)
    // so providers like Yahoo Mail see ~2 logins/hour instead of constant reconnect storms.
    match adapter.watch_idle_session("INBOX", cycle_timeout, 6).await {
        Ok(ecclesiamail_protocols::IdleEvent::Timeout) => PushWatchOutcome::IdleTimeout,
        Ok(_) => PushWatchOutcome::Changed,
        Err(err) => map_watch_error(err),
    }
}

/// Waits for a real server push / persistent IMAP IDLE / JMAP push event on `account`'s Inbox,
/// returning a structured [`PushWatchOutcome`] so callers apply proper exponential backoff on
/// disconnects and server rate limits instead of hammering logins.
pub async fn watch_account_push_live(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    watch_timeout: Duration,
) -> PushWatchOutcome {
    let mut effective_profile = profile.clone();
    effective_profile.sanitize_profile_hosts();
    let _ = ensure_fresh_oauth_token(account.provider, &mut effective_profile).await;
    match account.provider {
        ProviderKind::Imap => match build_imap_adapter(&effective_profile) {
            Ok(adapter) => watch_imap_persistent(&adapter, watch_timeout).await,
            Err(err) => PushWatchOutcome::Error(err),
        },
        ProviderKind::Gmail if !effective_profile.use_xoauth2 => {
            match build_imap_adapter(&effective_profile) {
                Ok(adapter) => watch_imap_persistent(&adapter, watch_timeout).await,
                Err(err) => PushWatchOutcome::Error(err),
            }
        }
        ProviderKind::Jmap => {
            if is_fastmail_app_password_profile(&effective_profile) {
                let imap_profile = fastmail_imap_fallback_profile(&effective_profile);
                match build_imap_adapter(&imap_profile) {
                    Ok(adapter) => watch_imap_persistent(&adapter, watch_timeout).await,
                    Err(err) => PushWatchOutcome::Error(err),
                }
            } else {
                let Some(session_url) = effective_profile.jmap_session_url.clone() else {
                    return PushWatchOutcome::Error("Missing JMAP session URL.".to_owned());
                };
                match build_jmap_adapter(&effective_profile, session_url) {
                    Ok(adapter) => {
                        match watch_provider_push(&adapter, "INBOX", watch_timeout).await {
                            Ok(true) => PushWatchOutcome::Changed,
                            Ok(false) => PushWatchOutcome::IdleTimeout,
                            Err(err) => map_watch_error(err),
                        }
                    }
                    Err(err) => PushWatchOutcome::Error(err),
                }
            }
        }
        ProviderKind::ProtonDirect
            if effective_profile.bridge_mode == BridgeTransportMode::ProtonBridge =>
        {
            match build_imap_adapter(&effective_profile) {
                Ok(adapter) => watch_imap_persistent(&adapter, watch_timeout).await,
                Err(err) => PushWatchOutcome::Error(err),
            }
        }
        ProviderKind::AsterPack => {
            match effective_profile.bridge_mode {
                BridgeTransportMode::AsterBridgeJmap => {
                    let session_url = effective_profile.jmap_session_url.clone().unwrap_or_else(|| {
                    format!("https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap")
                });
                    match build_jmap_adapter(&effective_profile, session_url) {
                        Ok(adapter) => {
                            match watch_provider_push(&adapter, "INBOX", watch_timeout).await {
                                Ok(true) => PushWatchOutcome::Changed,
                                Ok(false) => PushWatchOutcome::IdleTimeout,
                                Err(err) => map_watch_error(err),
                            }
                        }
                        Err(err) => PushWatchOutcome::Error(err),
                    }
                }
                BridgeTransportMode::AsterBridgeImap => {
                    match build_imap_adapter(&effective_profile) {
                        Ok(adapter) => watch_imap_persistent(&adapter, watch_timeout).await,
                        Err(err) => PushWatchOutcome::Error(err),
                    }
                }
                BridgeTransportMode::Direct | BridgeTransportMode::ProtonBridge => {
                    match build_aster_direct_adapter(&effective_profile) {
                        Ok(adapter) => {
                            match watch_provider_push(&adapter, "INBOX", watch_timeout).await {
                                Ok(true) => PushWatchOutcome::Changed,
                                Ok(false) => PushWatchOutcome::IdleTimeout,
                                Err(err) => map_watch_error(err),
                            }
                        }
                        Err(err) => PushWatchOutcome::Error(err),
                    }
                }
            }
        }
        _ => PushWatchOutcome::IdleTimeout,
    }
}

async fn append_sent_copy_via_imap_best_effort(
    profile: &AccountConnectionProfile,
    raw_rfc5322: &[u8],
) {
    let Ok(adapter) = build_imap_adapter(profile) else {
        return;
    };
    let Ok(mailboxes) = adapter.list_mailboxes().await else {
        return;
    };
    let sent_id = resolve_remote_mailbox_for_role(&mailboxes, MailboxRole::Sent)
        .unwrap_or_else(|| "Sent".to_owned());
    let mut flags = FlagSet::new();
    flags.standard.insert(MessageFlag::Seen);
    if let Err(err) = adapter.append_message(&sent_id, raw_rfc5322, &flags).await {
        log::warn!("best-effort IMAP APPEND to remote Sent ({sent_id}) failed: {err}");
    }
}

/// Dispatches an outbound RFC 5322 message over the account's live mail transport.
///
/// For standard IMAP/SMTP accounts, also performs a best-effort `IMAP APPEND` into the server's
/// `Sent` folder after ESMTP acceptance so sent mail stays synchronized across devices.
///
/// # Errors
/// Returns a plain-language error string if submission fails or credentials are missing.
pub async fn send_message_live(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    outbound: &OutboundMessage,
) -> Result<SendReceipt, String> {
    send_message_live_with_hooks(account, profile, outbound, None).await
}

/// Dispatches an outbound RFC 5322 message, invoking `proton_persist` immediately whenever a
/// Proton Direct session needs silent refresh before encrypting and submitting.
///
/// # Errors
/// Returns a plain-language error string if submission fails or credentials are missing.
pub async fn send_message_live_with_hooks(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
    outbound: &OutboundMessage,
    proton_persist: Option<ProtonSessionPersistHook>,
) -> Result<SendReceipt, String> {
    let mut effective_profile = profile.clone();
    effective_profile.sanitize_profile_hosts();
    let _ = ensure_fresh_oauth_token(account.provider, &mut effective_profile).await;
    let profile = &effective_profile;
    match account.provider {
        ProviderKind::Imap => {
            let receipt = send_esmtp_for_profile(profile, outbound).await?;
            if outbound.save_to_sent_mailbox.is_some() {
                append_sent_copy_via_imap_best_effort(profile, &outbound.raw_rfc5322).await;
            }
            Ok(receipt)
        }
        ProviderKind::Pop3 => send_esmtp_for_profile(profile, outbound).await,
        ProviderKind::Jmap => {
            if is_fastmail_app_password_profile(profile) {
                let smtp_profile = fastmail_imap_fallback_profile(profile);
                send_esmtp_for_profile(&smtp_profile, outbound).await
            } else {
                let session_url = profile
                    .jmap_session_url
                    .clone()
                    .ok_or_else(|| "Missing JMAP session URL for this account.".to_owned())?;
                let adapter = build_jmap_adapter(profile, session_url)?;
                adapter
                    .send_message(outbound)
                    .await
                    .map_err(|e| plain_protocol_error(&e))
            }
        }
        ProviderKind::Gmail => {
            if !profile.use_xoauth2 {
                let mut smtp_profile = profile.clone();
                if smtp_profile.smtp_host.is_none() {
                    smtp_profile.smtp_host = Some("smtp.gmail.com".to_owned());
                    smtp_profile.smtp_port = Some(465);
                    smtp_profile.smtp_tls = Some(TlsMode::ImplicitTls);
                }
                // Gmail SMTP automatically stores a copy in [Gmail]/Sent Mail; no duplicate APPEND.
                send_esmtp_for_profile(&smtp_profile, outbound).await
            } else {
                if profile.secret.is_empty() {
                    return Err("Missing Gmail OAuth2 access token for this account.".to_owned());
                }
                let adapter = GmailRestAdapter::new(GmailConfig {
                    api_base_url: profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GMAIL_API_BASE.to_owned()),
                    access_token: Zeroizing::new(profile.secret.clone()),
                    user_id: "me".to_owned(),
                })
                .map_err(|e| plain_protocol_error(&e))?;
                adapter
                    .send_message(outbound)
                    .await
                    .map_err(|e| plain_protocol_error(&e))
            }
        }
        ProviderKind::MicrosoftGraph | ProviderKind::ExchangeEws | ProviderKind::ExchangeEas => {
            if !profile.use_xoauth2 && profile.smtp_host.is_some() {
                let receipt = send_esmtp_for_profile(profile, outbound).await?;
                if outbound.save_to_sent_mailbox.is_some() && profile.inbound_host.is_some() {
                    append_sent_copy_via_imap_best_effort(profile, &outbound.raw_rfc5322).await;
                }
                Ok(receipt)
            } else {
                if profile.secret.is_empty() {
                    return Err(
                        "Missing Microsoft OAuth2 access token for this account.".to_owned()
                    );
                }
                let adapter = GraphEwsEasAdapter::new(GraphEwsEasConfig {
                    graph_base_url: profile
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GRAPH_API_BASE.to_owned()),
                    ews_url: profile.ews_url.clone(),
                    eas_url: profile.eas_url.clone(),
                    access_token: Zeroizing::new(profile.secret.clone()),
                    shared_mailbox: None,
                })
                .map_err(|e| plain_protocol_error(&e))?;
                adapter
                    .send_message(outbound)
                    .await
                    .map_err(|e| plain_protocol_error(&e))
            }
        }
        ProviderKind::ProtonDirect => {
            if profile.bridge_mode == BridgeTransportMode::ProtonBridge {
                // Proton Mail Bridge automatically records sent mail in Sent over SMTP.
                send_esmtp_for_profile(profile, outbound).await
            } else {
                let lock = proton_account_refresh_lock(&account.id);
                let session = {
                    let _guard = lock.lock().await;
                    let (mut sess, stored_opt) = resolve_proton_session(profile).await?;
                    if let Some(ref stored) = stored_opt
                        && let Some(ref hook) = proton_persist
                    {
                        hook(stored);
                    }
                    if let Some(cached) = &profile.proton_session
                        && stored_opt.is_none()
                        && cached.should_proactively_refresh(Utc::now().timestamp_millis())
                        && let Ok((refreshed, stored)) =
                            refresh_or_relogin_proton_session(profile, &sess).await
                    {
                        if let Some(ref hook) = proton_persist {
                            hook(&stored);
                        }
                        sess = refreshed;
                    }
                    sess
                };
                let cfg = ProtonDirectConfig::new(
                    session.clone(),
                    profile.api_base_url.as_deref(),
                    None,
                )
                .map_err(|e| plain_proton_error(&e))?;
                let mut adapter =
                    ProtonDirectAdapter::new(cfg).map_err(|e| plain_proton_error(&e))?;
                let mailbox_pw = profile.effective_mailbox_password();
                let first_res: Result<SendReceipt, (String, bool)> = match adapter
                    .unlock_openpgp_keyring_live(mailbox_pw.as_bytes())
                    .await
                {
                    Ok(_) => adapter.send_message(outbound).await.map_err(|e| {
                        let msg = plain_protocol_error(&e);
                        let unauth = is_proton_unauthorized_message(&msg);
                        (msg, unauth)
                    }),
                    Err(e) => {
                        let unauth = e.is_unauthorized();
                        Err((plain_proton_error(&e), unauth))
                    }
                };
                match first_res {
                    Ok(receipt) => Ok(receipt),
                    Err((_, true)) if profile.proton_session.is_some() => {
                        let refreshed = {
                            let _guard = lock.lock().await;
                            let (refreshed, stored) =
                                refresh_or_relogin_proton_session(profile, &session)
                                    .await
                                    .map_err(|e| plain_proton_error(&e))?;
                            if let Some(ref hook) = proton_persist {
                                hook(&stored);
                            }
                            refreshed
                        };
                        let retry_cfg = ProtonDirectConfig::new(
                            refreshed,
                            profile.api_base_url.as_deref(),
                            None,
                        )
                        .map_err(|e| plain_proton_error(&e))?;
                        let mut retry_adapter = ProtonDirectAdapter::new(retry_cfg)
                            .map_err(|e| plain_proton_error(&e))?;
                        retry_adapter
                            .unlock_openpgp_keyring_live(mailbox_pw.as_bytes())
                            .await
                            .map_err(|e| plain_proton_error(&e))?;
                        retry_adapter
                            .send_message(outbound)
                            .await
                            .map_err(|e| plain_protocol_error(&e))
                    }
                    Err((msg, _)) => Err(msg),
                }
            }
        }
        ProviderKind::AsterPack => match profile.bridge_mode {
            BridgeTransportMode::AsterBridgeJmap => {
                let session_url = profile.jmap_session_url.clone().unwrap_or_else(|| {
                    format!("https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap")
                });
                let adapter = build_jmap_adapter(profile, session_url)?;
                adapter
                    .send_message(outbound)
                    .await
                    .map_err(|e| plain_protocol_error(&e))
            }
            BridgeTransportMode::AsterBridgeImap => {
                let receipt = send_esmtp_for_profile(profile, outbound).await?;
                if outbound.save_to_sent_mailbox.is_some() {
                    append_sent_copy_via_imap_best_effort(profile, &outbound.raw_rfc5322).await;
                }
                Ok(receipt)
            }
            BridgeTransportMode::Direct | BridgeTransportMode::ProtonBridge => {
                let adapter = build_aster_direct_adapter(profile)?;
                if adapter.has_paired_device() {
                    let _ = adapter
                        .login_device_live()
                        .await
                        .map_err(|e| plain_protocol_error(&e))?;
                }
                adapter
                    .send_message(outbound)
                    .await
                    .map_err(|e| plain_protocol_error(&e))
            }
        },
        ProviderKind::TutaPack => Err(
            "Tuta uses a closed proprietary protocol without public SMTP/JMAP submission. Use Custom IMAP/SMTP with a local gateway or await official Tuta partner access."
                .to_owned(),
        ),
        ProviderKind::LocalOnly => Err(
            "No external email account is connected for sending. Add an account first.".to_owned(),
        ),
    }
}

/// Structured outcome of [`test_account_connection_detailed`] so onboarding can both persist a
/// newly authenticated Proton Direct session (avoiding a duplicate login) and surface an exact
/// live `verify.proton.me` challenge URL + token for human-verification retry.
#[derive(Debug, Clone)]
pub enum ConnectionTestResult {
    /// Connection and authentication succeeded.
    Connected {
        /// Plain-language confirmation message.
        summary: String,
        /// Authenticated Proton Direct session to store immediately with the account profile.
        updated_proton_session: Option<StoredProtonSession>,
    },
    /// Proton returned HTTP `9001` requiring visible user verification at `verification_url`.
    ProtonHumanVerification {
        /// Plain-language guidance displayed in the onboarding alert.
        message: String,
        /// Exact `https://verify.proton.me/?methods=...&token=...&token_type=...` URL.
        verification_url: String,
        /// Challenge token type (e.g., `"captcha"`).
        token_type: String,
        /// Server challenge token to echo back in `x-pm-human-verification-token` after solving.
        verification_token: String,
    },
    /// Connection or authentication failed with a plain-language explanation.
    Failed(String),
}

/// Verifies live server connectivity and credentials for `account` without modifying local mail.
///
/// # Errors
/// Returns a plain-language error string if the server is unreachable or credentials fail.
pub async fn test_account_connection(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
) -> Result<String, String> {
    match test_account_connection_detailed(account, profile).await {
        ConnectionTestResult::Connected { summary, .. } => Ok(summary),
        ConnectionTestResult::ProtonHumanVerification { message, .. }
        | ConnectionTestResult::Failed(message) => Err(message),
    }
}

async fn unlock_proton_keyring_for_profile(
    profile: &AccountConnectionProfile,
    session: ProtonSession,
) -> ecclesiamail_protocols::proton::ProtonResult<()> {
    let cfg = ProtonDirectConfig::new(session, profile.api_base_url.as_deref(), None)?;
    let mut adapter = ProtonDirectAdapter::new(cfg)?;
    let mailbox_pw = profile.effective_mailbox_password();
    adapter
        .unlock_openpgp_keyring_live_with_hv(mailbox_pw.as_bytes(), profile.proton_hv_pair())
        .await
        .map(|_| ())
}

/// Detailed connection probe returning any newly authenticated Proton Direct session or live
/// `verify.proton.me` human-verification challenge metadata.
pub async fn test_account_connection_detailed(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
) -> ConnectionTestResult {
    let mut effective = profile.clone();
    effective.sanitize_profile_hosts();
    if let Err(err) = validate_otp_provider_compatibility(&effective) {
        return ConnectionTestResult::Failed(err);
    }
    let profile = &effective;
    if account.provider == ProviderKind::ProtonDirect
        && profile.bridge_mode != BridgeTransportMode::ProtonBridge
    {
        let lock = proton_account_refresh_lock(&account.id);
        let _guard = lock.lock().await;
        return match resolve_proton_session_raw(profile).await {
            Ok((mut session, mut new_stored)) => {
                let first_err = unlock_proton_keyring_for_profile(profile, session.clone())
                    .await
                    .err();
                let final_err = match first_err {
                    None => None,
                    Some(err) if err.is_unauthorized() && profile.proton_session.is_some() => {
                        match refresh_or_relogin_proton_session(profile, &session).await {
                            Ok((refreshed, stored)) => {
                                session = refreshed;
                                new_stored = Some(stored);
                                unlock_proton_keyring_for_profile(profile, session.clone())
                                    .await
                                    .err()
                            }
                            Err(refresh_err) => Some(refresh_err),
                        }
                    }
                    Some(err) => Some(err),
                };

                if let Some(err) = final_err {
                    return match err {
                        ProtonError::HumanVerificationRequired {
                            verification_url,
                            token_type,
                            verification_token,
                            ..
                        } => ConnectionTestResult::ProtonHumanVerification {
                            message: format!(
                                "Proton asked for human verification. Complete the check in your browser at {verification_url}, then click I've completed verification below (or switch to Proton Mail Bridge on 127.0.0.1:1143)."
                            ),
                            verification_url,
                            token_type,
                            verification_token,
                        },
                        ProtonError::KeyringLocked(_) if session.two_password_mode => {
                            ConnectionTestResult::Failed(
                                "Proton signed in cleanly, but Two-Password Mode is enabled on this account. Enter your second Mailbox password in the Proton Direct section and try again."
                                    .to_owned(),
                            )
                        }
                        other => ConnectionTestResult::Failed(plain_proton_error(&other)),
                    };
                }
                let stored = new_stored.or_else(|| Some(StoredProtonSession::from(&session)));
                ConnectionTestResult::Connected {
                    summary: format!(
                        "Connected directly to Proton Mail as {} (no bridge required).",
                        profile.effective_username()
                    ),
                    updated_proton_session: stored,
                }
            }
            Err(ProtonError::HumanVerificationRequired {
                verification_url,
                token_type,
                verification_token,
                ..
            }) => ConnectionTestResult::ProtonHumanVerification {
                message: format!(
                    "Proton asked for human verification. Complete the check in your browser at {verification_url}, then click I've completed verification below (or switch to Proton Mail Bridge on 127.0.0.1:1143)."
                ),
                verification_url,
                token_type,
                verification_token,
            },
            Err(err) => ConnectionTestResult::Failed(plain_proton_error(&err)),
        };
    }

    match test_account_connection_non_proton(account, profile).await {
        Ok(summary) => ConnectionTestResult::Connected {
            summary,
            updated_proton_session: None,
        },
        Err(err) => ConnectionTestResult::Failed(err),
    }
}

async fn test_account_connection_non_proton(
    account: &AccountRecord,
    profile: &AccountConnectionProfile,
) -> Result<String, String> {
    match account.provider {
        ProviderKind::LocalOnly => Ok("Local mailbox ready on this device.".to_owned()),
        ProviderKind::Imap => {
            let adapter = build_imap_adapter(profile)?;
            let caps = adapter
                .connect_and_probe_capabilities()
                .await
                .map_err(|e| format_provider_protocol_error(profile, &e))?;
            let host = profile.inbound_host.as_deref().unwrap_or("IMAP server");
            let rev = if caps.imap4rev2 {
                "IMAP4rev2"
            } else {
                "IMAP4rev1"
            };
            Ok(format!("Connected to {host} ({rev})."))
        }
        ProviderKind::Gmail if !profile.use_xoauth2 => {
            let adapter = build_imap_adapter(profile)?;
            let caps = adapter
                .connect_and_probe_capabilities()
                .await
                .map_err(|e| format_provider_protocol_error(profile, &e))?;
            let host = profile.inbound_host.as_deref().unwrap_or("imap.gmail.com");
            let rev = if caps.imap4rev2 {
                "IMAP4rev2"
            } else {
                "IMAP4rev1"
            };
            Ok(format!("Connected to {host} ({rev})."))
        }
        ProviderKind::MicrosoftGraph if !profile.use_xoauth2 => {
            let adapter = build_imap_adapter(profile)?;
            let caps = adapter
                .connect_and_probe_capabilities()
                .await
                .map_err(|e| format_provider_protocol_error(profile, &e))?;
            let host = profile
                .inbound_host
                .as_deref()
                .unwrap_or("outlook.office365.com");
            let rev = if caps.imap4rev2 {
                "IMAP4rev2"
            } else {
                "IMAP4rev1"
            };
            Ok(format!("Connected to {host} ({rev})."))
        }
        ProviderKind::Jmap => {
            if is_fastmail_app_password_profile(profile) {
                let imap_profile = fastmail_imap_fallback_profile(profile);
                let adapter = build_imap_adapter(&imap_profile)?;
                let caps = adapter
                    .connect_and_probe_capabilities()
                    .await
                    .map_err(|e| format_provider_protocol_error(profile, &e))?;
                let rev = if caps.imap4rev2 {
                    "IMAP4rev2"
                } else {
                    "IMAP4rev1"
                };
                Ok(format!(
                    "Connected to imap.fastmail.com ({rev} with Fastmail App Password)."
                ))
            } else {
                let session_url = profile
                    .jmap_session_url
                    .clone()
                    .ok_or_else(|| "Missing JMAP session URL.".to_owned())?;
                let adapter = build_jmap_adapter(profile, session_url)?;
                let session = adapter
                    .fetch_session()
                    .await
                    .map_err(|e| format_provider_protocol_error(profile, &e))?;
                Ok(format!("Connected as {} via JMAP.", session.username))
            }
        }
        ProviderKind::ProtonDirect if profile.bridge_mode == BridgeTransportMode::ProtonBridge => {
            let adapter = build_imap_adapter(profile)?;
            let caps = adapter
                .connect_and_probe_capabilities()
                .await
                .map_err(|e| plain_protocol_error(&e))?;
            let rev = if caps.imap4rev2 {
                "IMAP4rev2"
            } else {
                "IMAP4rev1"
            };
            Ok(format!(
                "Connected to Proton Mail Bridge on 127.0.0.1 ({rev})."
            ))
        }
        ProviderKind::AsterPack => match profile.bridge_mode {
            BridgeTransportMode::AsterBridgeJmap => {
                let session_url = profile.jmap_session_url.clone().unwrap_or_else(|| {
                    format!("https://127.0.0.1:{ASTER_BRIDGE_DEFAULT_JMAP_PORT}/.well-known/jmap")
                });
                let adapter = build_jmap_adapter(profile, session_url)?;
                let session = adapter
                    .fetch_session()
                    .await
                    .map_err(|e| plain_protocol_error(&e))?;
                Ok(format!(
                    "Connected to Aster Bridge JMAP on 127.0.0.1 as {}.",
                    session.username
                ))
            }
            BridgeTransportMode::AsterBridgeImap => {
                let adapter = build_imap_adapter(profile)?;
                let caps = adapter
                    .connect_and_probe_capabilities()
                    .await
                    .map_err(|e| plain_protocol_error(&e))?;
                let rev = if caps.imap4rev2 {
                    "IMAP4rev2"
                } else {
                    "IMAP4rev1"
                };
                Ok(format!("Connected to Aster Bridge IMAP on 127.0.0.1 ({rev})."))
            }
            BridgeTransportMode::Direct | BridgeTransportMode::ProtonBridge => {
                let adapter = build_aster_direct_adapter(profile)?;
                let identity = adapter
                    .verify_direct_session()
                    .await
                    .map_err(|e| plain_protocol_error(&e))?;
                Ok(format!(
                    "Connected directly to Aster Mail as {identity} (no bridge required)."
                ))
            }
        },
        ProviderKind::Gmail
        | ProviderKind::MicrosoftGraph
        | ProviderKind::ExchangeEws
        | ProviderKind::ExchangeEas
        | ProviderKind::Pop3
        | ProviderKind::ProtonDirect => {
            let empty_cursors = PersistedSyncCursors::default();
            let outcome = sync_account_live(account, profile, &empty_cursors, 1).await?;
            Ok(format!(
                "Connected cleanly to {} ({} recent message(s) checked).",
                account.display_name,
                outcome.fetched.len()
            ))
        }
        ProviderKind::TutaPack => Err(
            "Tuta uses a closed proprietary protocol without public IMAP/JMAP access. Use Custom IMAP/SMTP with a local gateway or await official Tuta partner access."
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_sweep_otp_delivery_modes_combine_without_persisting_otp() {
        let mut overrides = ManualServerOverrides {
            two_factor_code: Some("482910".to_owned()),
            otp_delivery_mode: OtpDeliveryMode::Auto,
            ..ManualServerOverrides::default()
        };
        let imap = AccountConnectionProfile::build(
            "user@yahoo.com",
            ProviderKind::Imap,
            None,
            "s3cr3t",
            &overrides,
        );
        assert_eq!(imap.effective_login_secret().as_str(), "s3cr3t482910");
        let serialized = imap.encode_to_vault_bytes().expect("serializes");
        let json = String::from_utf8(serialized.to_vec()).expect("utf8");
        assert!(
            !json.contains("482910"),
            "ephemeral OTP must never be saved"
        );

        let proton = AccountConnectionProfile::build(
            "user@proton.me",
            ProviderKind::ProtonDirect,
            None,
            "s3cr3t",
            &overrides,
        );
        assert_eq!(
            proton.effective_login_secret().as_str(),
            "s3cr3t",
            "Proton Direct uses separate /auth/v4/2fa step in Auto mode"
        );

        overrides.otp_delivery_mode = OtpDeliveryMode::AppendComma;
        let comma = AccountConnectionProfile::build(
            "user@corp.example",
            ProviderKind::Imap,
            None,
            "s3cr3t",
            &overrides,
        );
        assert_eq!(comma.effective_login_secret().as_str(), "s3cr3t,482910");

        overrides.otp_delivery_mode = OtpDeliveryMode::AppendColon;
        let colon = AccountConnectionProfile::build(
            "user@corp.example",
            ProviderKind::Imap,
            None,
            "s3cr3t",
            &overrides,
        );
        assert_eq!(colon.effective_login_secret().as_str(), "s3cr3t:482910");

        overrides.otp_delivery_mode = OtpDeliveryMode::SeparateStep;
        let sep = AccountConnectionProfile::build(
            "user@corp.example",
            ProviderKind::Imap,
            None,
            "s3cr3t",
            &overrides,
        );
        assert_eq!(sep.effective_login_secret().as_str(), "s3cr3t");
    }

    #[test]
    fn gmail_app_password_uses_imap_and_smtp_without_forcing_xoauth2() {
        let profile = AccountConnectionProfile::build(
            "alice@gmail.com",
            ProviderKind::Gmail,
            None,
            "abcd efgh ijkl mnop",
            &ManualServerOverrides::default(),
        );
        assert!(
            !profile.use_xoauth2,
            "App Password login must not force XOAUTH2"
        );
        assert_eq!(profile.inbound_host.as_deref(), Some("imap.gmail.com"));
        assert_eq!(profile.smtp_host.as_deref(), Some("smtp.gmail.com"));
        assert_eq!(
            profile.normalized_imap_smtp_password().as_str(),
            "abcdefghijklmnop",
            "Gmail 16-char App Password spaces must be stripped cleanly"
        );

        // Regression test: broken REST API URL passed via ManualServerOverrides must heal to
        // `imap.gmail.com:993` rather than dialing `https://gmail.googleapis.com/gmail/v1:443`.
        let broken_override = ManualServerOverrides {
            inbound_host: Some("https://gmail.googleapis.com/gmail/v1".to_owned()),
            inbound_port: Some(443),
            ..ManualServerOverrides::default()
        };
        let healed = AccountConnectionProfile::build(
            "alice@gmail.com",
            ProviderKind::Gmail,
            None,
            "abcd efgh ijkl mnop",
            &broken_override,
        );
        assert_eq!(healed.inbound_host.as_deref(), Some("imap.gmail.com"));
        assert_eq!(healed.inbound_port, Some(993));

        // Yahoo App Password spaces strip cleanly and OTP preflight gives actionable guidance.
        let yahoo_app = AccountConnectionProfile::build(
            "bob@yahoo.com",
            ProviderKind::Imap,
            None,
            "qwer tyui opas dfgh",
            &ManualServerOverrides::default(),
        );
        assert_eq!(
            yahoo_app.normalized_imap_smtp_password().as_str(),
            "qwertyuiopasdfgh"
        );
        assert!(validate_otp_provider_compatibility(&yahoo_app).is_ok());

        let yahoo_with_otp = AccountConnectionProfile::build(
            "bob@yahoo.com",
            ProviderKind::Imap,
            None,
            "regular-pass",
            &ManualServerOverrides {
                two_factor_code: Some("402565".to_owned()),
                ..ManualServerOverrides::default()
            },
        );
        let yahoo_err =
            validate_otp_provider_compatibility(&yahoo_with_otp).expect_err("rejects yahoo otp");
        assert!(yahoo_err.contains("Yahoo App Password"));

        let gmail_with_otp = AccountConnectionProfile::build(
            "alice@gmail.com",
            ProviderKind::Gmail,
            None,
            "regular-pass",
            &ManualServerOverrides {
                two_factor_code: Some("402565".to_owned()),
                ..ManualServerOverrides::default()
            },
        );
        let gmail_err =
            validate_otp_provider_compatibility(&gmail_with_otp).expect_err("rejects gmail otp");
        assert!(gmail_err.contains("Google App Password"));
    }

    #[tokio::test]
    async fn sync_via_provider_fetches_newest_first_without_skipping_or_duplicating() {
        use std::collections::BTreeSet;
        use std::sync::Mutex;

        use ecclesiamail_protocols::{
            BoxFuture, FlagMutation, IdleEvent, Mailbox, MailboxRole as ProtoRole, MessageEnvelope,
            ProtocolResult, ProviderCapabilities, RawMessage, SyncDelta,
        };

        struct StubImap {
            total_uids: u64,
            fail_once_uid: Mutex<Option<u64>>,
        }

        impl EmailProvider for StubImap {
            fn capabilities(&self) -> ProviderCapabilities {
                ProviderCapabilities {
                    protocol_name: "imap-test".to_owned(),
                    supports_idle_push: false,
                    supports_condstore: false,
                    supports_multi_label: false,
                    supports_server_search: false,
                    supports_delegation: false,
                    supports_native_send: false,
                    max_message_bytes: None,
                }
            }

            fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
                let total = self.total_uids;
                Box::pin(async move {
                    Ok(vec![Mailbox {
                        id: "INBOX".to_owned(),
                        name: "Inbox".to_owned(),
                        delimiter: Some('/'),
                        role: ProtoRole::Inbox,
                        uid_validity: Some(7),
                        uid_next: Some(total + 1),
                        highest_mod_seq: None,
                        total_messages: total,
                        unread_messages: total,
                        selectable: true,
                        delegated_owner: None,
                    }])
                })
            }

            fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
                let start = cursor.highest_uid.map_or(1, |h| h + 1);
                let total = self.total_uids;
                Box::pin(async move {
                    let mut upserted = Vec::new();
                    for uid in start..=total {
                        let mut mbs = BTreeSet::new();
                        mbs.insert("INBOX".to_owned());
                        upserted.push(MessageEnvelope {
                            remote_id: uid.to_string(),
                            remote_uid: Some(uid),
                            canonical_msg_id: format!("msg-{uid}@test.example"),
                            remote_thread_id: None,
                            mailbox_ids: mbs,
                            from: None,
                            to: Vec::new(),
                            cc: Vec::new(),
                            subject: format!("Message {uid}"),
                            date: Utc::now(),
                            snippet: None,
                            flags: FlagSet::new(),
                            size_bytes: 64,
                            mod_seq: None,
                            in_reply_to: None,
                            references: Vec::new(),
                            has_attachments: false,
                        });
                    }
                    Ok(SyncDelta {
                        upserted,
                        flag_changes: Vec::new(),
                        vanished_ids: Vec::new(),
                        next_cursor: SyncCursor {
                            mailbox_id: "INBOX".to_owned(),
                            uid_validity: Some(7),
                            highest_uid: Some(total),
                            highest_mod_seq: None,
                            state_token: None,
                        },
                        has_more: false,
                    })
                })
            }

            fn fetch_message(
                &self,
                _mailbox_id: &str,
                remote_id: &str,
            ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
                let uid = remote_id.parse::<u64>().unwrap_or(0);
                let should_fail = {
                    let mut guard = self.fail_once_uid.lock().expect("lock");
                    if *guard == Some(uid) {
                        *guard = None;
                        true
                    } else {
                        false
                    }
                };
                let remote_id = remote_id.to_owned();
                Box::pin(async move {
                    if should_fail {
                        return Err(ProtocolError::Transport("transient blip".to_owned()));
                    }
                    let raw = format!(
                        "From: a@test.example\r\nTo: b@test.example\r\nMessage-ID: <msg-{remote_id}@test.example>\r\nSubject: Msg {remote_id}\r\n\r\nBody {remote_id}\r\n"
                    )
                    .into_bytes();
                    Ok(RawMessage {
                        envelope: MessageEnvelope {
                            remote_id: remote_id.clone(),
                            remote_uid: Some(uid),
                            canonical_msg_id: format!("msg-{remote_id}@test.example"),
                            remote_thread_id: None,
                            mailbox_ids: BTreeSet::new(),
                            from: None,
                            to: Vec::new(),
                            cc: Vec::new(),
                            subject: format!("Msg {remote_id}"),
                            date: Utc::now(),
                            snippet: None,
                            flags: FlagSet::new(),
                            size_bytes: raw.len() as u64,
                            mod_seq: None,
                            in_reply_to: None,
                            references: Vec::new(),
                            has_attachments: false,
                        },
                        raw_rfc5322: raw,
                    })
                })
            }

            fn apply_flags(
                &self,
                _mailbox_id: &str,
                _remote_ids: &[String],
                _mutation: &FlagMutation,
            ) -> BoxFuture<'_, ProtocolResult<()>> {
                Box::pin(async { Ok(()) })
            }

            fn move_message(
                &self,
                _source_mailbox: &str,
                _dest_mailbox: &str,
                _remote_ids: &[String],
            ) -> BoxFuture<'_, ProtocolResult<()>> {
                Box::pin(async { Ok(()) })
            }

            fn append_message(
                &self,
                _mailbox_id: &str,
                _raw_rfc5322: &[u8],
                _flags: &FlagSet,
            ) -> BoxFuture<'_, ProtocolResult<String>> {
                Box::pin(async { Ok("stub-appended".to_owned()) })
            }

            fn send_message(
                &self,
                _message: &OutboundMessage,
            ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
                Box::pin(async { Err(ProtocolError::Unsupported("stub".to_owned())) })
            }

            fn idle_watch(
                &self,
                _mailbox_id: &str,
                _timeout: Duration,
            ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
                Box::pin(async { Ok(IdleEvent::Timeout) })
            }
        }

        let stub = StubImap {
            total_uids: 40,
            fail_once_uid: Mutex::new(Some(35)),
        };
        let acc = AccountId::new("acc-imap-test");
        let mut cursors = PersistedSyncCursors::default();

        // Pass 1 (cap 30): fetches newest 30 (UIDs 40..=11) minus transient failure on UID 35 -> 29 fetched, cursor NOT advanced!
        let pass1 = sync_via_provider(&stub, &acc, &cursors, 30, 0)
            .await
            .expect("pass 1");
        assert_eq!(pass1.fetched.len(), 29);
        assert_eq!(
            pass1.fetched[0].remote_uid,
            Some(40),
            "newest message must arrive first"
        );
        assert!(
            pass1.updated_cursors.is_empty(),
            "cursor must not advance while unfetched or failed messages remain"
        );
        for (mb, rid) in &pass1.fetched_remote_ids {
            cursors.record_fetched_remote_id(&acc, mb, rid.clone());
        }

        // Pass 2 (cap 30): fetches remaining 11 unseen messages (UID 35 retry + UIDs 10..=1), zero duplicates, cursor advances to 40!
        let pass2 = sync_via_provider(&stub, &acc, &cursors, 30, 0)
            .await
            .expect("pass 2");
        assert_eq!(pass2.fetched.len(), 11);
        assert_eq!(pass2.updated_cursors.len(), 1);
        assert_eq!(pass2.updated_cursors[0].highest_uid, Some(40));
        for cur in pass2.updated_cursors {
            cursors.put_cursor(&acc, cur);
        }
        for mb in pass2.completed_mailboxes {
            cursors.clear_fetched_remote_ids(&acc, &mb);
        }

        let all_uids: BTreeSet<u64> = pass1
            .fetched
            .iter()
            .chain(&pass2.fetched)
            .filter_map(|m| m.remote_uid)
            .collect();
        assert_eq!(
            all_uids.len(),
            40,
            "all 40 messages collected with zero skips"
        );

        // Pass 3: cursor is at 40, nothing new -> 0 fetched!
        let pass3 = sync_via_provider(&stub, &acc, &cursors, 30, 0)
            .await
            .expect("pass 3");
        assert!(pass3.fetched.is_empty());

        // Pre-filtering against known local UIDs skips already-stored messages even when cursors
        // are reset (e.g. "Load older messages").
        let fresh_cursors = PersistedSyncCursors::default();
        let mut known = HashMap::new();
        known.insert(MailboxRole::Inbox, (1u32..=38u32).collect::<HashSet<u32>>());
        let prefiltered =
            sync_via_provider_with_known_uids(&stub, &acc, &fresh_cursors, &known, 30, 0)
                .await
                .expect("prefiltered pass");
        assert_eq!(
            prefiltered.fetched.len(),
            2,
            "only UIDs 39 and 40 should be downloaded when 1..=38 are already stored locally"
        );
        assert_eq!(prefiltered.fetched[0].remote_uid, Some(40));
        assert_eq!(prefiltered.fetched[1].remote_uid, Some(39));
    }

    #[test]
    fn heals_ethermail_runbox_zoho_and_routes_fastmail_app_passwords_cleanly() {
        let mut eth = AccountConnectionProfile::build(
            "0x54E6f93E65e270856F936271E6b9E0a8f9174180@ethermail.io",
            ProviderKind::Imap,
            None,
            "MyCustomPass!\n",
            &ManualServerOverrides {
                smtp_host: Some("mail.ethermail.io".to_owned()),
                smtp_port: Some(465),
                ..ManualServerOverrides::default()
            },
        );
        eth.sanitize_profile_hosts();
        assert_eq!(eth.smtp_port, Some(587));
        assert_eq!(eth.smtp_tls, Some(TlsMode::StartTls));
        assert_eq!(
            eth.effective_username(),
            "0x54e6f93e65e270856f936271e6b9e0a8f9174180@ethermail.io"
        );
        assert_eq!(
            eth.normalized_imap_smtp_password().as_str(),
            "MyCustomPass!"
        );

        let mut runbox = AccountConnectionProfile::build(
            "alice@runbox.com",
            ProviderKind::Imap,
            None,
            "secret",
            &ManualServerOverrides {
                smtp_host: Some("mail.runbox.com".to_owned()),
                smtp_port: Some(587),
                ..ManualServerOverrides::default()
            },
        );
        runbox.sanitize_profile_hosts();
        assert_eq!(runbox.smtp_port, Some(465));
        assert_eq!(runbox.smtp_tls, Some(TlsMode::ImplicitTls));

        let mut zoho_personal = AccountConnectionProfile::build(
            "alice@zoho.com",
            ProviderKind::Imap,
            None,
            "abcd efgh ijkl mnop",
            &ManualServerOverrides {
                inbound_host: Some("imappro.zoho.com".to_owned()),
                smtp_host: Some("smtppro.zoho.com".to_owned()),
                ..ManualServerOverrides::default()
            },
        );
        zoho_personal.sanitize_profile_hosts();
        assert_eq!(zoho_personal.inbound_host.as_deref(), Some("imap.zoho.com"));
        assert_eq!(zoho_personal.smtp_host.as_deref(), Some("smtp.zoho.com"));
        assert_eq!(
            zoho_personal.normalized_imap_smtp_password().as_str(),
            "abcdefghijklmnop"
        );

        let fm_app_pw = AccountConnectionProfile::build(
            "alice@fastmail.com",
            ProviderKind::Jmap,
            None,
            "abcd efgh ijkl mnop",
            &ManualServerOverrides::default(),
        );
        assert!(is_fastmail_app_password_profile(&fm_app_pw));
        let fm_imap = fastmail_imap_fallback_profile(&fm_app_pw);
        assert_eq!(fm_imap.inbound_host.as_deref(), Some("imap.fastmail.com"));
        assert_eq!(fm_imap.inbound_port, Some(993));

        let fm_api_token = AccountConnectionProfile::build(
            "alice@fastmail.com",
            ProviderKind::Jmap,
            None,
            "fmu1-12345678-abcdef",
            &ManualServerOverrides::default(),
        );
        assert!(!is_fastmail_app_password_profile(&fm_api_token));

        let mut proton_hv = AccountConnectionProfile::build(
            "user@proton.me",
            ProviderKind::ProtonDirect,
            None,
            "secret-pass",
            &ManualServerOverrides::default(),
        );
        proton_hv.proton_hv_token_type = Some("captcha".to_owned());
        proton_hv.proton_hv_token = Some("hv-token-123".to_owned());
        assert_eq!(
            proton_hv.proton_hv_pair(),
            Some(("captcha", "hv-token-123"))
        );
        let serialized_hv = proton_hv.encode_to_vault_bytes().expect("serializes");
        let serialized_hv_str = String::from_utf8(serialized_hv.to_vec()).expect("utf8");
        assert!(
            !serialized_hv_str.contains("hv-token-123"),
            "ephemeral Proton HV token must never persist to disk"
        );

        // EtherMail custom alias works directly as login username without requiring a 0x override,
        // and preserves intentional spaces inside IMAP passwords while stripping CR/LF.
        let eth_alias_direct = AccountConnectionProfile::build(
            "operator@ethermail.io",
            ProviderKind::Imap,
            None,
            " My Custom Pass! \r\n",
            &ManualServerOverrides::default(),
        );
        assert_eq!(eth_alias_direct.email, "operator@ethermail.io");
        assert_eq!(
            eth_alias_direct.effective_username(),
            "operator@ethermail.io"
        );
        assert_eq!(
            eth_alias_direct.normalized_imap_smtp_password().as_str(),
            " My Custom Pass! "
        );

        // Optional explicit 0x wallet login override still lowercases EIP-55 mixed-case hex cleanly.
        let eth_alias = AccountConnectionProfile::build(
            "operator@ethermail.io",
            ProviderKind::Imap,
            None,
            "ImapPass42!",
            &ManualServerOverrides {
                username: Some(
                    "0x54E6f93E65e270856F936271E6b9E0a8f9174180@ethermail.io".to_owned(),
                ),
                ..ManualServerOverrides::default()
            },
        );
        assert_eq!(eth_alias.email, "operator@ethermail.io");
        assert_eq!(
            eth_alias.effective_username(),
            "0x54e6f93e65e270856f936271e6b9e0a8f9174180@ethermail.io"
        );

        // Proton Two-Password Mode uses explicit mailbox password when provided and falls back to secret otherwise.
        let proton_2pw = AccountConnectionProfile::build(
            "user@proton.me",
            ProviderKind::ProtonDirect,
            None,
            "login-pass",
            &ManualServerOverrides {
                mailbox_password: Some("mailbox-unlock-pass".to_owned()),
                ..ManualServerOverrides::default()
            },
        );
        assert_eq!(
            proton_2pw.effective_mailbox_password().as_str(),
            "mailbox-unlock-pass"
        );
        assert_eq!(
            proton_hv.effective_mailbox_password().as_str(),
            "secret-pass"
        );
    }

    #[test]
    fn proton_proactive_refresh_window_and_rate_limit_detection_work() {
        let now_ms = 1_750_000_000_000i64;
        let fresh = StoredProtonSession {
            uid: "u1".to_owned(),
            access_token: "a1".to_owned(),
            refresh_token: "r1".to_owned(),
            scopes: vec!["full".to_owned()],
            server_proof: "p1".to_owned(),
            two_password_mode: false,
            session_cookies: None,
            refreshed_at_ms: now_ms - (2 * 60 * 60 * 1000),
        };
        assert!(!fresh.should_proactively_refresh(now_ms));

        let stale = StoredProtonSession {
            refreshed_at_ms: now_ms - (11 * 60 * 60 * 1000),
            ..fresh.clone()
        };
        assert!(stale.should_proactively_refresh(now_ms));

        let legacy_no_timestamp = StoredProtonSession {
            refreshed_at_ms: 0,
            ..fresh
        };
        assert!(!legacy_no_timestamp.should_proactively_refresh(now_ms));

        assert!(is_rate_limit_error_message(
            "The mail server asked us to slow down. Please try again in a moment."
        ));
        assert!(is_rate_limit_error_message(
            "E0002 NO [LIMIT] AUTHENTICATE Rate limit hit."
        ));
        assert!(!is_rate_limit_error_message(
            "Sign-in was refused by the mail server (AUTHENTICATIONFAILED)."
        ));
    }
}
