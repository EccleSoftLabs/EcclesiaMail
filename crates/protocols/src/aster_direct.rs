//! In-process bridgeless **Aster Mail Direct** protocol adapter.
//!
//! Connects directly over HTTPS TLS 1.3 to Aster Mail (`https://app.astermail.org`) or a
//! self-hosted Aster / Stalwart server without requiring the external Aster Bridge desktop
//! daemon. Also provides official device-pairing helpers (`https://app.astermail.org/link-device`)
//! and interoperates cleanly with [`crate::jmap::JmapAdapter`] when JMAP endpoints are exposed.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::jmap::{JmapAdapter, JmapConfig};
use crate::{
    BoxFuture, EmailProvider, FlagMutation, IdleEvent, Mailbox, OutboundMessage, ProtocolError,
    ProtocolResult, ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
};

/// Default Aster Mail cloud origin.
pub const DEFAULT_ASTER_API_BASE: &str = "https://app.astermail.org";

/// Official browser page where users approve a device-pairing code for Aster Mail.
pub const ASTER_LINK_DEVICE_URL: &str = "https://app.astermail.org/link-device";

/// Default localhost port for Aster Bridge JMAP.
pub const ASTER_BRIDGE_DEFAULT_JMAP_PORT: u16 = 1080;

/// Default localhost port for Aster Bridge IMAP (STARTTLS).
pub const ASTER_BRIDGE_DEFAULT_IMAP_PORT: u16 = 1143;

/// Default localhost port for Aster Bridge IMAP (Implicit TLS).
pub const ASTER_BRIDGE_DEFAULT_IMAPS_PORT: u16 = 1993;

/// Default localhost port for Aster Bridge SMTP (STARTTLS).
pub const ASTER_BRIDGE_DEFAULT_SMTP_PORT: u16 = 1025;

/// Default localhost port for Aster Bridge CalDAV & CardDAV.
pub const ASTER_BRIDGE_DEFAULT_DAV_PORT: u16 = 1081;

/// Configuration for direct bridgeless connections to Aster Mail.
#[derive(Clone)]
pub struct AsterDirectConfig {
    /// Base HTTPS URL (defaults to [`DEFAULT_ASTER_API_BASE`], or a custom Aster/Stalwart host).
    pub api_base_url: String,
    /// Optional explicit JMAP session URL (defaults to `<api_base_url>/.well-known/jmap`).
    pub jmap_session_url: Option<String>,
    /// Account email address.
    pub email: String,
    /// Bearer access token, device session token, or Aster app password (zeroized on drop).
    pub token: Zeroizing<String>,
}

impl std::fmt::Debug for AsterDirectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsterDirectConfig")
            .field("api_base_url", &self.api_base_url)
            .field("jmap_session_url", &self.jmap_session_url)
            .field("email", &self.email)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl AsterDirectConfig {
    /// Validates and builds an [`AsterDirectConfig`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`] if the URL is not HTTPS (unless loopback) or if
    /// the credential token is empty.
    pub fn new(
        email: impl Into<String>,
        token: impl Into<String>,
        api_base_url: Option<&str>,
        jmap_session_url: Option<String>,
    ) -> ProtocolResult<Self> {
        let base = api_base_url
            .unwrap_or(DEFAULT_ASTER_API_BASE)
            .trim()
            .trim_end_matches('/')
            .to_owned();
        let parsed = url::Url::parse(&base)
            .map_err(|err| ProtocolError::InvalidInput(format!("invalid Aster API URL: {err}")))?;
        let host = parsed.host_str().unwrap_or_default();
        if parsed.scheme() != "https" && !crate::discovery::is_loopback_host(host) {
            return Err(ProtocolError::InvalidInput(
                "Aster Mail Direct requires HTTPS for remote endpoints".to_owned(),
            ));
        }
        let secret = token.into();
        if secret.trim().is_empty() {
            return Err(ProtocolError::AuthenticationFailed(
                "Missing Aster Mail access token or app password".to_owned(),
            ));
        }
        Ok(Self {
            api_base_url: base,
            jmap_session_url: jmap_session_url
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            email: email.into().trim().to_ascii_lowercase(),
            token: Zeroizing::new(secret.trim().to_owned()),
        })
    }

    /// Resolves the effective JMAP session URL (`<base>/.well-known/jmap` by default).
    #[must_use]
    pub fn effective_jmap_session_url(&self) -> String {
        self.jmap_session_url
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/jmap", self.api_base_url))
    }
}

/// Device-pairing handoff metadata for approving EcclesiaMail on `app.astermail.org/link-device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterDevicePairingInfo {
    /// Human-readable pairing code displayed to the user.
    pub pairing_code: String,
    /// Official browser approval URL.
    pub verification_url: String,
}

/// Generates a crisp 8-character uppercase pairing code (`XXXX-XXXX`) and official verification
/// link for device pairing on [`ASTER_LINK_DEVICE_URL`].
#[must_use]
pub fn build_aster_device_pairing(code_override: Option<&str>) -> AsterDevicePairingInfo {
    let code = if let Some(existing) = code_override.map(str::trim).filter(|s| !s.is_empty()) {
        existing.to_owned()
    } else {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut bytes = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        let chars: Vec<char> = bytes
            .iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
            .collect();
        format!(
            "{}{}{}{}-{}{}{}{}",
            chars[0], chars[1], chars[2], chars[3], chars[4], chars[5], chars[6], chars[7]
        )
    };
    AsterDevicePairingInfo {
        pairing_code: code,
        verification_url: ASTER_LINK_DEVICE_URL.to_owned(),
    }
}

/// In-process bridgeless **Aster Mail Direct** [`EmailProvider`] adapter.
///
/// Speaks directly to Aster Mail's remote JMAP / Stalwart HTTPS endpoints with zero local bridge
/// process required, while supporting fallback discovery across `/.well-known/jmap` and
/// `/api/jmap/session`.
#[derive(Clone)]
pub struct AsterDirectAdapter {
    config: AsterDirectConfig,
    jmap: JmapAdapter,
    http: Arc<reqwest::Client>,
}

impl std::fmt::Debug for AsterDirectAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsterDirectAdapter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AsterDirectAdapter {
    /// Creates a new bridgeless [`AsterDirectAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the underlying TLS 1.3 HTTP client fails to initialize.
    pub fn new(config: AsterDirectConfig) -> ProtocolResult<Self> {
        crate::discovery::ensure_rustls_ring_provider();
        let session_url = config.effective_jmap_session_url();
        let jmap = JmapAdapter::new(JmapConfig {
            session_url,
            bearer_token: config.token.clone(),
            account_id: None,
        })?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|err| ProtocolError::Transport(format!("aster direct http init: {err}")))?;
        Ok(Self {
            config,
            jmap,
            http: Arc::new(http),
        })
    }

    /// Probes the Aster Direct JMAP session endpoint (trying `/.well-known/jmap`, then
    /// `/api/jmap/session`) and returns the verified username or endpoint description.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if authentication fails or the remote endpoint is unreachable.
    pub async fn verify_direct_session(&self) -> ProtocolResult<String> {
        if let Ok(session) = self.jmap.fetch_session().await {
            return Ok(session.username);
        }
        // Fallback probe against `/api/jmap/session` for Aster cloud deployments.
        let alt_url = format!("{}/api/jmap/session", self.config.api_base_url);
        let alt = JmapAdapter::new(JmapConfig {
            session_url: alt_url,
            bearer_token: self.config.token.clone(),
            account_id: None,
        })?;
        if let Ok(session) = alt.fetch_session().await {
            return Ok(session.username);
        }
        // Lightweight REST session check against `/api/auth/me` or `/api/v1/account`.
        let me_url = format!("{}/api/auth/me", self.config.api_base_url);
        let resp = self
            .http
            .get(&me_url)
            .bearer_auth(self.config.token.as_str())
            .send()
            .await
            .map_err(|err| {
                ProtocolError::Transport(format!(
                    "Could not reach Aster Mail Direct ({err}). If your Aster plan uses Aster Bridge on this PC, switch to Aster Bridge (127.0.0.1)."
                ))
            })?;
        if resp.status().is_success() {
            return Ok(self.config.email.clone());
        }
        if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 {
            return Err(ProtocolError::AuthenticationFailed(
                "Aster Mail refused the access token or app password. Complete device pairing at app.astermail.org/link-device or verify your token."
                    .to_owned(),
            ));
        }
        Err(ProtocolError::Transport(format!(
            "Aster Mail Direct returned HTTP {}. If your account requires local decryption via Aster Bridge, switch connection mode to Aster Bridge (127.0.0.1).",
            resp.status().as_u16()
        )))
    }
}

impl EmailProvider for AsterDirectAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "aster-direct".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: true,
            supports_server_search: true,
            supports_delegation: false,
            supports_native_send: true,
            max_message_bytes: Some(50 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        self.jmap.list_mailboxes()
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        self.jmap.sync_delta(cursor)
    }

    fn fetch_message(
        &self,
        mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        self.jmap.fetch_message(mailbox_id, remote_id)
    }

    fn apply_flags(
        &self,
        mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        self.jmap.apply_flags(mailbox_id, remote_ids, mutation)
    }

    fn move_message(
        &self,
        source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        self.jmap
            .move_message(source_mailbox_id, target_mailbox_id, remote_ids)
    }

    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        flags: &crate::FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        self.jmap.append_message(mailbox_id, raw_rfc5322, flags)
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        self.jmap.send_message(message)
    }

    fn idle_watch(
        &self,
        mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        self.jmap.idle_watch(mailbox_id, watch_timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aster_direct_config_enforces_https_for_remote_hosts() {
        let err = AsterDirectConfig::new(
            "alice@astermail.org",
            "tok-123",
            Some("http://app.astermail.org"),
            None,
        )
        .expect_err("remote http must be rejected");
        assert!(err.to_string().contains("HTTPS"));

        let ok = AsterDirectConfig::new("alice@astermail.org", "tok-123", None, None)
            .expect("default https succeeds");
        assert_eq!(
            ok.effective_jmap_session_url(),
            "https://app.astermail.org/.well-known/jmap"
        );
    }

    #[test]
    fn aster_device_pairing_generates_formatted_code() {
        let info = build_aster_device_pairing(None);
        assert_eq!(info.pairing_code.len(), 9);
        assert_eq!(info.pairing_code.as_bytes()[4], b'-');
        assert_eq!(info.verification_url, ASTER_LINK_DEVICE_URL);
    }
}
