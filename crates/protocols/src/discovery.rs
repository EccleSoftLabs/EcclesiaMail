//! 5-Tier Zero-Configuration Account Auto-Discovery (`< 1.8 s` target) and BYO-OAuth PKCE support.
//!
//! Resolution order:
//! 1. RFC 6186 DNS SRV (`_jmap._tcp`, `_imaps._tcp`, `_submission._tcp`, `_pop3s._tcp`,
//!    `_caldavs._tcp`, `_carddavs._tcp`).
//! 2. Embedded global and regional ISPDB directory (`> 50` providers) + custom-domain MX
//!    fingerprinting (Proton Direct, signed `aster-transport.expack`, partner-gated
//!    `tuta-transport.expack`).
//! 3. Microsoft Autodiscover v2 JSON & v1 POX XML parser.
//! 4. Configuration profile (`.mobileconfig`) plist XML extractor.
//! 5. Concurrent TLS 1.3 port probing (`993`, `465`, `587`, `995`) with BYO [`OAuthClientOverride`]
//!    PKCE S256 support.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use quick_xml::Reader;
use quick_xml::events::Event;
use rand::RngCore as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{BoxFuture, ProtocolError, ProtocolResult, percent_encode_path_segment};

/// Default end-to-end discovery budget matching the `< 1.8 s` target.
pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(1_800);

/// TLS transport security mode for an email or DAV endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TlsMode {
    /// Implicit TLS 1.3 from connection byte zero (e.g., ports 443, 993, 465, 995).
    ImplicitTls,
    /// Explicit upgrade via `STARTTLS` / `STLS` (e.g., ports 587, 143, 110).
    StartTls,
}

/// Discovered mail protocol transport family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DiscoveredTransport {
    /// JMAP (RFC 8620/8621) session endpoint.
    Jmap {
        /// Well-known or advertised JMAP session URL.
        session_url: String,
    },
    /// Gmail REST API v1 with OAuth2 PKCE.
    GmailRest {
        /// API base URL.
        api_base_url: String,
    },
    /// Microsoft Graph Mail API v1.0.
    MicrosoftGraph {
        /// Graph API root URL.
        api_base_url: String,
    },
    /// On-premises Exchange EWS SOAP and/or Exchange ActiveSync (EAS).
    ExchangeEwsEas {
        /// EWS SOAP endpoint URL when advertised.
        ews_url: Option<String>,
        /// Exchange ActiveSync endpoint URL when advertised.
        eas_url: Option<String>,
    },
    /// Standard IMAP4rev2 + SMTP Submission endpoints.
    ImapSmtp {
        /// IMAP server host.
        imap_host: String,
        /// IMAP server port.
        imap_port: u16,
        /// IMAP TLS mode.
        imap_tls: TlsMode,
        /// Outbound SMTP submission host.
        smtp_host: String,
        /// Outbound SMTP submission port.
        smtp_port: u16,
        /// Outbound SMTP TLS mode.
        smtp_tls: TlsMode,
    },
    /// POP3 + SMTP Submission endpoints.
    Pop3Smtp {
        /// POP3 server host.
        pop3_host: String,
        /// POP3 server port.
        pop3_port: u16,
        /// POP3 TLS mode.
        pop3_tls: TlsMode,
        /// Outbound SMTP submission host.
        smtp_host: String,
        /// Outbound SMTP submission port.
        smtp_port: u16,
        /// Outbound SMTP TLS mode.
        smtp_tls: TlsMode,
    },
    /// In-process bridgeless Proton Direct transport (`crates/protocols::proton`).
    ProtonDirect {
        /// Proton API root URL.
        api_base_url: String,
    },
    /// Signed out-of-process sandboxed `.expack` transport (e.g., `aster-transport.expack`, `tuta-transport.expack`).
    SandboxedPack {
        /// Signed pack identifier to verify and launch inside the OS sandbox.
        pack_id: String,
        /// Whether vendor partner authorization is required before activation.
        partner_gated: bool,
    },
}

/// Optional companion CalDAV and CardDAV endpoints discovered for the same domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavEndpoints {
    /// Discovered CalDAV endpoint URL (RFC 4791 / RFC 6764).
    pub caldav_url: Option<String>,
    /// Discovered CardDAV endpoint URL (RFC 6352 / RFC 6764).
    pub carddav_url: Option<String>,
}

/// Bring-Your-Own OAuth2 client override with PKCE S256 support for corporate or self-registered apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientOverride {
    /// User- or organization-supplied OAuth2 `client_id`.
    pub client_id: String,
    /// OAuth2 authorization endpoint URL.
    pub auth_url: String,
    /// OAuth2 token exchange endpoint URL.
    pub token_url: String,
    /// Requested OAuth2 scopes.
    pub scopes: Vec<String>,
    /// Local loopback or custom-scheme redirect URI.
    pub redirect_uri: String,
}

/// Generated RFC 7636 PKCE S256 challenge bundle for an OAuth2 authorization flow.
///
/// Redacts the secret [`Self::verifier`] in `Debug` output and zeroizes it from heap memory on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PkceChallenge {
    /// High-entropy cryptographically random verifier (`43..=128` URL-safe characters).
    pub verifier: String,
    /// `BASE64URL-ENCODE(SHA256(ASCII(verifier)))` S256 challenge string.
    pub challenge: String,
    /// Always `"S256"`.
    #[zeroize(skip)]
    pub method: &'static str,
}

impl std::fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .field("method", &self.method)
            .finish()
    }
}

impl OAuthClientOverride {
    /// Generates a fresh RFC 7636 PKCE S256 verifier and challenge pair using OS CSPRNG.
    #[must_use]
    pub fn generate_pkce_s256() -> PkceChallenge {
        let mut entropy = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut entropy);
        let verifier = URL_SAFE_NO_PAD.encode(entropy);
        Self::pkce_from_verifier(verifier)
    }

    /// Computes a deterministic PKCE S256 challenge from an existing verifier (RFC 7636 §4.2).
    #[must_use]
    pub fn pkce_from_verifier(verifier: String) -> PkceChallenge {
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        PkceChallenge {
            verifier,
            challenge,
            method: "S256",
        }
    }

    /// Builds a complete RFC 6749 + RFC 7636 authorization URL with `code_challenge_method=S256`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`] if `auth_url` is malformed or `client_id` is empty.
    pub fn build_authorization_url(
        &self,
        pkce: &PkceChallenge,
        state: &str,
        login_hint: Option<&str>,
    ) -> ProtocolResult<String> {
        if self.client_id.trim().is_empty() {
            return Err(ProtocolError::InvalidInput(
                "OAuth client_id must not be empty".to_owned(),
            ));
        }
        let mut parsed = url::Url::parse(&self.auth_url)
            .map_err(|err| ProtocolError::InvalidInput(format!("invalid auth_url: {err}")))?;
        let scope_str = self.scopes.join(" ");
        {
            let mut pairs = parsed.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &self.client_id);
            pairs.append_pair("redirect_uri", &self.redirect_uri);
            if !scope_str.is_empty() {
                pairs.append_pair("scope", &scope_str);
            }
            pairs.append_pair("state", state);
            pairs.append_pair("code_challenge", &pkce.challenge);
            pairs.append_pair("code_challenge_method", pkce.method);
            if let Some(hint) = login_hint {
                pairs.append_pair("login_hint", hint);
            }
        }
        Ok(parsed.into())
    }
}

/// Discovery tier that produced the final [`DiscoveredAccountConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DiscoveryTier {
    /// Tier 1: RFC 6186 / RFC 6764 DNS SRV records.
    DnsSrv,
    /// Tier 2A: Embedded ISPDB provider directory lookup.
    EmbeddedIspdb,
    /// Tier 2B: Custom-domain MX host fingerprinting.
    MxFingerprint,
    /// Tier 3: Microsoft Autodiscover v2 JSON or v1 POX XML.
    MicrosoftAutodiscover,
    /// Tier 4: `.mobileconfig` XML plist profile import.
    MobileConfig,
    /// Tier 5: Concurrent TLS 1.3 port probing.
    TlsPortProbe,
}

/// Authentication mechanism required by a discovered provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AuthRequirement {
    /// OAuth2 PKCE (with optional user-supplied BYO [`OAuthClientOverride`]).
    OAuth2Pkce {
        /// Default authorization URL.
        auth_url: String,
        /// Default token URL.
        token_url: String,
        /// Recommended scopes.
        scopes: Vec<String>,
        /// Optional BYO client override.
        override_client: Option<OAuthClientOverride>,
    },
    /// Standard password or provider app-specific password.
    Password {
        /// Whether the provider requires an app-specific password (e.g., iCloud, QQ, NetEase).
        app_password_required: bool,
    },
    /// Proton SRP-6a + mailbox passphrase + optional 2FA TOTP.
    ProtonSrp,
    /// Delegated to a signed sandboxed `.expack` transport.
    SandboxedPackAuth,
}

/// Complete resolved account configuration produced by [`discover_account`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredAccountConfig {
    /// Normalized email address queried.
    pub email: String,
    /// Domain portion extracted from `email`.
    pub domain: String,
    /// Human-friendly provider label.
    pub provider_name: String,
    /// Tier that resolved this configuration.
    pub tier: DiscoveryTier,
    /// Primary mail transport configuration.
    pub transport: DiscoveredTransport,
    /// Required authentication strategy.
    pub auth: AuthRequirement,
    /// Optional companion CalDAV/CardDAV endpoints.
    pub dav: DavEndpoints,
    /// Default legacy charset hint when regional providers emit unlabelled headers.
    pub charset_hint: Option<String>,
}

/// DNS SRV record target returned by [`DnsLookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// Priority (lower is preferred).
    pub priority: u16,
    /// Weight for tie-breaking.
    pub weight: u16,
    /// Target TCP port.
    pub port: u16,
    /// Target hostname without trailing dot.
    pub target: String,
}

/// DNS MX record returned by [`DnsLookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// Preference (lower is preferred).
    pub preference: u16,
    /// Mail exchanger hostname without trailing dot.
    pub exchange: String,
}

/// Abstract DNS lookup interface allowing deterministic testing alongside live Hickory DNS.
pub trait DnsLookup: Send + Sync {
    /// Queries DNS SRV records for `service_name` (e.g., `"_imaps._tcp.example.com."`).
    fn lookup_srv(&self, service_name: &str) -> BoxFuture<'_, ProtocolResult<Vec<SrvRecord>>>;

    /// Queries DNS MX records for `domain` (e.g., `"example.com"`).
    fn lookup_mx(&self, domain: &str) -> BoxFuture<'_, ProtocolResult<Vec<MxRecord>>>;
}

/// Live system DNS resolver backed by [`hickory_resolver::TokioResolver`].
#[derive(Clone)]
pub struct SystemDnsLookup {
    resolver: Arc<TokioResolver>,
}

impl std::fmt::Debug for SystemDnsLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemDnsLookup").finish_non_exhaustive()
    }
}

impl SystemDnsLookup {
    /// Builds a resolver from host system DNS configuration.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if system resolver initialization fails.
    pub fn from_system_conf() -> ProtocolResult<Self> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|err| ProtocolError::Transport(format!("dns resolver init failed: {err}")))?
            .build()
            .map_err(|err| ProtocolError::Transport(format!("dns resolver build failed: {err}")))?;
        Ok(Self {
            resolver: Arc::new(resolver),
        })
    }
}

impl DnsLookup for SystemDnsLookup {
    fn lookup_srv(&self, service_name: &str) -> BoxFuture<'_, ProtocolResult<Vec<SrvRecord>>> {
        let name = service_name.to_owned();
        let resolver = Arc::clone(&self.resolver);
        Box::pin(async move {
            let lookup = resolver
                .srv_lookup(name)
                .await
                .map_err(|err| ProtocolError::Transport(format!("srv lookup failed: {err}")))?;
            let mut records: Vec<SrvRecord> = lookup
                .answers()
                .iter()
                .filter_map(|rec| match &rec.data {
                    RData::SRV(srv) => Some(SrvRecord {
                        priority: srv.priority,
                        weight: srv.weight,
                        port: srv.port,
                        target: srv.target.to_ascii().trim_end_matches('.').to_owned(),
                    }),
                    _ => None,
                })
                .filter(|r| !r.target.is_empty() && r.target != ".")
                .collect();
            records.sort_by_key(|r| (r.priority, std::cmp::Reverse(r.weight)));
            Ok(records)
        })
    }

    fn lookup_mx(&self, domain: &str) -> BoxFuture<'_, ProtocolResult<Vec<MxRecord>>> {
        let domain = domain.to_owned();
        let resolver = Arc::clone(&self.resolver);
        Box::pin(async move {
            let lookup = resolver
                .mx_lookup(domain)
                .await
                .map_err(|err| ProtocolError::Transport(format!("mx lookup failed: {err}")))?;
            let mut records: Vec<MxRecord> = lookup
                .answers()
                .iter()
                .filter_map(|rec| match &rec.data {
                    RData::MX(mx) => Some(MxRecord {
                        preference: mx.preference,
                        exchange: mx.exchange.to_ascii().trim_end_matches('.').to_owned(),
                    }),
                    _ => None,
                })
                .filter(|r| !r.exchange.is_empty())
                .collect();
            records.sort_by_key(|r| r.preference);
            Ok(records)
        })
    }
}

/// Static ISPDB provider record embedded directly in the binary for zero-latency discovery.
#[derive(Debug, Clone, Copy)]
pub struct IspdbEntry {
    /// Human-readable provider display name.
    pub provider_name: &'static str,
    /// Domain suffixes matched by this entry (lowercase).
    pub domains: &'static [&'static str],
    /// Primary transport family tag.
    pub kind: IspdbKind,
    /// Inbound host (IMAP/POP3) or API base URL.
    pub inbound_host: &'static str,
    /// Inbound port (0 for HTTPS APIs).
    pub inbound_port: u16,
    /// Inbound TLS mode.
    pub inbound_tls: TlsMode,
    /// Outbound SMTP host (empty when protocol-native send is primary).
    pub smtp_host: &'static str,
    /// Outbound SMTP port.
    pub smtp_port: u16,
    /// Outbound SMTP TLS mode.
    pub smtp_tls: TlsMode,
    /// Optional CalDAV URL.
    pub caldav_url: Option<&'static str>,
    /// Optional CardDAV URL.
    pub carddav_url: Option<&'static str>,
    /// Whether an app-specific password is typically required.
    pub app_password_required: bool,
    /// Optional legacy regional charset hint.
    pub charset_hint: Option<&'static str>,
}

/// Transport classification inside [`EMBEDDED_ISPDB`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IspdbKind {
    /// JMAP RFC 8620/8621 session.
    Jmap,
    /// Gmail REST API v1.
    GmailRest,
    /// Microsoft Graph Mail API v1.0.
    MicrosoftGraph,
    /// IMAP4rev2 + SMTP.
    ImapSmtp,
    /// Proton Direct SRP-6a + REST.
    ProtonDirect,
    /// Signed sandboxed `.expack` transport.
    SandboxedPack {
        /// Pack identifier.
        pack_id: &'static str,
        /// Whether vendor authorization is required.
        partner_gated: bool,
    },
}

/// Embedded global & regional ISPDB table covering 55+ major email providers worldwide.
pub const EMBEDDED_ISPDB: &[IspdbEntry] = &[
    // 1. Fastmail (JMAP + CalDAV/CardDAV)
    IspdbEntry {
        provider_name: "Fastmail",
        domains: &[
            "fastmail.com",
            "fastmail.fm",
            "fastmail.org",
            "messagingengine.com",
        ],
        kind: IspdbKind::Jmap,
        inbound_host: "https://api.fastmail.com/jmap/session",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.fastmail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.fastmail.com/dav/calendars"),
        carddav_url: Some("https://carddav.fastmail.com/dav/addressbooks"),
        app_password_required: false,
        charset_hint: None,
    },
    // 2. Gmail / Google Mail
    IspdbEntry {
        provider_name: "Gmail",
        domains: &["gmail.com", "googlemail.com"],
        kind: IspdbKind::GmailRest,
        inbound_host: "https://gmail.googleapis.com/gmail/v1",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.gmail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://apidata.googleusercontent.com/caldav/v2"),
        carddav_url: Some("https://www.googleapis.com/.well-known/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 3. Microsoft 365 / Exchange Online consumer domains
    IspdbEntry {
        provider_name: "Microsoft 365 / Exchange Online",
        domains: &[
            "outlook.com",
            "hotmail.com",
            "live.com",
            "msn.com",
            "passport.com",
        ],
        kind: IspdbKind::MicrosoftGraph,
        inbound_host: "https://graph.microsoft.com/v1.0",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.office365.com",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 4. iCloud Mail
    IspdbEntry {
        provider_name: "iCloud Mail",
        domains: &["icloud.com", "me.com", "mac.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.me.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.me.com",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: Some("https://caldav.icloud.com"),
        carddav_url: Some("https://contacts.icloud.com"),
        app_password_required: true,
        charset_hint: None,
    },
    // 5. Yahoo Mail
    IspdbEntry {
        provider_name: "Yahoo Mail",
        domains: &[
            "yahoo.com",
            "ymail.com",
            "rocketmail.com",
            "yahoo.co.uk",
            "yahoo.fr",
            "yahoo.de",
        ],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.yahoo.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.yahoo.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.calendar.yahoo.com"),
        carddav_url: Some("https://carddav.address.yahoo.com"),
        app_password_required: true,
        charset_hint: None,
    },
    // 6. Proton Mail (Bridgeless In-Process Direct)
    IspdbEntry {
        provider_name: "Proton Mail",
        domains: &["proton.me", "protonmail.com", "protonmail.ch", "pm.me"],
        kind: IspdbKind::ProtonDirect,
        inbound_host: "https://mail-api.proton.me",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "",
        smtp_port: 0,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 7. Aster Mail (Signed Sandboxed Pack)
    IspdbEntry {
        provider_name: "Aster Mail",
        domains: &["astermail.org", "aster.mail"],
        kind: IspdbKind::SandboxedPack {
            pack_id: "aster-transport.expack",
            partner_gated: false,
        },
        inbound_host: "https://app.astermail.org/api",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "",
        smtp_port: 0,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 8. Tuta (Partner-Gated Signed Sandboxed Pack)
    IspdbEntry {
        provider_name: "Tuta",
        domains: &[
            "tuta.com",
            "tuta.io",
            "tutanota.com",
            "tutanota.de",
            "tutamail.com",
            "keemail.me",
        ],
        kind: IspdbKind::SandboxedPack {
            pack_id: "tuta-transport.expack",
            partner_gated: true,
        },
        inbound_host: "https://app.tuta.com",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "",
        smtp_port: 0,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 9. Posteo
    IspdbEntry {
        provider_name: "Posteo",
        domains: &[
            "posteo.de",
            "posteo.net",
            "posteo.org",
            "posteo.eu",
            "posteo.ch",
        ],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "posteo.de",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "posteo.de",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://posteo.de:8443"),
        carddav_url: Some("https://posteo.de:8843"),
        app_password_required: false,
        charset_hint: None,
    },
    // 10. Mailbox.org
    IspdbEntry {
        provider_name: "Mailbox.org",
        domains: &["mailbox.org"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mailbox.org",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mailbox.org",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://dav.mailbox.org/caldav"),
        carddav_url: Some("https://dav.mailbox.org/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 11. StartMail
    IspdbEntry {
        provider_name: "StartMail",
        domains: &["startmail.com", "use.startmail.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.startmail.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.startmail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: None,
    },
    // 12. Mailfence
    IspdbEntry {
        provider_name: "Mailfence",
        domains: &["mailfence.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mailfence.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mailfence.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://mailfence.com/dav"),
        carddav_url: Some("https://mailfence.com/dav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 13. Hushmail
    IspdbEntry {
        provider_name: "Hushmail",
        domains: &["hushmail.com", "hush.com", "hush.ai"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.hushmail.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.hushmail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 14. Migadu
    IspdbEntry {
        provider_name: "Migadu",
        domains: &["migadu.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.migadu.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.migadu.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 15. GMX
    IspdbEntry {
        provider_name: "GMX Mail",
        domains: &["gmx.com", "gmx.net", "gmx.de", "gmx.at", "gmx.ch"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.gmx.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.gmx.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.gmx.net/begenda/dav"),
        carddav_url: Some("https://carddav.gmx.net/CardDavProxy"),
        app_password_required: false,
        charset_hint: None,
    },
    // 16. Web.de
    IspdbEntry {
        provider_name: "WEB.DE",
        domains: &["web.de"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.web.de",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.web.de",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: Some("https://caldav.web.de/begenda/dav"),
        carddav_url: Some("https://carddav.web.de/CardDavProxy"),
        app_password_required: false,
        charset_hint: None,
    },
    // 17. Orange France
    IspdbEntry {
        provider_name: "Orange",
        domains: &["orange.fr", "wanadoo.fr"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.orange.fr",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.orange.fr",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 18. QQ Mail
    IspdbEntry {
        provider_name: "QQ Mail",
        domains: &["qq.com", "foxmail.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.qq.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.qq.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("GB18030"),
    },
    // 19. NetEase 163 Mail
    IspdbEntry {
        provider_name: "NetEase 163 Mail",
        domains: &["163.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.163.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.163.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("GB18030"),
    },
    // 20. NetEase 126 Mail
    IspdbEntry {
        provider_name: "NetEase 126 Mail",
        domains: &["126.com", "yeah.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.126.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.126.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("GB18030"),
    },
    // 21. Naver Mail
    IspdbEntry {
        provider_name: "Naver Mail",
        domains: &["naver.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.naver.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.naver.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.calendar.naver.com"),
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("EUC-KR"),
    },
    // 22. Daum / Kakao Mail
    IspdbEntry {
        provider_name: "Daum Mail",
        domains: &["daum.net", "hanmail.net", "kakao.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.daum.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.daum.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("EUC-KR"),
    },
    // 23. Yahoo Japan
    IspdbEntry {
        provider_name: "Yahoo Japan Mail",
        domains: &["yahoo.co.jp", "ymail.ne.jp"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.yahoo.co.jp",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.yahoo.co.jp",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: Some("ISO-2022-JP"),
    },
    // 24. Yandex Mail
    IspdbEntry {
        provider_name: "Yandex Mail",
        domains: &["yandex.com", "yandex.ru", "ya.ru"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.yandex.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.yandex.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.yandex.com"),
        carddav_url: Some("https://carddav.yandex.com"),
        app_password_required: true,
        charset_hint: Some("KOI8-R"),
    },
    // 25. Mail.ru
    IspdbEntry {
        provider_name: "Mail.ru",
        domains: &["mail.ru", "inbox.ru", "list.ru", "bk.ru"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.ru",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.ru",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://calendar.mail.ru"),
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("Windows-1251"),
    },
    // 26. Zoho Mail (Personal @zoho.com / @zohomail.com; custom domains use imappro.zoho.com via MX)
    IspdbEntry {
        provider_name: "Zoho Mail",
        domains: &["zoho.com", "zohomail.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.zoho.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.zoho.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://calendar.zoho.com/caldav"),
        carddav_url: Some("https://contacts.zoho.com/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 26b. Zoho Mail Europe
    IspdbEntry {
        provider_name: "Zoho Mail EU",
        domains: &["zoho.eu", "zohomail.eu"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.zoho.eu",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.zoho.eu",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://calendar.zoho.eu/caldav"),
        carddav_url: Some("https://contacts.zoho.eu/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 26c. Zoho Mail India
    IspdbEntry {
        provider_name: "Zoho Mail IN",
        domains: &["zoho.in", "zohomail.in"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.zoho.in",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.zoho.in",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://calendar.zoho.in/caldav"),
        carddav_url: Some("https://contacts.zoho.in/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 26d. Zoho Mail Australia
    IspdbEntry {
        provider_name: "Zoho Mail AU",
        domains: &["zoho.com.au", "zohomail.com.au"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.zoho.com.au",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.zoho.com.au",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://calendar.zoho.com.au/caldav"),
        carddav_url: Some("https://contacts.zoho.com.au/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 27. AOL Mail
    IspdbEntry {
        provider_name: "AOL Mail",
        domains: &["aol.com", "aim.com", "verizon.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.aol.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.aol.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: None,
    },
    // 28. Mail.com
    IspdbEntry {
        provider_name: "Mail.com",
        domains: &["mail.com", "email.com", "usa.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 29. Runbox
    IspdbEntry {
        provider_name: "Runbox",
        domains: &["runbox.com", "runbox.no", "runbox.email"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.runbox.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.runbox.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://dav.runbox.com"),
        carddav_url: Some("https://dav.runbox.com"),
        app_password_required: false,
        charset_hint: None,
    },
    // 30. Kolab Now
    IspdbEntry {
        provider_name: "Kolab Now",
        domains: &["kolabnow.com", "mykolab.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.kolabnow.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.kolabnow.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://caldav.kolabnow.com"),
        carddav_url: Some("https://carddav.kolabnow.com"),
        app_password_required: false,
        charset_hint: None,
    },
    // 31. Purelymail
    IspdbEntry {
        provider_name: "Purelymail",
        domains: &["purelymail.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.purelymail.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.purelymail.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 32. Disroot
    IspdbEntry {
        provider_name: "Disroot",
        domains: &["disroot.org"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "disroot.org",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "disroot.org",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: Some("https://cloud.disroot.org/remote.php/dav"),
        carddav_url: Some("https://cloud.disroot.org/remote.php/dav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 33. Riseup
    IspdbEntry {
        provider_name: "Riseup",
        domains: &["riseup.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.riseup.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.riseup.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 34. Infomaniak
    IspdbEntry {
        provider_name: "Infomaniak",
        domains: &["ik.me", "ikmail.com", "etik.com", "infomaniak.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.infomaniak.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.infomaniak.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://sync.infomaniak.com/calendars"),
        carddav_url: Some("https://sync.infomaniak.com/addressbooks"),
        app_password_required: false,
        charset_hint: None,
    },
    // 35. T-Online (Deutsche Telekom)
    IspdbEntry {
        provider_name: "T-Online",
        domains: &["t-online.de", "magenta.de"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "secureimap.t-online.de",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "securesmtp.t-online.de",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 36. Freenet.de
    IspdbEntry {
        provider_name: "freenet Mail",
        domains: &["freenet.de"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mx.freenet.de",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mx.freenet.de",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 37. Strato
    IspdbEntry {
        provider_name: "STRATO",
        domains: &["strato.de", "strato.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.strato.de",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.strato.de",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 38. IONOS / 1&1
    IspdbEntry {
        provider_name: "IONOS",
        domains: &["ionos.com", "ionos.de", "1und1.de"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.ionos.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.ionos.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 39. LaPoste.net
    IspdbEntry {
        provider_name: "LaPoste.net",
        domains: &["laposte.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.laposte.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.laposte.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 40. Free.fr
    IspdbEntry {
        provider_name: "Free France",
        domains: &["free.fr"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.free.fr",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.free.fr",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 41. SFR
    IspdbEntry {
        provider_name: "SFR",
        domains: &["sfr.fr", "neuf.fr"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.sfr.fr",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.sfr.fr",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 42. OVHcloud
    IspdbEntry {
        provider_name: "OVHcloud",
        domains: &["ovh.net", "ovh.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "ssl0.ovh.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "ssl0.ovh.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 43. Gandi Mail
    IspdbEntry {
        provider_name: "Gandi Mail",
        domains: &["gandi.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.gandi.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.gandi.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 44. Libero Mail
    IspdbEntry {
        provider_name: "Libero Mail",
        domains: &["libero.it", "inwind.it", "iol.it"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imapmail.libero.it",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.libero.it",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 45. Seznam.cz
    IspdbEntry {
        provider_name: "Seznam.cz",
        domains: &["seznam.cz", "email.cz", "post.cz"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.seznam.cz",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.seznam.cz",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 46. WP.pl
    IspdbEntry {
        provider_name: "Wirtualna Polska",
        domains: &["wp.pl"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.wp.pl",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.wp.pl",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 47. Onet.pl
    IspdbEntry {
        provider_name: "Onet Poczta",
        domains: &["onet.pl", "op.pl", "vp.pl"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.poczta.onet.pl",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.poczta.onet.pl",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 48. SAPO Mail (Portugal)
    IspdbEntry {
        provider_name: "SAPO Mail",
        domains: &["sapo.pt"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.sapo.pt",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.sapo.pt",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 49. UOL Mail (Brazil)
    IspdbEntry {
        provider_name: "UOL Mail",
        domains: &["uol.com.br", "bol.com.br"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.uol.com.br",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtps.uol.com.br",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 50. Comcast / Xfinity
    IspdbEntry {
        provider_name: "Xfinity Comcast",
        domains: &["comcast.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.comcast.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.comcast.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 51. AT&T Mail
    IspdbEntry {
        provider_name: "AT&T Mail",
        domains: &["att.net", "sbcglobal.net", "bellsouth.net"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.mail.att.net",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.mail.att.net",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: None,
    },
    // 52. BT Internet (UK)
    IspdbEntry {
        provider_name: "BT Internet",
        domains: &["btinternet.com", "btopenworld.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.btinternet.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.btinternet.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 53. Sky Mail (UK)
    IspdbEntry {
        provider_name: "Sky Mail",
        domains: &["sky.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.tools.sky.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.tools.sky.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: None,
    },
    // 54. Swisscom Bluewin
    IspdbEntry {
        provider_name: "Bluewin",
        domains: &["bluewin.ch"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imaps.bluewin.ch",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtpauths.bluewin.ch",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 55. Sina Mail
    IspdbEntry {
        provider_name: "Sina Mail",
        domains: &["sina.com", "sina.cn"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.sina.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.sina.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: Some("GB18030"),
    },
    // 56. Aliyun / Alibaba Mail
    IspdbEntry {
        provider_name: "Alibaba Mail",
        domains: &["aliyun.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.aliyun.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.aliyun.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: Some("GB18030"),
    },
    // 57. Rediffmail (India)
    IspdbEntry {
        provider_name: "Rediffmail",
        domains: &["rediffmail.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.rediffmail.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.rediffmail.com",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 58. Telstra BigPond (Australia)
    IspdbEntry {
        provider_name: "Telstra Mail",
        domains: &["bigpond.com", "bigpond.net.au", "telstra.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "imap.telstra.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "smtp.telstra.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 59. Rackspace Email
    IspdbEntry {
        provider_name: "Rackspace Email",
        domains: &["emailsrvr.com"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "secure.emailsrvr.com",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "secure.emailsrvr.com",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: false,
        charset_hint: None,
    },
    // 60. Stalwart Mail Server (well-known JMAP default)
    IspdbEntry {
        provider_name: "Stalwart JMAP",
        domains: &["stalw.art"],
        kind: IspdbKind::Jmap,
        inbound_host: "https://mail.stalw.art/.well-known/jmap",
        inbound_port: 443,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.stalw.art",
        smtp_port: 465,
        smtp_tls: TlsMode::ImplicitTls,
        caldav_url: Some("https://mail.stalw.art/.well-known/caldav"),
        carddav_url: Some("https://mail.stalw.art/.well-known/carddav"),
        app_password_required: false,
        charset_hint: None,
    },
    // 61. EtherMail Web3 Email (WildDuck IMAP 993 SSL/TLS + ESMTP 587 STARTTLS via mail.ethermail.io)
    IspdbEntry {
        provider_name: "EtherMail",
        domains: &["ethermail.io"],
        kind: IspdbKind::ImapSmtp,
        inbound_host: "mail.ethermail.io",
        inbound_port: 993,
        inbound_tls: TlsMode::ImplicitTls,
        smtp_host: "mail.ethermail.io",
        smtp_port: 587,
        smtp_tls: TlsMode::StartTls,
        caldav_url: None,
        carddav_url: None,
        app_password_required: true,
        charset_hint: None,
    },
];

/// Looks up an embedded ISPDB entry by email domain (case-insensitive).
#[must_use]
pub fn lookup_ispdb(domain: &str) -> Option<&'static IspdbEntry> {
    let lower = domain.trim().to_ascii_lowercase();
    EMBEDDED_ISPDB
        .iter()
        .find(|entry| entry.domains.iter().any(|d| *d == lower))
}

/// Fingerprints custom-domain MX hosts into known cloud or E2EE transports.
#[must_use]
pub fn fingerprint_mx_records(
    email: &str,
    domain: &str,
    mx_records: &[MxRecord],
    oauth_override: Option<&OAuthClientOverride>,
) -> Option<DiscoveredAccountConfig> {
    for mx in mx_records {
        let host = mx.exchange.to_ascii_lowercase();
        if host == "mail.protonmail.ch"
            || host == "mailsec.protonmail.ch"
            || host.ends_with(".protonmail.ch")
        {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Proton Mail (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::ProtonDirect {
                    api_base_url: "https://mail-api.proton.me".to_owned(),
                },
                auth: AuthRequirement::ProtonSrp,
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
        if host.ends_with(".astermail.org")
            || host == "mx.astermail.org"
            || host == "mail.astermail.org"
        {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Aster Mail (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::SandboxedPack {
                    pack_id: "aster-transport.expack".to_owned(),
                    partner_gated: false,
                },
                auth: AuthRequirement::SandboxedPackAuth,
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
        if host == "mail.tutanota.de"
            || host.ends_with(".tutanota.de")
            || host.ends_with(".tuta.com")
        {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Tuta (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::SandboxedPack {
                    pack_id: "tuta-transport.expack".to_owned(),
                    partner_gated: true,
                },
                auth: AuthRequirement::SandboxedPackAuth,
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
        if host == "mail.ethermail.io" || host.ends_with(".ethermail.io") {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "EtherMail (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::ImapSmtp {
                    imap_host: "mail.ethermail.io".to_owned(),
                    imap_port: 993,
                    imap_tls: TlsMode::ImplicitTls,
                    smtp_host: "mail.ethermail.io".to_owned(),
                    smtp_port: 587,
                    smtp_tls: TlsMode::StartTls,
                },
                auth: AuthRequirement::Password {
                    app_password_required: true,
                },
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
        if host.ends_with(".google.com") || host.ends_with(".googlemail.com") {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Google Workspace".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::GmailRest {
                    api_base_url: "https://gmail.googleapis.com/gmail/v1".to_owned(),
                },
                auth: AuthRequirement::OAuth2Pkce {
                    auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
                    token_url: "https://oauth2.googleapis.com/token".to_owned(),
                    scopes: vec!["https://mail.google.com/".to_owned()],
                    override_client: oauth_override.cloned(),
                },
                dav: DavEndpoints {
                    caldav_url: Some("https://apidata.googleusercontent.com/caldav/v2".to_owned()),
                    carddav_url: Some("https://www.googleapis.com/.well-known/carddav".to_owned()),
                },
                charset_hint: None,
            });
        }
        if host.ends_with(".mail.protection.outlook.com")
            || host.ends_with(".olc.protection.outlook.com")
        {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Microsoft 365 / Exchange Online".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::MicrosoftGraph {
                    api_base_url: "https://graph.microsoft.com/v1.0".to_owned(),
                },
                auth: AuthRequirement::OAuth2Pkce {
                    auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                        .to_owned(),
                    token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                        .to_owned(),
                    scopes: vec![
                        "https://graph.microsoft.com/Mail.ReadWrite".to_owned(),
                        "https://graph.microsoft.com/Mail.Send".to_owned(),
                        "offline_access".to_owned(),
                    ],
                    override_client: oauth_override.cloned(),
                },
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
        if host.ends_with(".messagingengine.com") {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Fastmail (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::Jmap {
                    session_url: "https://api.fastmail.com/jmap/session".to_owned(),
                },
                auth: AuthRequirement::OAuth2Pkce {
                    auth_url: "https://api.fastmail.com/oauth/authorize".to_owned(),
                    token_url: "https://api.fastmail.com/oauth/token".to_owned(),
                    scopes: vec!["urn:ietf:params:jmap:mail".to_owned()],
                    override_client: oauth_override.cloned(),
                },
                dav: DavEndpoints {
                    caldav_url: Some("https://caldav.fastmail.com/dav/calendars".to_owned()),
                    carddav_url: Some("https://carddav.fastmail.com/dav/addressbooks".to_owned()),
                },
                charset_hint: None,
            });
        }
        if host.ends_with(".migadu.com") {
            return Some(DiscoveredAccountConfig {
                email: email.to_owned(),
                domain: domain.to_owned(),
                provider_name: "Migadu (Custom Domain)".to_owned(),
                tier: DiscoveryTier::MxFingerprint,
                transport: DiscoveredTransport::ImapSmtp {
                    imap_host: "imap.migadu.com".to_owned(),
                    imap_port: 993,
                    imap_tls: TlsMode::ImplicitTls,
                    smtp_host: "smtp.migadu.com".to_owned(),
                    smtp_port: 465,
                    smtp_tls: TlsMode::ImplicitTls,
                },
                auth: AuthRequirement::Password {
                    app_password_required: false,
                },
                dav: DavEndpoints::default(),
                charset_hint: None,
            });
        }
    }
    None
}

/// Parsed Microsoft Autodiscover endpoint information (v2 JSON or v1 POX XML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutodiscoverResult {
    /// Protocol label (e.g., `"ActiveSync"`, `"Ews"`, `"Graph"`, `"EXPR"`, `"EXCH"`).
    pub protocol: String,
    /// Primary service URL discovered.
    pub url: String,
    /// Optional EWS SOAP endpoint URL.
    pub ews_url: Option<String>,
    /// Optional Exchange ActiveSync endpoint URL.
    pub eas_url: Option<String>,
    /// Optional IMAP host when advertised by POX XML.
    pub imap_host: Option<String>,
    /// Optional IMAP port when advertised by POX XML.
    pub imap_port: Option<u16>,
    /// Optional SMTP host when advertised by POX XML.
    pub smtp_host: Option<String>,
    /// Optional SMTP port when advertised by POX XML.
    pub smtp_port: Option<u16>,
}

/// Parses a Microsoft Autodiscover v2 JSON payload (`{"Protocol":"...","Url":"..."}`).
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the JSON is malformed or missing `Url`.
pub fn parse_autodiscover_v2_json(json: &str) -> ProtocolResult<AutodiscoverResult> {
    #[derive(Deserialize)]
    struct V2Payload {
        #[serde(rename = "Protocol", default)]
        protocol: String,
        #[serde(rename = "Url", default)]
        url: String,
    }
    let payload: V2Payload = serde_json::from_str(json)
        .map_err(|err| ProtocolError::Parse(format!("autodiscover v2 json: {err}")))?;
    if payload.url.trim().is_empty() {
        return Err(ProtocolError::Parse(
            "autodiscover v2 json missing Url".to_owned(),
        ));
    }
    let proto_lower = payload.protocol.to_ascii_lowercase();
    let ews_url = if proto_lower.contains("ews") {
        Some(payload.url.clone())
    } else {
        None
    };
    let eas_url = if proto_lower.contains("activesync") || proto_lower == "eas" {
        Some(payload.url.clone())
    } else {
        None
    };
    Ok(AutodiscoverResult {
        protocol: if payload.protocol.is_empty() {
            "Ews".to_owned()
        } else {
            payload.protocol
        },
        url: payload.url,
        ews_url,
        eas_url,
        imap_host: None,
        imap_port: None,
        smtp_host: None,
        smtp_port: None,
    })
}

/// Parses a Microsoft Autodiscover v1 POX XML response document.
///
/// Extracts `<EwsUrl>`, `<ASUrl>`, `<MobileSync>`/`<Server>`, `<IMAP>`, and `<SMTP>` protocol blocks.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if XML parsing fails or no mail endpoint is present.
pub fn parse_autodiscover_v1_pox_xml(xml: &str) -> ProtocolResult<AutodiscoverResult> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut current_tag = String::new();
    let mut current_proto_type = String::new();
    let mut proto_server = String::new();
    let mut proto_port: Option<u16> = None;

    let mut ews_url: Option<String> = None;
    let mut eas_url: Option<String> = None;
    let mut imap_host: Option<String> = None;
    let mut imap_port: Option<u16> = None;
    let mut smtp_host: Option<String> = None;
    let mut smtp_port: Option<u16> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("Protocol") {
                    current_proto_type.clear();
                    proto_server.clear();
                    proto_port = None;
                }
                current_tag = local;
            }
            Ok(Event::Text(e)) => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| ProtocolError::Parse(format!("pox xml text: {err}")))?
                    .into_owned();
                if text.is_empty() {
                    continue;
                }
                if current_tag.eq_ignore_ascii_case("Type") {
                    current_proto_type = text;
                } else if current_tag.eq_ignore_ascii_case("EwsUrl")
                    || current_tag.eq_ignore_ascii_case("ASUrl")
                {
                    if ews_url.is_none() {
                        ews_url = Some(text);
                    }
                } else if current_tag.eq_ignore_ascii_case("Url")
                    && current_proto_type.eq_ignore_ascii_case("MobileSync")
                {
                    eas_url = Some(text);
                } else if current_tag.eq_ignore_ascii_case("Server") {
                    proto_server = text;
                } else if current_tag.eq_ignore_ascii_case("Port") {
                    proto_port = text.parse::<u16>().ok();
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name().as_ref().to_owned();
                if local.eq_ignore_ascii_case("Protocol") {
                    if current_proto_type.eq_ignore_ascii_case("IMAP") && !proto_server.is_empty() {
                        imap_host = Some(proto_server.clone());
                        imap_port = proto_port;
                    } else if current_proto_type.eq_ignore_ascii_case("SMTP")
                        && !proto_server.is_empty()
                    {
                        smtp_host = Some(proto_server.clone());
                        smtp_port = proto_port;
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(ProtocolError::Parse(format!("pox xml parse error: {err}")));
            }
            _ => {}
        }
    }

    let primary_url = ews_url
        .clone()
        .or_else(|| eas_url.clone())
        .or_else(|| imap_host.clone())
        .ok_or_else(|| {
            ProtocolError::Parse("autodiscover v1 POX XML contained no usable endpoint".to_owned())
        })?;

    let protocol = if ews_url.is_some() {
        "Ews".to_owned()
    } else if eas_url.is_some() {
        "ActiveSync".to_owned()
    } else {
        "IMAP".to_owned()
    };

    Ok(AutodiscoverResult {
        protocol,
        url: primary_url,
        ews_url,
        eas_url,
        imap_host,
        imap_port,
        smtp_host,
        smtp_port,
    })
}

/// Mail account fields extracted from a configuration profile (`.mobileconfig`) XML plist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileConfigAccount {
    /// Email address inside `EmailAddress`.
    pub email: String,
    /// Optional human account description.
    pub description: Option<String>,
    /// Incoming server hostname (`IncomingMailServerHostName`).
    pub incoming_host: String,
    /// Incoming server port (`IncomingMailServerPortNumber`).
    pub incoming_port: u16,
    /// Incoming TLS mode (`IncomingMailServerUseSSL`).
    pub incoming_tls: TlsMode,
    /// Outgoing SMTP server hostname (`OutgoingMailServerHostName`).
    pub outgoing_host: String,
    /// Outgoing SMTP server port (`OutgoingMailServerPortNumber`).
    pub outgoing_port: u16,
    /// Outgoing TLS mode (`OutgoingMailServerUseSSL`).
    pub outgoing_tls: TlsMode,
    /// Whether the profile declares POP3 instead of IMAP.
    pub is_pop3: bool,
}

/// Extracts `com.apple.mail.managed` account settings from an XML `.mobileconfig` plist.
///
/// Filters nested `<dict>` payloads by `PayloadType == "com.apple.mail.managed"` when payload
/// types are declared, and rejects profiles that explicitly disable SSL/TLS (`<false/>`).
///
/// # Errors
/// Returns [`ProtocolError::Parse`] or [`ProtocolError::InvalidInput`] if the plist XML is
/// invalid, lacks a `com.apple.mail.managed` payload, disables TLS, or lacks hostnames.
pub fn parse_mobileconfig_plist(xml: &str) -> ProtocolResult<MobileConfigAccount> {
    #[derive(Default)]
    struct PlistDict {
        strings: std::collections::BTreeMap<String, String>,
        integers: std::collections::BTreeMap<String, u16>,
        bools: std::collections::BTreeMap<String, bool>,
        last_key: String,
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut in_key = false;
    let mut in_value_tag: Option<String> = None;
    let mut stack: Vec<PlistDict> = Vec::new();
    let mut completed: Vec<PlistDict> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name().as_ref().to_owned();
                if name == "dict" {
                    stack.push(PlistDict::default());
                } else if name == "key" {
                    in_key = true;
                } else if name == "string" || name == "integer" {
                    in_value_tag = Some(name);
                }
            }
            Ok(Event::Empty(e)) => {
                let local_name = e.local_name();
                let name = local_name.as_ref();
                if name == "true" || name == "false" {
                    let val = name == "true";
                    if let Some(frame) = stack.last_mut()
                        && !frame.last_key.is_empty()
                    {
                        let key = std::mem::take(&mut frame.last_key);
                        frame.bools.insert(key, val);
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let raw = e.xml10_content();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| ProtocolError::Parse(format!("mobileconfig text: {err}")))?
                    .into_owned();
                if in_key {
                    if let Some(frame) = stack.last_mut() {
                        frame.last_key = text;
                    }
                } else if let Some(ref tag) = in_value_tag
                    && let Some(frame) = stack.last_mut()
                    && !frame.last_key.is_empty()
                {
                    let key = std::mem::take(&mut frame.last_key);
                    if tag == "integer" {
                        if let Ok(port) = text.parse::<u16>() {
                            frame.integers.insert(key, port);
                        }
                    } else {
                        frame.strings.insert(key, text);
                    }
                }
            }
            Ok(Event::End(e)) => {
                let local_name = e.local_name();
                let name = local_name.as_ref();
                if name == "key" {
                    in_key = false;
                } else if name == "string" || name == "integer" {
                    in_value_tag = None;
                } else if name == "dict"
                    && let Some(finished) = stack.pop()
                {
                    completed.push(finished);
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(ProtocolError::Parse(format!("mobileconfig xml: {err}")));
            }
            _ => {}
        }
    }

    let has_any_payload_type = completed
        .iter()
        .any(|d| d.strings.contains_key("PayloadType"));

    let chosen = completed
        .iter()
        .find(|d| {
            d.strings
                .get("PayloadType")
                .is_some_and(|pt| pt.eq_ignore_ascii_case("com.apple.mail.managed"))
        })
        .or_else(|| {
            if has_any_payload_type {
                None
            } else {
                completed
                    .iter()
                    .find(|d| d.strings.contains_key("IncomingMailServerHostName"))
            }
        })
        .ok_or_else(|| {
            ProtocolError::Parse(
                "mobileconfig contains no com.apple.mail.managed mail payload".to_owned(),
            )
        })?;

    let email = chosen
        .strings
        .get("EmailAddress")
        .cloned()
        .unwrap_or_default();
    let description = chosen.strings.get("EmailAccountDescription").cloned();
    let is_pop3 = chosen
        .strings
        .get("EmailAccountType")
        .is_some_and(|t| t.eq_ignore_ascii_case("EmailTypePOP"));
    let incoming_host = chosen
        .strings
        .get("IncomingMailServerHostName")
        .cloned()
        .unwrap_or_default();
    let incoming_port = chosen
        .integers
        .get("IncomingMailServerPortNumber")
        .copied()
        .unwrap_or(993);
    let incoming_ssl = chosen
        .bools
        .get("IncomingMailServerUseSSL")
        .copied()
        .unwrap_or(true);
    let outgoing_host = chosen
        .strings
        .get("OutgoingMailServerHostName")
        .cloned()
        .unwrap_or_default();
    let outgoing_port = chosen
        .integers
        .get("OutgoingMailServerPortNumber")
        .copied()
        .unwrap_or(465);
    let outgoing_ssl = chosen
        .bools
        .get("OutgoingMailServerUseSSL")
        .copied()
        .unwrap_or(true);

    if incoming_host.is_empty() || outgoing_host.is_empty() {
        return Err(ProtocolError::Parse(
            "mobileconfig missing IncomingMailServerHostName or OutgoingMailServerHostName"
                .to_owned(),
        ));
    }

    if !incoming_ssl || !outgoing_ssl {
        return Err(ProtocolError::InvalidInput(
            "mobileconfig explicitly disables SSL/TLS (UseSSL=false); encrypted transport is required"
                .to_owned(),
        ));
    }

    let incoming_tls = if incoming_port == 993 || incoming_port == 995 {
        TlsMode::ImplicitTls
    } else {
        TlsMode::StartTls
    };
    let outgoing_tls = if outgoing_port == 465 {
        TlsMode::ImplicitTls
    } else {
        TlsMode::StartTls
    };

    Ok(MobileConfigAccount {
        email,
        description,
        incoming_host,
        incoming_port,
        incoming_tls,
        outgoing_host,
        outgoing_port,
        outgoing_tls,
        is_pop3,
    })
}

/// Converts a parsed [`MobileConfigAccount`] into a [`DiscoveredAccountConfig`].
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if the profile email address is missing an `@` domain.
pub fn config_from_mobileconfig(
    account: &MobileConfigAccount,
) -> ProtocolResult<DiscoveredAccountConfig> {
    let domain = extract_domain(&account.email)?;
    let transport = if account.is_pop3 {
        DiscoveredTransport::Pop3Smtp {
            pop3_host: account.incoming_host.clone(),
            pop3_port: account.incoming_port,
            pop3_tls: account.incoming_tls,
            smtp_host: account.outgoing_host.clone(),
            smtp_port: account.outgoing_port,
            smtp_tls: account.outgoing_tls,
        }
    } else {
        DiscoveredTransport::ImapSmtp {
            imap_host: account.incoming_host.clone(),
            imap_port: account.incoming_port,
            imap_tls: account.incoming_tls,
            smtp_host: account.outgoing_host.clone(),
            smtp_port: account.outgoing_port,
            smtp_tls: account.outgoing_tls,
        }
    };
    Ok(DiscoveredAccountConfig {
        email: account.email.to_ascii_lowercase(),
        domain: domain.to_owned(),
        provider_name: account
            .description
            .clone()
            .unwrap_or_else(|| format!("Configuration Profile ({domain})")),
        tier: DiscoveryTier::MobileConfig,
        transport,
        auth: AuthRequirement::Password {
            app_password_required: false,
        },
        dav: DavEndpoints::default(),
        charset_hint: None,
    })
}

/// Result of a single TLS 1.3 port probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortProbeHit {
    /// Probed hostname.
    pub host: String,
    /// Open port that completed handshake or banner check.
    pub port: u16,
    /// Detected TLS mode.
    pub tls_mode: TlsMode,
}

/// Installs the `ring` crypto provider once so both `rustls` and `reqwest` work cleanly.
#[expect(
    deprecated,
    reason = "workspace uses ring TLS provider to avoid aws-lc-rs CMake/NASM build dependency"
)]
pub(crate) fn ensure_rustls_ring_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Returns `true` strictly when `host` resolves to a local loopback interface (`127.0.0.1`,
/// `::1`, or `localhost`), preventing local bridge certificate policies from ever weakening
/// public internet TLS validation.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']);
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

fn parse_sha256_hex_fingerprint(raw: &str) -> ProtocolResult<[u8; 32]> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.len() != 64 {
        return Err(ProtocolError::InvalidInput(
            "expected a 64-character SHA-256 hex certificate fingerprint".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in cleaned.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| ProtocolError::InvalidInput("invalid UTF-8 in fingerprint".to_owned()))?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| {
            ProtocolError::InvalidInput("invalid hex byte in fingerprint".to_owned())
        })?;
    }
    Ok(out)
}

#[derive(Debug)]
struct LoopbackBridgeCertVerifier {
    expected_sha256: Option<[u8; 32]>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for LoopbackBridgeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let is_local = match server_name {
            ServerName::DnsName(dns) => is_loopback_host(dns.as_ref()),
            ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).is_loopback(),
            _ => false,
        };
        if !is_local {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        if let Some(expected) = self.expected_sha256 {
            let actual = Sha256::digest(end_entity.as_ref());
            if !bool::from(subtle::ConstantTimeEq::ct_eq(actual.as_slice(), &expected)) {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` strictly for local desktop mail bridges (`127.0.0.1`, `::1`,
/// or `localhost`, such as Proton Mail Bridge and Aster Bridge) that present a machine-generated
/// self-signed TLS certificate, with optional SHA-256 certificate fingerprint pinning.
///
/// # Errors
/// Refuses any non-loopback host or invalid SHA-256 fingerprint.
#[expect(
    deprecated,
    reason = "workspace uses ring TLS provider to avoid aws-lc-rs CMake/NASM build dependency"
)]
pub fn build_loopback_bridge_tls_config(
    host: &str,
    expected_sha256_hex: Option<&str>,
) -> ProtocolResult<Arc<rustls::ClientConfig>> {
    if !is_loopback_host(host) {
        return Err(ProtocolError::Transport(
            "loopback bridge TLS trust is restricted strictly to 127.0.0.1 / localhost".to_owned(),
        ));
    }
    let expected_sha256 = match expected_sha256_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hex) => Some(parse_sha256_hex_fingerprint(hex)?),
        None => None,
    };
    ensure_rustls_ring_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(LoopbackBridgeCertVerifier {
        expected_sha256,
        algs: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| ProtocolError::Transport(format!("bridge tls config failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Local bridge ports detected listening on `127.0.0.1`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectedLocalBridge {
    /// Active local JMAP port (typically `1080` for Aster Bridge).
    pub jmap_port: Option<u16>,
    /// Active local IMAP STARTTLS port (typically `1143` for Proton Bridge / Aster Bridge).
    pub imap_starttls_port: Option<u16>,
    /// Active local IMAP Implicit TLS port (typically `1993` for Aster Bridge).
    pub imap_implicit_port: Option<u16>,
    /// Active local SMTP STARTTLS port (typically `1025` for Proton Bridge / Aster Bridge).
    pub smtp_starttls_port: Option<u16>,
    /// Active local CalDAV/CardDAV port (typically `1081` for Aster Bridge).
    pub dav_port: Option<u16>,
}

impl DetectedLocalBridge {
    /// Returns `true` if any known local bridge mail port is currently listening on `127.0.0.1`.
    #[must_use]
    pub const fn any_found(&self) -> bool {
        self.jmap_port.is_some()
            || self.imap_starttls_port.is_some()
            || self.imap_implicit_port.is_some()
            || self.smtp_starttls_port.is_some()
    }
}

/// Concurrently probes default Proton Mail Bridge and Aster Bridge loopback ports (`127.0.0.1`)
/// within a fast `350ms` budget so Onboarding can auto-configure active local bridges in one click.
pub async fn probe_local_bridge_ports() -> DetectedLocalBridge {
    let budget = Duration::from_millis(350);
    let check = |port: u16| async move {
        let addr = format!("127.0.0.1:{port}");
        timeout(budget, TcpStream::connect(&addr))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|_| port)
    };
    let (jmap_port, imap_starttls_port, imap_implicit_port, smtp_starttls_port, dav_port) = tokio::join!(
        check(1080),
        check(1143),
        check(1993),
        check(1025),
        check(1081),
    );
    DetectedLocalBridge {
        jmap_port,
        imap_starttls_port,
        imap_implicit_port,
        smtp_starttls_port,
        dav_port,
    }
}

/// Builds or returns the process-wide cached `rustls::ClientConfig` preferring TLS 1.3 while
/// permitting TLS 1.2 interoperability with enterprise mail servers, backed by WebPKI root
/// certificates and rustls's thread-safe session resumption cache.
///
/// # Errors
/// Returns [`ProtocolError::Transport`] if TLS protocol configuration fails.
#[expect(
    deprecated,
    reason = "workspace uses ring TLS provider to avoid aws-lc-rs CMake/NASM build dependency"
)]
pub fn build_tls13_client_config() -> ProtocolResult<Arc<rustls::ClientConfig>> {
    static SHARED_TLS13_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cached) = SHARED_TLS13_CONFIG.get() {
        return Ok(Arc::clone(cached));
    }
    ensure_rustls_ring_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| ProtocolError::Transport(format!("tls client config failed: {err}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let built = Arc::new(config);
    let _ = SHARED_TLS13_CONFIG.set(Arc::clone(&built));
    Ok(SHARED_TLS13_CONFIG.get().map_or(built, Arc::clone))
}

/// Returns a process-wide pooled HTTP/2 [`reqwest::Client`] backed by the ring rustls
/// provider, sharing TCP connections, HTTP/2 streams, and TLS session resumption state
/// across all public HTTPS protocol adapters.
///
/// Loopback bridge adapters that accept local self-signed certificates MUST construct
/// their own dedicated clients instead of reusing this shared public client.
///
/// # Errors
/// Returns [`ProtocolError::Transport`] if the underlying HTTP client fails to initialize.
pub fn shared_http_client() -> ProtocolResult<reqwest::Client> {
    static SHARED_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(cached) = SHARED_HTTP_CLIENT.get() {
        return Ok(cached.clone());
    }
    ensure_rustls_ring_provider();
    let built = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .map_err(|err| ProtocolError::Transport(format!("shared http client init: {err}")))?;
    let _ = SHARED_HTTP_CLIENT.set(built.clone());
    Ok(SHARED_HTTP_CLIENT.get().map_or(built, Clone::clone))
}

/// Returns a process-wide [`reqwest::Client`] tuned for long-lived streaming HTTP/2 and
/// Server-Sent Events (such as RFC 8620 JMAP `EventSource` push streams): shares the same
/// `ring` TLS provider and connection pool without a 30-second total request timeout so caller
/// `tokio::time::timeout` deadlines control idle watch lifetime cleanly.
///
/// # Errors
/// Returns [`ProtocolError::Transport`] if the TLS/HTTP client cannot be initialized.
pub fn shared_sse_http_client() -> ProtocolResult<reqwest::Client> {
    static SHARED_SSE_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(cached) = SHARED_SSE_CLIENT.get() {
        return Ok(cached.clone());
    }
    ensure_rustls_ring_provider();
    let built = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .map_err(|err| ProtocolError::Transport(format!("shared sse http client init: {err}")))?;
    let _ = SHARED_SSE_CLIENT.set(built.clone());
    Ok(SHARED_SSE_CLIENT.get().map_or(built, Clone::clone))
}

/// Probes a candidate host/port over TLS (for implicit TLS ports) or verifies the protocol
/// greeting banner and `STARTTLS` advertisement (for STARTTLS ports such as SMTP 587).
pub async fn probe_mail_port(
    host: &str,
    port: u16,
    tls_mode: TlsMode,
    probe_timeout: Duration,
) -> Option<PortProbeHit> {
    let addr = format!("{host}:{port}");
    let stream = timeout(probe_timeout, TcpStream::connect(&addr))
        .await
        .ok()?
        .ok()?;
    match tls_mode {
        TlsMode::ImplicitTls => {
            let tls_cfg = build_tls13_client_config().ok()?;
            let server_name = ServerName::try_from(host.to_owned()).ok()?;
            let connector = TlsConnector::from(tls_cfg);
            timeout(probe_timeout, connector.connect(server_name, stream))
                .await
                .ok()?
                .ok()?;
        }
        TlsMode::StartTls => {
            if !verify_starttls_banner(stream, port, probe_timeout).await {
                return None;
            }
        }
    }
    Some(PortProbeHit {
        host: host.to_owned(),
        port,
        tls_mode,
    })
}

async fn verify_starttls_banner(stream: TcpStream, port: u16, probe_timeout: Duration) -> bool {
    const MAX_BANNER_LINE: usize = 4096;
    let mut reader = BufReader::new(stream);
    let Ok(Some(first_line)) =
        crate::read_bounded_line(&mut reader, MAX_BANNER_LINE, probe_timeout, "probe banner").await
    else {
        return false;
    };

    if port == 587 || port == 25 {
        if !first_line.starts_with("220") {
            return false;
        }
        // Drain multiline 220- greeting lines if present.
        let mut line = first_line;
        while line.as_bytes().get(3) == Some(&b'-') {
            match crate::read_bounded_line(
                &mut reader,
                MAX_BANNER_LINE,
                probe_timeout,
                "probe 220 cont",
            )
            .await
            {
                Ok(Some(next)) if next.starts_with("220") => line = next,
                _ => return false,
            }
        }
        // Issue EHLO and confirm STARTTLS capability advertisement.
        if timeout(
            probe_timeout,
            reader
                .get_mut()
                .write_all(b"EHLO probe.ecclesiamail.org\r\n"),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
        {
            return false;
        }
        let mut saw_starttls = false;
        loop {
            let Ok(Some(ehlo_line)) =
                crate::read_bounded_line(&mut reader, MAX_BANNER_LINE, probe_timeout, "probe EHLO")
                    .await
            else {
                return false;
            };
            if !ehlo_line.starts_with("250") {
                return false;
            }
            if ehlo_line.to_ascii_uppercase().contains("STARTTLS") {
                saw_starttls = true;
            }
            if ehlo_line.as_bytes().get(3) != Some(&b'-') {
                break;
            }
        }
        let _ = timeout(probe_timeout, reader.get_mut().write_all(b"QUIT\r\n")).await;
        return saw_starttls;
    }

    if port == 143 {
        return first_line.starts_with("* OK");
    }
    if port == 110 {
        return first_line.starts_with("+OK");
    }

    first_line.starts_with("220") || first_line.starts_with("* OK") || first_line.starts_with("+OK")
}

/// Queries Microsoft Autodiscover v2 JSON (and v1 POX XML fallback) for `email` within `budget`.
pub async fn probe_microsoft_autodiscover(
    email: &str,
    domain: &str,
    base_url_override: Option<&str>,
    budget: Duration,
) -> Option<AutodiscoverResult> {
    let encoded_email = percent_encode_path_segment(email).ok()?;
    let http = shared_http_client().ok()?;

    let candidate_bases: Vec<String> = match base_url_override {
        Some(base) => vec![base.trim_end_matches('/').to_owned()],
        None => vec![
            format!("https://autodiscover.{domain}"),
            format!("https://{domain}"),
        ],
    };

    for base in &candidate_bases {
        for proto in ["Ews", "ActiveSync"] {
            let url = format!(
                "{base}/autodiscover/autodiscover.json/v1.0/{encoded_email}?Protocol={proto}"
            );
            if let Ok(Ok(resp)) = timeout(budget, http.get(&url).send()).await
                && resp.status().is_success()
                && let Ok(Ok(body)) = timeout(budget, resp.text()).await
                && let Ok(parsed) = parse_autodiscover_v2_json(&body)
            {
                return Some(parsed);
            }
        }

        // Fallback to Autodiscover v1 POX XML POST.
        let pox_url = format!("{base}/autodiscover/autodiscover.xml");
        let safe_email = email
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let pox_req = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
             <Request><EMailAddress>{safe_email}</EMailAddress>\
             <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\
             </Request></Autodiscover>"
        );
        if let Ok(Ok(resp)) = timeout(
            budget,
            http.post(&pox_url)
                .header("Content-Type", "text/xml; charset=utf-8")
                .body(pox_req)
                .send(),
        )
        .await
            && resp.status().is_success()
            && let Ok(Ok(body)) = timeout(budget, resp.text()).await
            && let Ok(parsed) = parse_autodiscover_v1_pox_xml(&body)
        {
            return Some(parsed);
        }
    }

    None
}

/// Runs concurrent TLS 1.3 port probes across standard mail host conventions for `domain`.
pub async fn probe_domain_ports_concurrent(
    domain: &str,
    probe_timeout: Duration,
) -> Option<DiscoveredTransport> {
    let imap_host = format!("imap.{domain}");
    let mail_host = format!("mail.{domain}");
    let smtp_host = format!("smtp.{domain}");

    let (imap_993, mail_993, smtp_465, smtp_587, mail_465, pop3_995) = tokio::join!(
        probe_mail_port(&imap_host, 993, TlsMode::ImplicitTls, probe_timeout),
        probe_mail_port(&mail_host, 993, TlsMode::ImplicitTls, probe_timeout),
        probe_mail_port(&smtp_host, 465, TlsMode::ImplicitTls, probe_timeout),
        probe_mail_port(&smtp_host, 587, TlsMode::StartTls, probe_timeout),
        probe_mail_port(&mail_host, 465, TlsMode::ImplicitTls, probe_timeout),
        probe_mail_port(&mail_host, 995, TlsMode::ImplicitTls, probe_timeout),
    );

    let outbound = smtp_465.or(mail_465).or(smtp_587);
    if let Some(imap) = imap_993.or(mail_993) {
        let (shost, sport, stls) = match outbound {
            Some(s) => (s.host, s.port, s.tls_mode),
            None => (imap.host.clone(), 465, TlsMode::ImplicitTls),
        };
        return Some(DiscoveredTransport::ImapSmtp {
            imap_host: imap.host,
            imap_port: imap.port,
            imap_tls: imap.tls_mode,
            smtp_host: shost,
            smtp_port: sport,
            smtp_tls: stls,
        });
    }
    if let Some(pop3) = pop3_995 {
        let (shost, sport, stls) = match outbound {
            Some(s) => (s.host, s.port, s.tls_mode),
            None => (pop3.host.clone(), 465, TlsMode::ImplicitTls),
        };
        return Some(DiscoveredTransport::Pop3Smtp {
            pop3_host: pop3.host,
            pop3_port: pop3.port,
            pop3_tls: pop3.tls_mode,
            smtp_host: shost,
            smtp_port: sport,
            smtp_tls: stls,
        });
    }
    None
}

/// Optional parameters controlling [`discover_account`].
#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    /// End-to-end discovery timeout budget (defaults to `1.8 s`).
    pub timeout: Duration,
    /// Optional BYO OAuth2 client override.
    pub oauth_override: Option<OAuthClientOverride>,
    /// Optional user-supplied `.mobileconfig` XML content (Tier 4).
    pub mobileconfig_xml: Option<String>,
    /// Whether to execute Tier 3 Microsoft Autodiscover HTTP probes when Tiers 1-2 do not match.
    pub enable_autodiscover: bool,
    /// Optional explicit Autodiscover base URL override (used for enterprise endpoints or tests).
    pub autodiscover_base_url: Option<String>,
    /// Whether to execute live Tier 5 TCP/TLS port probes when earlier tiers fail.
    pub enable_tls_port_probe: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DISCOVERY_TIMEOUT,
            oauth_override: None,
            mobileconfig_xml: None,
            enable_autodiscover: true,
            autodiscover_base_url: None,
            enable_tls_port_probe: true,
        }
    }
}

/// Extracts and validates the lowercase domain portion of an email address.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `email` does not contain a single valid `local@domain`.
pub fn extract_domain(email: &str) -> ProtocolResult<&str> {
    let trimmed = email.trim();
    let mut parts = trimmed.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() || parts.next().is_some() || !domain.contains('.') {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid email address: {email}"
        )));
    }
    Ok(domain)
}

/// Runs the 5-tier zero-configuration account auto-discovery pipeline.
///
/// Executes within `options.timeout` (default `< 1.8 s`):
/// 1. Tier 4 immediate override if a `.mobileconfig` XML profile was supplied explicitly.
/// 2. Tier 1 RFC 6186 DNS SRV (`_jmap._tcp`, `_imaps._tcp`, `_submission._tcp`, `_pop3s._tcp`,
///    `_caldavs._tcp`, `_carddavs._tcp`).
/// 3. Tier 2 Embedded ISPDB (`> 50` providers) + custom-domain MX fingerprinting.
/// 4. Tier 3 Microsoft Autodiscover v2 JSON (when applicable).
/// 5. Tier 5 Concurrent TLS 1.3 port probing.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] for malformed addresses or [`ProtocolError::NotFound`]
/// when no tier resolves a valid configuration.
pub async fn discover_account(
    email: &str,
    dns: &dyn DnsLookup,
    options: &DiscoveryOptions,
) -> ProtocolResult<DiscoveredAccountConfig> {
    let normalized_email = email.trim().to_ascii_lowercase();
    let domain = extract_domain(&normalized_email)?.to_owned();

    // If the caller explicitly provided a `.mobileconfig` profile (Tier 4), honor it immediately.
    if let Some(ref plist_xml) = options.mobileconfig_xml {
        let parsed = parse_mobileconfig_plist(plist_xml)?;
        return config_from_mobileconfig(&parsed);
    }

    // Tier 1: RFC 6186 / RFC 6764 concurrent DNS SRV lookups.
    let srv_budget = options.timeout / 3;
    let jmap_q = format!("_jmap._tcp.{domain}.");
    let imaps_q = format!("_imaps._tcp.{domain}.");
    let sub_q = format!("_submission._tcp.{domain}.");
    let pop3s_q = format!("_pop3s._tcp.{domain}.");
    let caldav_q = format!("_caldavs._tcp.{domain}.");
    let carddav_q = format!("_carddavs._tcp.{domain}.");

    let (jmap_res, imaps_res, sub_res, pop3s_res, caldav_res, carddav_res) = tokio::join!(
        timeout(srv_budget, dns.lookup_srv(&jmap_q)),
        timeout(srv_budget, dns.lookup_srv(&imaps_q)),
        timeout(srv_budget, dns.lookup_srv(&sub_q)),
        timeout(srv_budget, dns.lookup_srv(&pop3s_q)),
        timeout(srv_budget, dns.lookup_srv(&caldav_q)),
        timeout(srv_budget, dns.lookup_srv(&carddav_q)),
    );

    let dav = DavEndpoints {
        caldav_url: first_srv_https(caldav_res, "/.well-known/caldav"),
        carddav_url: first_srv_https(carddav_res, "/.well-known/carddav"),
    };

    if let Some(jmap) = first_srv_record(jmap_res) {
        let session_url = format!("https://{}:{}/.well-known/jmap", jmap.target, jmap.port);
        return Ok(DiscoveredAccountConfig {
            email: normalized_email,
            domain: domain.clone(),
            provider_name: format!("JMAP ({domain})"),
            tier: DiscoveryTier::DnsSrv,
            transport: DiscoveredTransport::Jmap { session_url },
            auth: AuthRequirement::Password {
                app_password_required: false,
            },
            dav,
            charset_hint: None,
        });
    }

    // Tier 2A: Embedded ISPDB exact domain match (prefer API-native Gmail/Graph/Proton over raw SRV IMAP).
    if let Some(ispdb) = lookup_ispdb(&domain) {
        return Ok(config_from_ispdb(
            &normalized_email,
            &domain,
            ispdb,
            dav,
            options.oauth_override.as_ref(),
        ));
    }

    // Tier 1 IMAP / POP3 SRV fallback when domain is not an API-native ISPDB provider.
    let sub = first_srv_record(sub_res);
    if let Some(imap) = first_srv_record(imaps_res) {
        let (smtp_host, smtp_port, smtp_tls) = match sub {
            Some(s) => (
                s.target,
                s.port,
                if s.port == 465 {
                    TlsMode::ImplicitTls
                } else {
                    TlsMode::StartTls
                },
            ),
            None => (imap.target.clone(), 465, TlsMode::ImplicitTls),
        };
        return Ok(DiscoveredAccountConfig {
            email: normalized_email,
            domain: domain.clone(),
            provider_name: format!("IMAP ({domain})"),
            tier: DiscoveryTier::DnsSrv,
            transport: DiscoveredTransport::ImapSmtp {
                imap_host: imap.target,
                imap_port: imap.port,
                imap_tls: TlsMode::ImplicitTls,
                smtp_host,
                smtp_port,
                smtp_tls,
            },
            auth: AuthRequirement::Password {
                app_password_required: false,
            },
            dav,
            charset_hint: None,
        });
    }

    if let Some(pop3) = first_srv_record(pop3s_res) {
        let (smtp_host, smtp_port, smtp_tls) = match sub {
            Some(s) => (
                s.target,
                s.port,
                if s.port == 465 {
                    TlsMode::ImplicitTls
                } else {
                    TlsMode::StartTls
                },
            ),
            None => (pop3.target.clone(), 465, TlsMode::ImplicitTls),
        };
        return Ok(DiscoveredAccountConfig {
            email: normalized_email,
            domain: domain.clone(),
            provider_name: format!("POP3 ({domain})"),
            tier: DiscoveryTier::DnsSrv,
            transport: DiscoveredTransport::Pop3Smtp {
                pop3_host: pop3.target,
                pop3_port: pop3.port,
                pop3_tls: TlsMode::ImplicitTls,
                smtp_host,
                smtp_port,
                smtp_tls,
            },
            auth: AuthRequirement::Password {
                app_password_required: false,
            },
            dav,
            charset_hint: None,
        });
    }

    // Tier 2B: Custom-domain MX fingerprinting.
    if let Ok(Ok(mx_records)) = timeout(srv_budget, dns.lookup_mx(&domain)).await
        && let Some(mut cfg) = fingerprint_mx_records(
            &normalized_email,
            &domain,
            &mx_records,
            options.oauth_override.as_ref(),
        )
    {
        if cfg.dav.caldav_url.is_none() {
            cfg.dav.caldav_url = dav.caldav_url;
        }
        if cfg.dav.carddav_url.is_none() {
            cfg.dav.carddav_url = dav.carddav_url;
        }
        return Ok(cfg);
    }

    // Tier 3: Microsoft Autodiscover v2 JSON / v1 POX XML.
    if options.enable_autodiscover
        && let Some(ad) = probe_microsoft_autodiscover(
            &normalized_email,
            &domain,
            options.autodiscover_base_url.as_deref(),
            options.timeout / 3,
        )
        .await
    {
        let transport = if ad.ews_url.is_some() || ad.eas_url.is_some() {
            DiscoveredTransport::ExchangeEwsEas {
                ews_url: ad.ews_url,
                eas_url: ad.eas_url,
            }
        } else if let Some(imap_host) = ad.imap_host {
            let imap_port = ad.imap_port.unwrap_or(993);
            let smtp_host = ad.smtp_host.unwrap_or_else(|| imap_host.clone());
            let smtp_port = ad.smtp_port.unwrap_or(587);
            DiscoveredTransport::ImapSmtp {
                imap_host,
                imap_port,
                imap_tls: if imap_port == 993 {
                    TlsMode::ImplicitTls
                } else {
                    TlsMode::StartTls
                },
                smtp_host,
                smtp_port,
                smtp_tls: if smtp_port == 465 {
                    TlsMode::ImplicitTls
                } else {
                    TlsMode::StartTls
                },
            }
        } else {
            DiscoveredTransport::ExchangeEwsEas {
                ews_url: Some(ad.url),
                eas_url: None,
            }
        };
        return Ok(DiscoveredAccountConfig {
            email: normalized_email,
            domain: domain.clone(),
            provider_name: format!("Exchange Autodiscover ({domain})"),
            tier: DiscoveryTier::MicrosoftAutodiscover,
            transport,
            auth: AuthRequirement::Password {
                app_password_required: false,
            },
            dav,
            charset_hint: None,
        });
    }

    // Tier 5: Concurrent TLS port probing when enabled.
    if options.enable_tls_port_probe
        && let Some(transport) = probe_domain_ports_concurrent(&domain, options.timeout / 3).await
    {
        return Ok(DiscoveredAccountConfig {
            email: normalized_email,
            domain: domain.clone(),
            provider_name: format!("Probed Mail ({domain})"),
            tier: DiscoveryTier::TlsPortProbe,
            transport,
            auth: AuthRequirement::Password {
                app_password_required: false,
            },
            dav,
            charset_hint: None,
        });
    }

    Err(ProtocolError::NotFound(format!(
        "no email configuration discovered for domain {domain}"
    )))
}

fn first_srv_record(
    res: Result<ProtocolResult<Vec<SrvRecord>>, tokio::time::error::Elapsed>,
) -> Option<SrvRecord> {
    res.ok()?.ok()?.into_iter().next()
}

fn first_srv_https(
    res: Result<ProtocolResult<Vec<SrvRecord>>, tokio::time::error::Elapsed>,
    well_known_path: &str,
) -> Option<String> {
    let rec = first_srv_record(res)?;
    Some(format!(
        "https://{}:{}{well_known_path}",
        rec.target, rec.port
    ))
}

fn config_from_ispdb(
    email: &str,
    domain: &str,
    entry: &IspdbEntry,
    srv_dav: DavEndpoints,
    oauth_override: Option<&OAuthClientOverride>,
) -> DiscoveredAccountConfig {
    let dav = DavEndpoints {
        caldav_url: srv_dav
            .caldav_url
            .or_else(|| entry.caldav_url.map(str::to_owned)),
        carddav_url: srv_dav
            .carddav_url
            .or_else(|| entry.carddav_url.map(str::to_owned)),
    };

    let (transport, auth) = match entry.kind {
        IspdbKind::Jmap => (
            DiscoveredTransport::Jmap {
                session_url: entry.inbound_host.to_owned(),
            },
            AuthRequirement::OAuth2Pkce {
                auth_url: "https://api.fastmail.com/oauth/authorize".to_owned(),
                token_url: "https://api.fastmail.com/oauth/token".to_owned(),
                scopes: vec!["urn:ietf:params:jmap:mail".to_owned()],
                override_client: oauth_override.cloned(),
            },
        ),
        IspdbKind::GmailRest => (
            DiscoveredTransport::GmailRest {
                api_base_url: entry.inbound_host.to_owned(),
            },
            AuthRequirement::OAuth2Pkce {
                auth_url: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
                token_url: "https://oauth2.googleapis.com/token".to_owned(),
                scopes: vec!["https://mail.google.com/".to_owned()],
                override_client: oauth_override.cloned(),
            },
        ),
        IspdbKind::MicrosoftGraph => (
            DiscoveredTransport::MicrosoftGraph {
                api_base_url: entry.inbound_host.to_owned(),
            },
            AuthRequirement::OAuth2Pkce {
                auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                    .to_owned(),
                token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".to_owned(),
                scopes: vec![
                    "https://graph.microsoft.com/Mail.ReadWrite".to_owned(),
                    "https://graph.microsoft.com/Mail.Send".to_owned(),
                    "offline_access".to_owned(),
                ],
                override_client: oauth_override.cloned(),
            },
        ),
        IspdbKind::ImapSmtp => (
            DiscoveredTransport::ImapSmtp {
                imap_host: entry.inbound_host.to_owned(),
                imap_port: entry.inbound_port,
                imap_tls: entry.inbound_tls,
                smtp_host: entry.smtp_host.to_owned(),
                smtp_port: entry.smtp_port,
                smtp_tls: entry.smtp_tls,
            },
            AuthRequirement::Password {
                app_password_required: entry.app_password_required,
            },
        ),
        IspdbKind::ProtonDirect => (
            DiscoveredTransport::ProtonDirect {
                api_base_url: entry.inbound_host.to_owned(),
            },
            AuthRequirement::ProtonSrp,
        ),
        IspdbKind::SandboxedPack {
            pack_id,
            partner_gated,
        } => (
            DiscoveredTransport::SandboxedPack {
                pack_id: pack_id.to_owned(),
                partner_gated,
            },
            AuthRequirement::SandboxedPackAuth,
        ),
    };

    DiscoveredAccountConfig {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_name: entry.provider_name.to_owned(),
        tier: DiscoveryTier::EmbeddedIspdb,
        transport,
        auth,
        dav,
        charset_hint: entry.charset_hint.map(str::to_owned),
    }
}
