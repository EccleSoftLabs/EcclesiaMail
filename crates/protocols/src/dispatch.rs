//! Protocol-native outbound [`DispatchRouter`] with RFC 5322 pre-flight deliverability linting
//! (including Bcc leak blocking), strict command-injection validation, bounded socket timeouts,
//! `EHLO` capability negotiation, and TLS ESMTP (`465` implicit TLS / `587` `STARTTLS`) fallback.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::discovery::{TlsMode, build_tls13_client_config};
use crate::{
    EmailProvider, OutboundMessage, ProtocolError, ProtocolResult, SendReceipt, read_bounded_line,
    validate_no_control_chars,
};

/// Maximum recommended RFC 5322 line length before MTA folding corruption risk.
pub const MAX_RFC5322_LINE_OCTETS: usize = 78;

/// Default TCP connect timeout for ESMTP submission.
pub const DEFAULT_SMTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-command read/write timeout for ESMTP submission.
pub const DEFAULT_SMTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum single SMTP reply line length accepted before aborting (anti-OOM guard).
const MAX_SMTP_LINE_BYTES: usize = 32 * 1024;

/// Outbound dispatch channel chosen by [`DispatchRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DispatchRoute {
    /// Gmail REST API `POST /gmail/v1/users/me/messages/send`.
    GmailRest,
    /// Microsoft Graph API `POST /v1.0/me/sendMail`.
    MsGraph,
    /// JMAP RFC 8621 `EmailSubmission/set`.
    Jmap,
    /// Proton Direct `/mail/v4/messages` encrypted submission.
    ProtonApi,
    /// Signed sandboxed `.expack` transport IPC (e.g., `aster-transport.expack`).
    SandboxedPackIpc {
        /// Pack identifier responsible for outbound delivery.
        pack_id: String,
    },
    /// Authenticated TLS ESMTP submission (`465` implicit TLS or `587` `STARTTLS`).
    TlsEsmtp,
}

/// Server extensions parsed from a multiline ESMTP `EHLO` `250` reply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpCapabilities {
    /// Server advertises `STARTTLS` (RFC 3207).
    pub starttls: bool,
    /// Server advertises `SMTPUTF8` (RFC 6531).
    pub smtputf8: bool,
    /// Server advertises `8BITMIME` (RFC 6152).
    pub eight_bit_mime: bool,
    /// Server advertises `PIPELINING` (RFC 2920).
    pub pipelining: bool,
    /// Maximum message size in octets advertised via `SIZE <n>` (RFC 1870).
    pub max_size: Option<u64>,
    /// Supported SASL authentication mechanisms (e.g., `"PLAIN"`, `"LOGIN"`, `"XOAUTH2"`).
    pub auth_mechanisms: BTreeSet<String>,
}

impl SmtpCapabilities {
    /// Parses multiline `250-...` / `250 ...` `EHLO` response lines into [`SmtpCapabilities`].
    #[must_use]
    pub fn parse_ehlo_lines(lines: &[String]) -> Self {
        let mut caps = Self::default();
        for (idx, raw) in lines.iter().enumerate() {
            // Line 0 is the server greeting domain (`250-mail.example.org ...`).
            if idx == 0 {
                continue;
            }
            let body = raw
                .trim_end_matches(['\r', '\n'])
                .get(4..)
                .unwrap_or_default()
                .trim();
            if body.is_empty() {
                continue;
            }
            let mut parts = body.split_whitespace();
            let Some(keyword) = parts.next() else {
                continue;
            };
            let kw_upper = keyword.to_ascii_uppercase();
            if kw_upper == "STARTTLS" {
                caps.starttls = true;
            } else if kw_upper == "SMTPUTF8" {
                caps.smtputf8 = true;
            } else if kw_upper == "8BITMIME" {
                caps.eight_bit_mime = true;
            } else if kw_upper == "PIPELINING" {
                caps.pipelining = true;
            } else if kw_upper == "SIZE" {
                if let Some(sz) = parts.next().and_then(|s| s.parse::<u64>().ok())
                    && sz > 0
                {
                    caps.max_size = Some(sz);
                }
            } else if kw_upper == "AUTH" {
                for mech in parts {
                    caps.auth_mechanisms.insert(mech.to_ascii_uppercase());
                }
            } else if let Some(rest) = kw_upper.strip_prefix("AUTH=") {
                if !rest.is_empty() {
                    caps.auth_mechanisms.insert(rest.to_owned());
                }
                for mech in parts {
                    caps.auth_mechanisms.insert(mech.to_ascii_uppercase());
                }
            }
        }
        caps
    }
}

/// Pre-flight RFC 5322 deliverability verification report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreFlightLintReport {
    /// Whether `Date:` header parses strictly as RFC 2822.
    pub has_valid_rfc2822_date: bool,
    /// Whether `Message-ID:` has a domain-only right-hand side without local IP/hostname leaks.
    pub has_safe_domain_message_id: bool,
    /// Whether the body supplies both `text/plain` and `text/html` (or clean plain-text only).
    pub has_clean_mime_structure: bool,
    /// Whether outbound headers contain zero leaked `Bcc:` header lines.
    pub has_no_bcc_header: bool,
    /// Maximum observed line length in octets across headers and body.
    pub max_line_length: usize,
    /// Blocking lint violations that prevent outbound dispatch.
    pub violations: Vec<String>,
}

/// Validates an SMTP envelope addr-spec (`MAIL FROM` / `RCPT TO`) against command injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `addr` contains CR, LF, NUL, control chars,
/// whitespace, angle brackets, or lacks `@`.
pub fn validate_smtp_addr_spec(addr: &str, field: &str) -> ProtocolResult<()> {
    validate_no_control_chars(addr, field)?;
    if addr.is_empty()
        || addr
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'<' || b == b'>')
        || !addr.contains('@')
    {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid SMTP {field} address `{addr}`"
        )));
    }
    Ok(())
}

/// Validates an SMTP `EHLO` client domain against command injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `domain` is empty or contains control/whitespace chars.
pub fn validate_smtp_ehlo_domain(domain: &str) -> ProtocolResult<()> {
    validate_no_control_chars(domain, "smtp ehlo_domain")?;
    if domain.is_empty()
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'<' || b == b'>')
    {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid SMTP EHLO domain `{domain}`"
        )));
    }
    Ok(())
}

/// Verifies an [`OutboundMessage`]'s raw RFC 5322 bytes before any network dispatch occurs.
///
/// Enforces RFC 2822 `Date`, domain-only `Message-ID` (rejecting `.local`, `localhost`, and
/// raw IP literals), zero `Bcc:` header leakage, clean envelope addresses without control chars,
/// `multipart/alternative` sanity when HTML is present, and `<= 78`-octet lines.
///
/// # Errors
/// Returns [`ProtocolError::LintFailed`] if any blocking deliverability rule is violated.
pub fn verify_preflight_rfc5322(message: &OutboundMessage) -> ProtocolResult<PreFlightLintReport> {
    if message.recipients.is_empty() {
        return Err(ProtocolError::LintFailed(
            "outbound message has zero recipients".to_owned(),
        ));
    }

    validate_smtp_addr_spec(&message.from.address, "MAIL FROM")
        .map_err(|err| ProtocolError::LintFailed(err.to_string()))?;
    for rcpt in &message.recipients {
        validate_smtp_addr_spec(&rcpt.address, "RCPT TO")
            .map_err(|err| ProtocolError::LintFailed(err.to_string()))?;
    }

    if message.raw_rfc5322.contains(&0) {
        return Err(ProtocolError::LintFailed(
            "raw RFC 5322 payload must not contain NUL bytes".to_owned(),
        ));
    }

    let raw_str = std::str::from_utf8(&message.raw_rfc5322).map_err(|_| {
        ProtocolError::LintFailed("raw RFC 5322 payload is not valid UTF-8".to_owned())
    })?;

    let (headers_part, body_part) = raw_str
        .split_once("\r\n\r\n")
        .or_else(|| raw_str.split_once("\n\n"))
        .ok_or_else(|| {
            ProtocolError::LintFailed("missing blank line separating headers from body".to_owned())
        })?;

    let mut violations = Vec::new();
    let mut date_value: Option<String> = None;
    let mut msg_id_value: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut has_bcc_header = false;

    for raw_line in headers_part.lines() {
        let trimmed = raw_line.trim_end_matches('\r');
        // Skip folded continuation lines (starting with SP or HTAB).
        if trimmed.starts_with(' ') || trimmed.starts_with('\t') {
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let hdr_name = name.trim();
            if hdr_name.eq_ignore_ascii_case("Bcc") {
                has_bcc_header = true;
            } else if hdr_name.eq_ignore_ascii_case("Date") {
                date_value = Some(val.trim().to_owned());
            } else if hdr_name.eq_ignore_ascii_case("Message-ID") {
                msg_id_value = Some(val.trim().to_owned());
            } else if hdr_name.eq_ignore_ascii_case("Content-Type") {
                content_type = Some(val.trim().to_ascii_lowercase());
            }
        }
    }

    let has_no_bcc_header = !has_bcc_header;
    if has_bcc_header {
        violations.push(
            "outbound RFC 5322 message must not contain a Bcc header (blind recipient leak)"
                .to_owned(),
        );
    }

    let has_valid_rfc2822_date = date_value
        .as_deref()
        .is_some_and(|d| DateTime::parse_from_rfc2822(d).is_ok());
    if !has_valid_rfc2822_date {
        violations.push("missing or invalid RFC 2822 Date header".to_owned());
    }

    let has_safe_domain_message_id = msg_id_value.as_deref().is_some_and(|id| {
        let inner = id.trim().trim_start_matches('<').trim_end_matches('>');
        let Some((lhs, rhs)) = inner.split_once('@') else {
            return false;
        };
        !lhs.is_empty()
            && rhs.contains('.')
            && !rhs.eq_ignore_ascii_case("localhost")
            && !rhs.to_ascii_lowercase().ends_with(".local")
            && rhs.parse::<std::net::IpAddr>().is_err()
            && !rhs.starts_with('[')
    });
    if !has_safe_domain_message_id {
        violations
            .push("Message-ID must use a public FQDN without localhost/IP leakage".to_owned());
    }

    let has_clean_mime_structure = match content_type.as_deref() {
        Some(ct) if ct.contains("text/html") => false,
        Some(ct) if ct.contains("multipart/alternative") => {
            let lower_body = body_part.to_ascii_lowercase();
            lower_body.contains("text/plain") && lower_body.contains("text/html")
        }
        _ => true,
    };
    if !has_clean_mime_structure {
        violations.push(
            "HTML messages must be packaged as multipart/alternative with text/plain and text/html"
                .to_owned(),
        );
    }

    let max_line_length = raw_str
        .lines()
        .map(|l| l.trim_end_matches('\r').len())
        .max()
        .unwrap_or(0);
    if max_line_length > MAX_RFC5322_LINE_OCTETS {
        violations.push(format!(
            "line length {max_line_length} exceeds {MAX_RFC5322_LINE_OCTETS}-octet deliverability ceiling"
        ));
    }

    let report = PreFlightLintReport {
        has_valid_rfc2822_date,
        has_safe_domain_message_id,
        has_clean_mime_structure,
        has_no_bcc_header,
        max_line_length,
        violations: violations.clone(),
    };

    if !violations.is_empty() {
        return Err(ProtocolError::LintFailed(violations.join("; ")));
    }

    Ok(report)
}

/// ESMTP authentication mechanism.
#[derive(Clone)]
#[non_exhaustive]
pub enum SmtpAuth {
    /// SASL `PLAIN` (`\0user\0pass`) over TLS (with automatic `AUTH LOGIN` fallback when required).
    Plain {
        /// Login username.
        username: String,
        /// Password or app-specific password.
        password: Zeroizing<String>,
    },
    /// SASL `XOAUTH2` bearer token over TLS.
    XOAuth2 {
        /// Account email address.
        email: String,
        /// OAuth2 access token.
        access_token: Zeroizing<String>,
    },
}

impl std::fmt::Debug for SmtpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain { username, .. } => f
                .debug_struct("SmtpAuth::Plain")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::XOAuth2 { email, .. } => f
                .debug_struct("SmtpAuth::XOAuth2")
                .field("email", email)
                .field("access_token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Encodes an ESMTP SASL `AUTH PLAIN` or `AUTH XOAUTH2` wire command, rejecting CR, LF, NUL,
/// SOH, and all ASCII control characters to prevent command/SASL-frame injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if credentials are empty or contain control characters.
pub fn encode_smtp_auth_command(auth: &SmtpAuth) -> ProtocolResult<String> {
    match auth {
        SmtpAuth::Plain { username, password } => {
            validate_no_control_chars(username, "smtp auth username")?;
            validate_no_control_chars(password.as_str(), "smtp auth password")?;
            if username.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "smtp auth username must not be empty".to_owned(),
                ));
            }
            let mut raw = Zeroizing::new(Vec::with_capacity(username.len() + password.len() + 2));
            raw.push(0);
            raw.extend_from_slice(username.as_bytes());
            raw.push(0);
            raw.extend_from_slice(password.as_bytes());
            Ok(format!(
                "AUTH PLAIN {}\r\n",
                STANDARD.encode(raw.as_slice())
            ))
        }
        SmtpAuth::XOAuth2 {
            email,
            access_token,
        } => {
            validate_no_control_chars(email, "smtp xoauth2 email")?;
            validate_no_control_chars(access_token.as_str(), "smtp xoauth2 access_token")?;
            if email.is_empty() || access_token.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "smtp xoauth2 email and access_token must not be empty".to_owned(),
                ));
            }
            let payload = Zeroizing::new(format!(
                "user={email}\x01auth=Bearer {}\x01\x01",
                access_token.as_str()
            ));
            Ok(format!(
                "AUTH XOAUTH2 {}\r\n",
                STANDARD.encode(payload.as_bytes())
            ))
        }
    }
}

/// Performs RFC 5321 §4.5.2 dot-stuffing before sending raw bytes inside SMTP `DATA`.
#[must_use]
pub fn dot_stuff_smtp_data(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut at_line_start = true;
    for &b in raw {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// TLS ESMTP submission configuration (`465` implicit TLS or `587` `STARTTLS`).
#[derive(Debug, Clone)]
pub struct EsmtpConfig {
    /// SMTP submission hostname.
    pub host: String,
    /// SMTP port (`465` or `587`).
    pub port: u16,
    /// Implicit TLS or `STARTTLS`.
    pub tls_mode: TlsMode,
    /// Client domain used in `EHLO` (never a private hostname or IP).
    pub ehlo_domain: String,
    /// Authentication credentials.
    pub auth: SmtpAuth,
}

/// Executes a TLS ESMTP submission (`465` implicit TLS or `587` `STARTTLS`) using default WebPKI roots.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`], [`ProtocolError::LintFailed`],
/// [`ProtocolError::Transport`], or [`ProtocolError::AuthenticationFailed`] if submission fails.
pub async fn send_via_esmtp_tls13(
    config: &EsmtpConfig,
    message: &OutboundMessage,
) -> ProtocolResult<SendReceipt> {
    send_via_esmtp_with_tls_config(config, message, None).await
}

/// Executes a TLS ESMTP submission (`465` implicit TLS or `587` `STARTTLS`) with optional custom
/// `rustls::ClientConfig`, strict connect/I/O timeouts, and full `EHLO` capability negotiation.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`], [`ProtocolError::LintFailed`],
/// [`ProtocolError::Transport`], or [`ProtocolError::AuthenticationFailed`] if submission fails.
pub async fn send_via_esmtp_with_tls_config(
    config: &EsmtpConfig,
    message: &OutboundMessage,
    custom_tls_config: Option<Arc<rustls::ClientConfig>>,
) -> ProtocolResult<SendReceipt> {
    validate_no_control_chars(&config.host, "smtp host")?;
    if config.host.trim().is_empty() {
        return Err(ProtocolError::InvalidInput(
            "smtp host must not be empty".to_owned(),
        ));
    }
    validate_smtp_ehlo_domain(&config.ehlo_domain)?;
    validate_smtp_addr_spec(&message.from.address, "MAIL FROM")?;
    for rcpt in &message.recipients {
        validate_smtp_addr_spec(&rcpt.address, "RCPT TO")?;
    }
    // Pre-validate auth credentials before opening network socket.
    let auth_cmd = encode_smtp_auth_command(&config.auth)?;

    let addr = format!("{}:{}", config.host, config.port);
    let tcp = timeout(DEFAULT_SMTP_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| {
            ProtocolError::Transport(format!(
                "esmtp connect {addr} timed out after {DEFAULT_SMTP_CONNECT_TIMEOUT:?}"
            ))
        })?
        .map_err(|err| ProtocolError::Transport(format!("esmtp connect {addr}: {err}")))?;

    let tls_cfg = match custom_tls_config {
        Some(cfg) => cfg,
        None => build_tls13_client_config()?,
    };
    let server_name = rustls::pki_types::ServerName::try_from(config.host.clone())
        .map_err(|err| ProtocolError::InvalidInput(format!("invalid smtp host: {err}")))?;
    let connector = TlsConnector::from(tls_cfg);

    let tls_stream = match config.tls_mode {
        TlsMode::ImplicitTls => {
            timeout(DEFAULT_SMTP_IO_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    ProtocolError::Transport("esmtp implicit tls handshake timed out".to_owned())
                })?
                .map_err(|err| ProtocolError::Transport(format!("esmtp implicit tls: {err}")))?
        }
        TlsMode::StartTls => {
            let mut buf_tcp = BufReader::new(tcp);
            let _ = read_smtp_reply(&mut buf_tcp, 220, DEFAULT_SMTP_IO_TIMEOUT).await?;
            write_smtp_timeout(
                buf_tcp.get_mut(),
                format!("EHLO {}\r\n", config.ehlo_domain).as_bytes(),
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp EHLO write",
            )
            .await?;
            let pre_lines = read_smtp_reply(&mut buf_tcp, 250, DEFAULT_SMTP_IO_TIMEOUT).await?;
            let pre_caps = SmtpCapabilities::parse_ehlo_lines(&pre_lines);
            if !pre_caps.starttls {
                return Err(ProtocolError::Transport(
                    "esmtp server did not advertise STARTTLS capability".to_owned(),
                ));
            }
            write_smtp_timeout(
                buf_tcp.get_mut(),
                b"STARTTLS\r\n",
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp STARTTLS write",
            )
            .await?;
            let _ = read_smtp_reply(&mut buf_tcp, 220, DEFAULT_SMTP_IO_TIMEOUT).await?;
            if !buf_tcp.buffer().is_empty() {
                return Err(ProtocolError::Transport(
                    "esmtp server injected pipelined plaintext bytes before STARTTLS upgrade"
                        .to_owned(),
                ));
            }
            let plain_tcp = buf_tcp.into_inner();
            timeout(
                DEFAULT_SMTP_IO_TIMEOUT,
                connector.connect(server_name, plain_tcp),
            )
            .await
            .map_err(|_| ProtocolError::Transport("esmtp starttls handshake timed out".to_owned()))?
            .map_err(|err| ProtocolError::Transport(format!("esmtp starttls upgrade: {err}")))?
        }
    };

    let (read_half, mut write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);

    if config.tls_mode == TlsMode::ImplicitTls {
        let _ = read_smtp_reply(&mut reader, 220, DEFAULT_SMTP_IO_TIMEOUT).await?;
    }

    write_smtp_timeout(
        &mut write_half,
        format!("EHLO {}\r\n", config.ehlo_domain).as_bytes(),
        DEFAULT_SMTP_IO_TIMEOUT,
        "esmtp post-tls EHLO",
    )
    .await?;
    let ehlo_lines = read_smtp_reply(&mut reader, 250, DEFAULT_SMTP_IO_TIMEOUT).await?;
    let caps = SmtpCapabilities::parse_ehlo_lines(&ehlo_lines);

    if let Some(max_size) = caps.max_size
        && (message.raw_rfc5322.len() as u64) > max_size
    {
        let _ = write_smtp_timeout(
            &mut write_half,
            b"QUIT\r\n",
            DEFAULT_SMTP_IO_TIMEOUT,
            "esmtp QUIT",
        )
        .await;
        return Err(ProtocolError::LintFailed(format!(
            "message size {} exceeds server SMTP SIZE limit {max_size}",
            message.raw_rfc5322.len()
        )));
    }

    // Negotiate AUTH mechanism based on parsed EHLO capabilities.
    match &config.auth {
        SmtpAuth::Plain { username, password }
            if !caps.auth_mechanisms.is_empty()
                && !caps.auth_mechanisms.contains("PLAIN")
                && caps.auth_mechanisms.contains("LOGIN") =>
        {
            write_smtp_timeout(
                &mut write_half,
                b"AUTH LOGIN\r\n",
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp AUTH LOGIN",
            )
            .await?;
            read_smtp_reply(&mut reader, 334, DEFAULT_SMTP_IO_TIMEOUT)
                .await
                .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;
            let user_b64 = format!("{}\r\n", STANDARD.encode(username.as_bytes()));
            write_smtp_timeout(
                &mut write_half,
                user_b64.as_bytes(),
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp AUTH LOGIN user",
            )
            .await?;
            read_smtp_reply(&mut reader, 334, DEFAULT_SMTP_IO_TIMEOUT)
                .await
                .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;
            let pass_b64 = Zeroizing::new(format!("{}\r\n", STANDARD.encode(password.as_bytes())));
            write_smtp_timeout(
                &mut write_half,
                pass_b64.as_bytes(),
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp AUTH LOGIN pass",
            )
            .await?;
            read_smtp_reply(&mut reader, 235, DEFAULT_SMTP_IO_TIMEOUT)
                .await
                .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;
        }
        _ => {
            write_smtp_timeout(
                &mut write_half,
                auth_cmd.as_bytes(),
                DEFAULT_SMTP_IO_TIMEOUT,
                "esmtp AUTH write",
            )
            .await?;
            read_smtp_reply(&mut reader, 235, DEFAULT_SMTP_IO_TIMEOUT)
                .await
                .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;
        }
    }

    let needs_smtputf8 = !message.from.address.is_ascii()
        || message.recipients.iter().any(|r| !r.address.is_ascii());
    let has_8bit_body = message.raw_rfc5322.iter().any(|&b| b >= 0x80);
    let mut mail_from = format!("MAIL FROM:<{}>", message.from.address);
    if caps.max_size.is_some() {
        mail_from.push_str(&format!(" SIZE={}", message.raw_rfc5322.len()));
    }
    if caps.eight_bit_mime && has_8bit_body {
        mail_from.push_str(" BODY=8BITMIME");
    }
    if caps.smtputf8 && needs_smtputf8 {
        mail_from.push_str(" SMTPUTF8");
    }
    mail_from.push_str("\r\n");

    write_smtp_timeout(
        &mut write_half,
        mail_from.as_bytes(),
        DEFAULT_SMTP_IO_TIMEOUT,
        "esmtp MAIL FROM write",
    )
    .await?;
    let _ = read_smtp_reply(&mut reader, 250, DEFAULT_SMTP_IO_TIMEOUT).await?;

    for rcpt in &message.recipients {
        write_smtp_timeout(
            &mut write_half,
            format!("RCPT TO:<{}>\r\n", rcpt.address).as_bytes(),
            DEFAULT_SMTP_IO_TIMEOUT,
            "esmtp RCPT TO write",
        )
        .await?;
        let _ = read_smtp_reply(&mut reader, 250, DEFAULT_SMTP_IO_TIMEOUT).await?;
    }

    write_smtp_timeout(
        &mut write_half,
        b"DATA\r\n",
        DEFAULT_SMTP_IO_TIMEOUT,
        "esmtp DATA write",
    )
    .await?;
    let _ = read_smtp_reply(&mut reader, 354, DEFAULT_SMTP_IO_TIMEOUT).await?;

    let stuffed = dot_stuff_smtp_data(&message.raw_rfc5322);
    write_smtp_timeout(
        &mut write_half,
        &stuffed,
        DEFAULT_SMTP_IO_TIMEOUT,
        "esmtp payload write",
    )
    .await?;
    let queue_lines = read_smtp_reply(&mut reader, 250, DEFAULT_SMTP_IO_TIMEOUT).await?;
    let queue_resp = queue_lines
        .last()
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();

    let _ = write_smtp_timeout(
        &mut write_half,
        b"QUIT\r\n",
        DEFAULT_SMTP_IO_TIMEOUT,
        "esmtp QUIT",
    )
    .await;

    Ok(SendReceipt {
        provider_message_id: queue_resp,
        accepted_at: Utc::now(),
        transport_used: match config.tls_mode {
            TlsMode::ImplicitTls => "esmtp-tls-465".to_owned(),
            TlsMode::StartTls => "esmtp-starttls-587".to_owned(),
        },
    })
}

async fn write_smtp_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    io_timeout: Duration,
    context: &str,
) -> ProtocolResult<()> {
    timeout(io_timeout, writer.write_all(data))
        .await
        .map_err(|_| {
            ProtocolError::Transport(format!("{context}: timed out after {io_timeout:?}"))
        })?
        .map_err(|err| ProtocolError::Transport(format!("{context}: {err}")))?;
    timeout(io_timeout, writer.flush())
        .await
        .map_err(|_| {
            ProtocolError::Transport(format!("{context} flush: timed out after {io_timeout:?}"))
        })?
        .map_err(|err| ProtocolError::Transport(format!("{context} flush: {err}")))
}

async fn read_smtp_reply<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    expected_code: u16,
    io_timeout: Duration,
) -> ProtocolResult<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let Some(line) =
            read_bounded_line(reader, MAX_SMTP_LINE_BYTES, io_timeout, "esmtp reply").await?
        else {
            return Err(ProtocolError::Transport(
                "esmtp connection closed unexpectedly".to_owned(),
            ));
        };
        let code = line
            .get(0..3)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| ProtocolError::Parse(format!("malformed smtp reply: {line}")))?;
        let is_continued = line.as_bytes().get(3) == Some(&b'-');
        lines.push(line);
        if !is_continued {
            if code != expected_code {
                let last = lines.last().map(String::as_str).unwrap_or_default().trim();
                return Err(ProtocolError::Transport(format!(
                    "esmtp expected {expected_code}, got {code}: {last}"
                )));
            }
            return Ok(lines);
        }
    }
}

/// Callback interface for dispatching outbound messages over a signed sandboxed `.expack` IPC channel.
pub trait SandboxedPackDispatcher: Send + Sync {
    /// Sends `message` via the sandboxed pack identified by `pack_id`.
    fn dispatch_via_pack(
        &self,
        pack_id: &str,
        message: &OutboundMessage,
    ) -> crate::BoxFuture<'_, ProtocolResult<SendReceipt>>;
}

/// Protocol-native outbound message router enforcing pre-flight RFC 5322 linting on every send.
pub struct DispatchRouter {
    route: DispatchRoute,
    native_provider: Option<Arc<dyn EmailProvider>>,
    esmtp: Option<EsmtpConfig>,
    pack_dispatcher: Option<Arc<dyn SandboxedPackDispatcher>>,
}

impl std::fmt::Debug for DispatchRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchRouter")
            .field("route", &self.route)
            .field("has_native_provider", &self.native_provider.is_some())
            .field("has_esmtp", &self.esmtp.is_some())
            .field("has_pack_dispatcher", &self.pack_dispatcher.is_some())
            .finish()
    }
}

impl DispatchRouter {
    /// Selects the preferred [`DispatchRoute`] from a provider's advertised protocol name.
    #[must_use]
    pub fn select_route_for_protocol(protocol_name: &str) -> DispatchRoute {
        match protocol_name {
            "gmail-rest" => DispatchRoute::GmailRest,
            "ms-graph" => DispatchRoute::MsGraph,
            "jmap" => DispatchRoute::Jmap,
            "proton-direct" => DispatchRoute::ProtonApi,
            other if other.ends_with(".expack") => DispatchRoute::SandboxedPackIpc {
                pack_id: other.to_owned(),
            },
            _ => DispatchRoute::TlsEsmtp,
        }
    }

    /// Creates a router targeting a protocol-native [`EmailProvider`] (Gmail, Graph, JMAP, Proton).
    #[must_use]
    pub fn for_native_provider(provider: Arc<dyn EmailProvider>) -> Self {
        let route = Self::select_route_for_protocol(&provider.capabilities().protocol_name);
        Self {
            route,
            native_provider: Some(provider),
            esmtp: None,
            pack_dispatcher: None,
        }
    }

    /// Creates a router targeting TLS ESMTP (`465` or `587` `STARTTLS`).
    #[must_use]
    pub fn for_esmtp(config: EsmtpConfig) -> Self {
        Self {
            route: DispatchRoute::TlsEsmtp,
            native_provider: None,
            esmtp: Some(config),
            pack_dispatcher: None,
        }
    }

    /// Creates a router delegating outbound delivery to a signed sandboxed `.expack` IPC channel.
    #[must_use]
    pub fn for_sandboxed_pack(
        pack_id: impl Into<String>,
        dispatcher: Arc<dyn SandboxedPackDispatcher>,
    ) -> Self {
        Self {
            route: DispatchRoute::SandboxedPackIpc {
                pack_id: pack_id.into(),
            },
            native_provider: None,
            esmtp: None,
            pack_dispatcher: Some(dispatcher),
        }
    }

    /// Returns the active [`DispatchRoute`].
    #[must_use]
    pub fn route(&self) -> &DispatchRoute {
        &self.route
    }

    /// Runs RFC 5322 pre-flight verification and dispatches `message` over the configured route.
    ///
    /// # Errors
    /// Returns [`ProtocolError::LintFailed`] if RFC 5322 verification fails, or the underlying
    /// transport error if submission fails.
    pub async fn dispatch(&self, message: &OutboundMessage) -> ProtocolResult<SendReceipt> {
        verify_preflight_rfc5322(message)?;

        match &self.route {
            DispatchRoute::GmailRest
            | DispatchRoute::MsGraph
            | DispatchRoute::Jmap
            | DispatchRoute::ProtonApi => {
                let provider = self.native_provider.as_ref().ok_or_else(|| {
                    ProtocolError::InvalidInput("native provider missing for route".to_owned())
                })?;
                provider.send_message(message).await
            }
            DispatchRoute::SandboxedPackIpc { pack_id } => {
                let dispatcher = self.pack_dispatcher.as_ref().ok_or_else(|| {
                    ProtocolError::InvalidInput("sandboxed pack dispatcher missing".to_owned())
                })?;
                dispatcher.dispatch_via_pack(pack_id, message).await
            }
            DispatchRoute::TlsEsmtp => {
                let cfg = self.esmtp.as_ref().ok_or_else(|| {
                    ProtocolError::InvalidInput("ESMTP configuration missing".to_owned())
                })?;
                send_via_esmtp_tls13(cfg, message).await
            }
        }
    }
}
