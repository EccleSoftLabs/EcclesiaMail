//! POP3 (RFC 1939) protocol codec and real async TCP + TLS (`ImplicitTls` 995 & `STLS` 110)
//! adapter with persistent `UIDL` tracking, `RETR`/`TOP`/`DELE`, and leave-on-server policy.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::discovery::{TlsMode, build_tls13_client_config};
use crate::{
    BoxFuture, EmailAddress, EmailProvider, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    parse_rfc5322_headers_to_envelope, read_bounded_line, validate_no_control_chars,
};

/// Default TCP connect timeout for POP3 sessions.
pub const DEFAULT_POP3_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-command I/O timeout for POP3 reads and writes.
pub const DEFAULT_POP3_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum single POP3 line length accepted before aborting.
const MAX_POP3_LINE_BYTES: usize = 64 * 1024;

/// Maximum single POP3 multiline message payload accepted (64 MiB).
const MAX_POP3_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Server retention policy for messages downloaded over POP3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum LeaveOnServerPolicy {
    /// Never issue `DELE`; retain all messages on the POP3 server indefinitely.
    AlwaysKeep,
    /// Issue `DELE` only once a message has been tracked locally for at least `days` days.
    DeleteAfterDays(u32),
    /// Issue `DELE` immediately after verified local download.
    DeleteImmediately,
}

/// Connection and retention configuration for [`Pop3Adapter`].
#[derive(Clone)]
pub struct Pop3Config {
    /// POP3 hostname.
    pub host: String,
    /// POP3 TCP port (typically `995` for implicit TLS or `110` for `STLS`).
    pub port: u16,
    /// TLS transport security mode.
    pub tls_mode: TlsMode,
    /// Account login username.
    pub username: String,
    /// Account password or app-specific password (zeroized on drop).
    pub password: Zeroizing<String>,
    /// Server retention policy governing `DELE` commands.
    pub leave_policy: LeaveOnServerPolicy,
}

impl std::fmt::Debug for Pop3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pop3Config")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("leave_policy", &self.leave_policy)
            .finish()
    }
}

/// Single entry parsed from a POP3 `UIDL` multiline response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pop3UidlEntry {
    /// 1-based session message number.
    pub msg_num: u64,
    /// Persistent server-assigned unique identifier (RFC 1939 §7).
    pub uidl: String,
}

/// Persistent ledger tracking seen POP3 `UIDL` identifiers and first-seen timestamps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pop3UidlLedger {
    /// Maps persistent `UIDL` string -> UTC timestamp when first downloaded.
    pub seen_uidls: BTreeMap<String, DateTime<Utc>>,
}

impl Pop3UidlLedger {
    /// Creates an empty POP3 UIDL ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `UIDL` entries present on the server that have not yet been downloaded locally.
    #[must_use]
    pub fn unseen_entries<'a>(
        &self,
        server_entries: &'a [Pop3UidlEntry],
    ) -> Vec<&'a Pop3UidlEntry> {
        server_entries
            .iter()
            .filter(|entry| !self.seen_uidls.contains_key(&entry.uidl))
            .collect()
    }

    /// Marks `uidl` as durably downloaded at `downloaded_at`.
    pub fn record_downloaded(&mut self, uidl: impl Into<String>, downloaded_at: DateTime<Utc>) {
        self.seen_uidls.entry(uidl.into()).or_insert(downloaded_at);
    }

    /// Computes which server message numbers are eligible for `DELE` under `policy` at `now`.
    #[must_use]
    pub fn deletable_msg_nums(
        &self,
        server_entries: &[Pop3UidlEntry],
        policy: LeaveOnServerPolicy,
        now: DateTime<Utc>,
    ) -> Vec<u64> {
        match policy {
            LeaveOnServerPolicy::AlwaysKeep => Vec::new(),
            LeaveOnServerPolicy::DeleteImmediately => server_entries
                .iter()
                .filter(|entry| self.seen_uidls.contains_key(&entry.uidl))
                .map(|entry| entry.msg_num)
                .collect(),
            LeaveOnServerPolicy::DeleteAfterDays(days) => {
                let threshold = chrono::Duration::days(i64::from(days));
                server_entries
                    .iter()
                    .filter(|entry| {
                        self.seen_uidls
                            .get(&entry.uidl)
                            .is_some_and(|seen| now.signed_duration_since(*seen) >= threshold)
                    })
                    .map(|entry| entry.msg_num)
                    .collect()
            }
        }
    }

    /// Removes local ledger records for `UIDL`s no longer present on the server to bound memory.
    pub fn prune_absent(&mut self, server_entries: &[Pop3UidlEntry]) {
        let active: BTreeSet<&str> = server_entries.iter().map(|e| e.uidl.as_str()).collect();
        self.seen_uidls
            .retain(|uid, _| active.contains(uid.as_str()));
    }
}

/// Parses a single POP3 status line (`+OK ...` or `-ERR ...`).
///
/// # Errors
/// Returns [`ProtocolError::Transport`] on `-ERR` or [`ProtocolError::Parse`] on malformed lines.
pub fn parse_status_line(line: &str) -> ProtocolResult<&str> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if let Some(rest) = trimmed.strip_prefix("+OK") {
        Ok(rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix("-ERR") {
        Err(ProtocolError::Transport(format!(
            "pop3 server error: {}",
            rest.trim()
        )))
    } else {
        Err(ProtocolError::Parse(format!(
            "unexpected pop3 response line: {trimmed}"
        )))
    }
}

/// Parses a POP3 `STAT` response body (`<count> <octets>`).
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the response does not start with `<count> <octets>`.
pub fn parse_stat_response(status_body: &str) -> ProtocolResult<(u64, u64)> {
    let mut parts = status_body.split_whitespace();
    let count = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| ProtocolError::Parse(format!("malformed pop3 STAT count: {status_body}")))?;
    let octets = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| {
            ProtocolError::Parse(format!("malformed pop3 STAT octets: {status_body}"))
        })?;
    Ok((count, octets))
}

/// Parses a POP3 `UIDL` multiline response body (excluding the initial `+OK` and final `.` line).
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if any line lacks a numeric message index or UIDL token.
pub fn parse_uidl_listing(body: &str) -> ProtocolResult<Vec<Pop3UidlEntry>> {
    let mut entries = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let num_str = parts.next().unwrap_or_default();
        let uidl = parts.next().unwrap_or_default().trim();
        if uidl.is_empty() {
            return Err(ProtocolError::Parse(format!(
                "malformed pop3 UIDL line: {line}"
            )));
        }
        let msg_num = num_str.parse::<u64>().map_err(|err| {
            ProtocolError::Parse(format!("invalid pop3 UIDL msg num `{num_str}`: {err}"))
        })?;
        entries.push(Pop3UidlEntry {
            msg_num,
            uidl: uidl.to_owned(),
        });
    }
    Ok(entries)
}

/// Performs RFC 1939 §3 byte-unstuffing on a POP3 multiline message payload (`..` -> `.`).
#[must_use]
pub fn dot_unstuff_pop3(raw_lines: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_lines.len());
    let mut at_line_start = true;
    let mut idx = 0usize;
    while idx < raw_lines.len() {
        if at_line_start
            && idx + 1 < raw_lines.len()
            && raw_lines[idx] == b'.'
            && raw_lines[idx + 1] == b'.'
        {
            out.push(b'.');
            idx += 2;
            at_line_start = false;
            continue;
        }
        let b = raw_lines[idx];
        out.push(b);
        at_line_start = b == b'\n';
        idx += 1;
    }
    out
}

/// Formats a POP3 wire command (`USER`, `PASS`, `STAT`, `UIDL`, `RETR`, `TOP`, `DELE`, `STLS`, `QUIT`)
/// terminated with CRLF, rejecting CR, LF, NUL, and all ASCII control characters to prevent command injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `verb` is non-alphanumeric or `arg` contains control chars.
pub fn format_pop3_command(verb: &str, arg: Option<&str>) -> ProtocolResult<String> {
    if verb.is_empty() || !verb.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid POP3 command verb `{verb}`"
        )));
    }
    match arg {
        Some(a) => {
            validate_no_control_chars(a, "pop3 command argument")?;
            Ok(format!("{verb} {a}\r\n"))
        }
        None => Ok(format!("{verb}\r\n")),
    }
}

struct Pop3WireSession<R, W> {
    reader: BufReader<R>,
    writer: W,
    io_timeout: Duration,
}

impl<R, W> Pop3WireSession<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    async fn send_command(&mut self, verb: &str, arg: Option<&str>) -> ProtocolResult<String> {
        let cmd = format_pop3_command(verb, arg)?;
        timeout(self.io_timeout, self.writer.write_all(cmd.as_bytes()))
            .await
            .map_err(|_| ProtocolError::Transport(format!("pop3 {verb} write timed out")))?
            .map_err(|err| ProtocolError::Transport(format!("pop3 {verb} write: {err}")))?;
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| ProtocolError::Transport(format!("pop3 {verb} flush timed out")))?
            .map_err(|err| ProtocolError::Transport(format!("pop3 {verb} flush: {err}")))?;
        let Some(line) = read_bounded_line(
            &mut self.reader,
            MAX_POP3_LINE_BYTES,
            self.io_timeout,
            "pop3 status read",
        )
        .await?
        else {
            return Err(ProtocolError::Transport(format!(
                "pop3 connection closed waiting for {verb} reply"
            )));
        };
        let body = parse_status_line(&line)?;
        Ok(body.to_owned())
    }

    async fn read_multiline_bytes(&mut self) -> ProtocolResult<Vec<u8>> {
        let mut raw = Vec::new();
        loop {
            let Some(line) = read_bounded_line(
                &mut self.reader,
                MAX_POP3_LINE_BYTES,
                self.io_timeout,
                "pop3 multiline read",
            )
            .await?
            else {
                return Err(ProtocolError::Transport(
                    "pop3 connection closed before multiline terminator".to_owned(),
                ));
            };
            if line.trim_end_matches(['\r', '\n']) == "." {
                break;
            }
            if raw.len().saturating_add(line.len()) > MAX_POP3_MESSAGE_BYTES {
                return Err(ProtocolError::Parse(format!(
                    "pop3 multiline payload exceeded {MAX_POP3_MESSAGE_BYTES}-byte limit"
                )));
            }
            raw.extend_from_slice(line.as_bytes());
        }
        Ok(raw)
    }

    async fn uidl_list(&mut self) -> ProtocolResult<Vec<Pop3UidlEntry>> {
        let _ = self.send_command("UIDL", None).await?;
        let raw = self.read_multiline_bytes().await?;
        let text = String::from_utf8_lossy(&raw);
        parse_uidl_listing(&text)
    }

    async fn retr(&mut self, msg_num: u64) -> ProtocolResult<Vec<u8>> {
        let _ = self
            .send_command("RETR", Some(&msg_num.to_string()))
            .await?;
        let stuffed = self.read_multiline_bytes().await?;
        Ok(dot_unstuff_pop3(&stuffed))
    }

    async fn top_headers(&mut self, msg_num: u64) -> ProtocolResult<Vec<u8>> {
        let _ = self
            .send_command("TOP", Some(&format!("{msg_num} 0")))
            .await?;
        let stuffed = self.read_multiline_bytes().await?;
        Ok(dot_unstuff_pop3(&stuffed))
    }

    async fn dele(&mut self, msg_num: u64) -> ProtocolResult<()> {
        let _ = self
            .send_command("DELE", Some(&msg_num.to_string()))
            .await?;
        Ok(())
    }

    async fn quit(mut self) {
        let _ = self.send_command("QUIT", None).await;
    }
}

/// POP3 (RFC 1939) provider adapter supporting implicit TLS (995) and explicit `STLS` (110),
/// persistent `UIDL` tracking, `RETR`/`TOP`/`DELE`, and leave-on-server enforcement.
#[derive(Clone)]
pub struct Pop3Adapter {
    config: Pop3Config,
    ledger: Arc<Mutex<Pop3UidlLedger>>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl std::fmt::Debug for Pop3Adapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pop3Adapter")
            .field("config", &self.config)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish_non_exhaustive()
    }
}

impl Pop3Adapter {
    /// Creates a new [`Pop3Adapter`] initialized with `ledger`.
    #[must_use]
    pub fn new(config: Pop3Config, ledger: Pop3UidlLedger) -> Self {
        Self {
            config,
            ledger: Arc::new(Mutex::new(ledger)),
            tls_config: None,
            connect_timeout: DEFAULT_POP3_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_POP3_IO_TIMEOUT,
        }
    }

    /// Overrides the `rustls::ClientConfig` used for TLS handshakes (e.g., enterprise root CAs).
    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Arc<rustls::ClientConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    /// Configures custom TCP connect and per-command I/O timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }

    /// Returns a snapshot of the persistent [`Pop3UidlLedger`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the internal state lock is poisoned.
    pub fn ledger_snapshot(&self) -> ProtocolResult<Pop3UidlLedger> {
        self.ledger
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| ProtocolError::Transport("pop3 ledger lock poisoned".to_owned()))
    }

    async fn connect_authenticated(
        &self,
    ) -> ProtocolResult<
        Pop3WireSession<
            tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
            tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
        >,
    > {
        validate_no_control_chars(&self.config.host, "pop3 host")?;
        validate_no_control_chars(&self.config.username, "pop3 username")?;
        validate_no_control_chars(self.config.password.as_str(), "pop3 password")?;
        if self.config.host.trim().is_empty() {
            return Err(ProtocolError::InvalidInput(
                "pop3 host must not be empty".to_owned(),
            ));
        }

        let addr = format!("{}:{}", self.config.host, self.config.port);
        let tcp = timeout(self.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                ProtocolError::Transport(format!(
                    "pop3 connect {addr} timed out after {:?}",
                    self.connect_timeout
                ))
            })?
            .map_err(|err| ProtocolError::Transport(format!("pop3 connect {addr}: {err}")))?;
        let _ = tcp.set_nodelay(true);

        let tls_cfg = match &self.tls_config {
            Some(cfg) => Arc::clone(cfg),
            None => build_tls13_client_config()?,
        };
        let server_name = rustls::pki_types::ServerName::try_from(self.config.host.clone())
            .map_err(|err| ProtocolError::InvalidInput(format!("invalid pop3 host: {err}")))?;
        let connector = TlsConnector::from(tls_cfg);

        let tls_stream = match self.config.tls_mode {
            TlsMode::ImplicitTls => timeout(self.io_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    ProtocolError::Transport(format!(
                        "pop3 tls handshake timed out after {:?}",
                        self.io_timeout
                    ))
                })?
                .map_err(|err| ProtocolError::Transport(format!("pop3 tls handshake: {err}")))?,
            TlsMode::StartTls => {
                let mut plain_reader = BufReader::new(tcp);
                let Some(greeting) = read_bounded_line(
                    &mut plain_reader,
                    MAX_POP3_LINE_BYTES,
                    self.io_timeout,
                    "pop3 stls greeting",
                )
                .await?
                else {
                    return Err(ProtocolError::Transport(
                        "pop3 connection closed before greeting".to_owned(),
                    ));
                };
                parse_status_line(&greeting)?;

                let stls_cmd = format_pop3_command("STLS", None)?;
                timeout(
                    self.io_timeout,
                    plain_reader.get_mut().write_all(stls_cmd.as_bytes()),
                )
                .await
                .map_err(|_| ProtocolError::Transport("pop3 STLS write timed out".to_owned()))?
                .map_err(|err| ProtocolError::Transport(format!("pop3 STLS write: {err}")))?;

                let Some(stls_reply) = read_bounded_line(
                    &mut plain_reader,
                    MAX_POP3_LINE_BYTES,
                    self.io_timeout,
                    "pop3 STLS reply",
                )
                .await?
                else {
                    return Err(ProtocolError::Transport(
                        "pop3 connection closed during STLS".to_owned(),
                    ));
                };
                parse_status_line(&stls_reply)?;

                if !plain_reader.buffer().is_empty() {
                    return Err(ProtocolError::Transport(
                        "pop3 server injected pipelined plaintext bytes before STLS upgrade"
                            .to_owned(),
                    ));
                }

                let plain_tcp = plain_reader.into_inner();
                timeout(self.io_timeout, connector.connect(server_name, plain_tcp))
                    .await
                    .map_err(|_| {
                        ProtocolError::Transport(format!(
                            "pop3 stls handshake timed out after {:?}",
                            self.io_timeout
                        ))
                    })?
                    .map_err(|err| {
                        ProtocolError::Transport(format!("pop3 stls handshake: {err}"))
                    })?
            }
        };

        let (read_half, write_half) = tokio::io::split(tls_stream);
        let mut session = Pop3WireSession {
            reader: BufReader::with_capacity(64 * 1024, read_half),
            writer: write_half,
            io_timeout: self.io_timeout,
        };

        if self.config.tls_mode == TlsMode::ImplicitTls {
            let Some(greeting) = read_bounded_line(
                &mut session.reader,
                MAX_POP3_LINE_BYTES,
                self.io_timeout,
                "pop3 greeting read",
            )
            .await?
            else {
                return Err(ProtocolError::Transport(
                    "pop3 connection closed before greeting".to_owned(),
                ));
            };
            parse_status_line(&greeting)?;
        }

        session
            .send_command("USER", Some(&self.config.username))
            .await
            .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;
        session
            .send_command("PASS", Some(self.config.password.as_str()))
            .await
            .map_err(|err| ProtocolError::AuthenticationFailed(err.to_string()))?;

        Ok(session)
    }

    /// Connects over TLS (`ImplicitTls` or `STLS`) and fetches the server's `UIDL` listing.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] or [`ProtocolError::AuthenticationFailed`] on session failure.
    pub async fn fetch_live_uidls(&self) -> ProtocolResult<Vec<Pop3UidlEntry>> {
        let mut session = self.connect_authenticated().await?;
        let entries = session.uidl_list().await?;
        session.quit().await;
        Ok(entries)
    }

    /// Reconciles a `UIDL` listing against the local ledger and returns unseen envelopes + deletions.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the internal ledger lock is poisoned.
    pub fn reconcile_uidl_listing(
        &self,
        server_entries: &[Pop3UidlEntry],
        now: DateTime<Utc>,
    ) -> ProtocolResult<(SyncDelta, Vec<u64>)> {
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| ProtocolError::Transport("pop3 ledger lock poisoned".to_owned()))?;
        let unseen = ledger.unseen_entries(server_entries);
        let mut upserted = Vec::with_capacity(unseen.len());
        let mut inbox_set = BTreeSet::new();
        inbox_set.insert("INBOX".to_owned());

        for entry in unseen {
            upserted.push(MessageEnvelope {
                remote_id: entry.uidl.clone(),
                remote_uid: Some(entry.msg_num),
                canonical_msg_id: format!("pop3-uidl:{}", entry.uidl),
                remote_thread_id: None,
                mailbox_ids: inbox_set.clone(),
                from: Some(EmailAddress::new("unknown@pop3.local", None)),
                to: Vec::new(),
                cc: Vec::new(),
                subject: String::new(),
                date: now,
                snippet: None,
                flags: FlagSet::new(),
                size_bytes: 0,
                mod_seq: None,
                in_reply_to: None,
                references: Vec::new(),
                has_attachments: false,
            });
            ledger.record_downloaded(entry.uidl.clone(), now);
        }

        let deletable = ledger.deletable_msg_nums(server_entries, self.config.leave_policy, now);
        let highest_uid = server_entries.iter().map(|e| e.msg_num).max();

        Ok((
            SyncDelta {
                upserted,
                flag_changes: Vec::new(),
                vanished_ids: Vec::new(),
                next_cursor: SyncCursor {
                    mailbox_id: "INBOX".to_owned(),
                    uid_validity: None,
                    highest_uid,
                    highest_mod_seq: None,
                    state_token: Some(format!("uidl-count:{}", server_entries.len())),
                },
                has_more: false,
            },
            deletable,
        ))
    }
}

impl EmailProvider for Pop3Adapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "pop3".to_owned(),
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
        Box::pin(async move {
            let mut session = self.connect_authenticated().await?;
            let stat_body = session.send_command("STAT", None).await?;
            let (count, _octets) = parse_stat_response(&stat_body)?;
            session.quit().await;

            Ok(vec![Mailbox {
                id: "INBOX".to_owned(),
                name: "Inbox".to_owned(),
                delimiter: None,
                role: MailboxRole::Inbox,
                uid_validity: None,
                uid_next: None,
                highest_mod_seq: None,
                total_messages: count,
                unread_messages: count,
                selectable: true,
                delegated_owner: None,
            }])
        })
    }

    fn sync_delta(&self, _cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        Box::pin(async move {
            let mut session = self.connect_authenticated().await?;
            let entries = session.uidl_list().await?;
            let (mut delta, deletable) = self.reconcile_uidl_listing(&entries, Utc::now())?;

            // Enrich newly discovered envelopes via POP3 TOP <n> 0 when supported by the server.
            for env in &mut delta.upserted {
                if let Some(msg_num) = env.remote_uid
                    && let Ok(header_bytes) = session.top_headers(msg_num).await
                {
                    let parsed = parse_rfc5322_headers_to_envelope(
                        &header_bytes,
                        env.remote_id.clone(),
                        Some(msg_num),
                        "INBOX",
                        FlagSet::new(),
                        None,
                        header_bytes.len() as u64,
                    );
                    *env = parsed;
                }
            }

            // Enforce configured leave-on-server policy by issuing DELE for eligible messages.
            for msg_num in deletable {
                session.dele(msg_num).await?;
            }

            session.quit().await;
            Ok(delta)
        })
    }

    fn fetch_message(
        &self,
        _mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        let remote_id = remote_id.to_owned();
        Box::pin(async move {
            validate_no_control_chars(&remote_id, "pop3 remote_id")?;
            let mut session = self.connect_authenticated().await?;
            let entries = session.uidl_list().await?;

            let matched = entries
                .iter()
                .find(|e| e.uidl == remote_id)
                .or_else(|| {
                    remote_id
                        .parse::<u64>()
                        .ok()
                        .and_then(|num| entries.iter().find(|e| e.msg_num == num))
                })
                .cloned();

            let Some(entry) = matched else {
                session.quit().await;
                return Err(ProtocolError::NotFound(format!(
                    "POP3 message `{remote_id}` not found in UIDL listing"
                )));
            };

            let raw_rfc5322 = session.retr(entry.msg_num).await?;
            let envelope = parse_rfc5322_headers_to_envelope(
                &raw_rfc5322,
                entry.uidl.clone(),
                Some(entry.msg_num),
                "INBOX",
                FlagSet::new(),
                None,
                raw_rfc5322.len() as u64,
            );

            {
                let mut ledger = self.ledger.lock().map_err(|_| {
                    ProtocolError::Transport("pop3 ledger lock poisoned".to_owned())
                })?;
                ledger.record_downloaded(entry.uidl.clone(), Utc::now());
            }

            if self.config.leave_policy == LeaveOnServerPolicy::DeleteImmediately {
                session.dele(entry.msg_num).await?;
            }

            session.quit().await;
            Ok(RawMessage {
                envelope,
                raw_rfc5322,
            })
        })
    }

    fn fetch_messages_batch<'a>(
        &'a self,
        _mailbox_id: &'a str,
        remote_ids: &'a [String],
    ) -> BoxFuture<'a, ProtocolResult<Vec<(String, ProtocolResult<RawMessage>)>>> {
        Box::pin(async move {
            if remote_ids.is_empty() {
                return Ok(Vec::new());
            }
            for id in remote_ids {
                validate_no_control_chars(id, "pop3 remote_id")?;
            }

            let mut session = self.connect_authenticated().await?;
            let entries = match session.uidl_list().await {
                Ok(entries) => entries,
                Err(err) => {
                    session.quit().await;
                    return Err(err);
                }
            };

            let mut by_uidl: HashMap<&str, &Pop3UidlEntry> = HashMap::with_capacity(entries.len());
            let mut by_num: HashMap<u64, &Pop3UidlEntry> = HashMap::with_capacity(entries.len());
            for entry in &entries {
                by_uidl.insert(entry.uidl.as_str(), entry);
                by_num.insert(entry.msg_num, entry);
            }

            let mut results = Vec::with_capacity(remote_ids.len());
            let mut downloaded_uidls: Vec<String> = Vec::new();
            let mut to_delete: BTreeSet<u64> = BTreeSet::new();

            for remote_id in remote_ids {
                let matched = by_uidl.get(remote_id.as_str()).copied().or_else(|| {
                    remote_id
                        .parse::<u64>()
                        .ok()
                        .and_then(|num| by_num.get(&num).copied())
                });

                let Some(entry) = matched else {
                    results.push((
                        remote_id.clone(),
                        Err(ProtocolError::NotFound(format!(
                            "POP3 message `{remote_id}` not found in UIDL listing"
                        ))),
                    ));
                    continue;
                };

                match session.retr(entry.msg_num).await {
                    Ok(raw_rfc5322) => {
                        let envelope = parse_rfc5322_headers_to_envelope(
                            &raw_rfc5322,
                            entry.uidl.clone(),
                            Some(entry.msg_num),
                            "INBOX",
                            FlagSet::new(),
                            None,
                            raw_rfc5322.len() as u64,
                        );
                        downloaded_uidls.push(entry.uidl.clone());
                        if self.config.leave_policy == LeaveOnServerPolicy::DeleteImmediately {
                            to_delete.insert(entry.msg_num);
                        }
                        results.push((
                            remote_id.clone(),
                            Ok(RawMessage {
                                envelope,
                                raw_rfc5322,
                            }),
                        ));
                    }
                    Err(err) => {
                        results.push((remote_id.clone(), Err(err)));
                    }
                }
            }

            if !downloaded_uidls.is_empty() {
                let now = Utc::now();
                let mut ledger = self.ledger.lock().map_err(|_| {
                    ProtocolError::Transport("pop3 ledger lock poisoned".to_owned())
                })?;
                for uidl in downloaded_uidls {
                    ledger.record_downloaded(uidl, now);
                }
            }

            for msg_num in to_delete {
                if let Err(err) = session.dele(msg_num).await {
                    session.quit().await;
                    return Err(err);
                }
            }

            session.quit().await;
            Ok(results)
        })
    }

    fn apply_flags(
        &self,
        _mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let ids = remote_ids.to_vec();
        let mutation = mutation.clone();
        Box::pin(async move {
            if ids.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "pop3 apply_flags requires at least one remote id".to_owned(),
                ));
            }
            for id in &ids {
                validate_no_control_chars(id, "pop3 remote_id")?;
            }
            let only_deleted = mutation.add.contains(MessageFlag::Deleted)
                && mutation.add.standard.len() == 1
                && mutation.add.keywords.is_empty()
                && mutation.remove.standard.is_empty()
                && mutation.remove.keywords.is_empty();
            if !only_deleted {
                return Err(ProtocolError::Unsupported(
                    "POP3 only supports adding the \\Deleted flag (mapped to DELE)".to_owned(),
                ));
            }

            let mut session = self.connect_authenticated().await?;
            let entries = session.uidl_list().await?;
            for target in &ids {
                if let Some(entry) = entries
                    .iter()
                    .find(|e| e.uidl == *target || target.parse::<u64>().ok() == Some(e.msg_num))
                {
                    session.dele(entry.msg_num).await?;
                }
            }
            session.quit().await;
            Ok(())
        })
    }

    fn move_message(
        &self,
        _source_mailbox_id: &str,
        _target_mailbox_id: &str,
        _remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        Box::pin(async {
            Err(ProtocolError::Unsupported(
                "POP3 exposes a single maildrop without server-side folders".to_owned(),
            ))
        })
    }

    fn append_message(
        &self,
        _mailbox_id: &str,
        _raw_rfc5322: &[u8],
        _flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        Box::pin(async {
            Err(ProtocolError::Unsupported(
                "POP3 is read-only and does not support APPEND".to_owned(),
            ))
        })
    }

    fn send_message(
        &self,
        _message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        Box::pin(async {
            Err(ProtocolError::Unsupported(
                "POP3 cannot send mail; route through DispatchRouter SMTP submission".to_owned(),
            ))
        })
    }

    fn idle_watch(
        &self,
        _mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        Box::pin(async move {
            tokio::time::sleep(watch_timeout).await;
            Ok(IdleEvent::Timeout)
        })
    }
}
