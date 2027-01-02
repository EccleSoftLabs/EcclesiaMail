//! IMAP4rev2 (RFC 9051) wire codec, RFC 7162 `CONDSTORE`/`QRESYNC`, RFC 4978 `COMPRESS=DEFLATE`,
//! RFC 3501 §5.1.3 Modified UTF-7 mailbox codec, Gmail `X-GM-*` extensions, RFC 4314 ACL
//! delegated mailbox parser, and real async TCP + TLS (`ImplicitTls` & `STARTTLS`) adapter.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::discovery::{TlsMode, build_tls13_client_config};
use crate::{
    BoxFuture, EmailProvider, FlagChange, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    parse_rfc5322_headers_to_envelope, read_bounded_line, validate_no_control_chars,
};

/// Default TCP connect timeout for IMAP sessions.
pub const DEFAULT_IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-operation I/O timeout for IMAP commands and reads.
pub const DEFAULT_IMAP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum single IMAP response line length accepted before aborting (anti-OOM guard).
const MAX_IMAP_LINE_BYTES: usize = 256 * 1024;

/// Maximum IMAP literal payload size accepted on a single fetch (64 MiB).
const MAX_IMAP_LITERAL_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of newest headers fetched in a single initial full-mailbox sync window so
/// massive 10,000+ message inboxes show recent mail immediately instead of stalling on `1:*`.
const INITIAL_IMAP_HEADER_WINDOW: u64 = 250;

/// Number of IMAP UIDs fetched per pipelined `UID FETCH u1,u2,... BODY.PEEK[]` command over one
/// authenticated session.
const IMAP_FETCH_BATCH_SIZE: usize = 20;

/// Read buffer capacity for authenticated IMAP streams (64 KiB reduces syscall overhead on large fetches).
const IMAP_READ_BUF_CAPACITY: usize = 64 * 1024;

/// Returns `true` for IMAP hosts that require an RFC 2971 `ID` command before `SELECT`
/// (NetEase 163/126/yeah/netease servers). Other providers skip `ID` to avoid an unnecessary RTT.
fn host_requires_imap_id(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const ID_REQUIRED_DOMAINS: &[&str] = &["163.com", "126.com", "yeah.net", "netease.com"];
    ID_REQUIRED_DOMAINS.iter().any(|domain| {
        normalized == *domain
            || normalized
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Returns `true` when `SELECT` metadata proves no mailbox changes occurred since `cursor`,
/// allowing `sync_delta` to short-circuit without a `UID FETCH` round-trip.
fn should_short_circuit_delta(cursor: &SyncCursor, selected: &SelectedMailboxState) -> bool {
    let Some(sel_uv) = selected.uid_validity else {
        return false;
    };
    if cursor.uid_validity != Some(sel_uv) {
        return false;
    }
    if let Some(sel_ms) = selected.highest_mod_seq {
        return cursor.highest_mod_seq == Some(sel_ms);
    }
    cursor
        .highest_uid
        .is_some_and(|last| selected.uid_next == Some(last.saturating_add(1)))
}

/// IMAP authentication credential.
#[derive(Clone)]
#[non_exhaustive]
pub enum ImapAuth {
    /// Standard IMAP `LOGIN` username and password.
    Login {
        /// Login username.
        username: String,
        /// Password or app-specific password.
        password: Zeroizing<String>,
    },
    /// SASL `AUTHENTICATE XOAUTH2` bearer token.
    XOAuth2 {
        /// Account email address.
        email: String,
        /// OAuth2 access token.
        access_token: Zeroizing<String>,
    },
}

impl std::fmt::Debug for ImapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login { username, .. } => f
                .debug_struct("ImapAuth::Login")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::XOAuth2 { email, .. } => f
                .debug_struct("ImapAuth::XOAuth2")
                .field("email", email)
                .field("access_token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Connection configuration for [`ImapAdapter`].
#[derive(Debug, Clone)]
pub struct ImapConfig {
    /// IMAP server hostname.
    pub host: String,
    /// IMAP TCP port (typically `993` for implicit TLS or `143` for `STARTTLS`).
    pub port: u16,
    /// TLS mode.
    pub tls_mode: TlsMode,
    /// Authentication credential.
    pub auth: ImapAuth,
    /// Whether to request RFC 4978 `COMPRESS=DEFLATE` when advertised.
    pub enable_compress_deflate: bool,
}

/// Negotiated IMAP server extension capabilities parsed from a `CAPABILITY` response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapCapabilities {
    /// Server advertises `IMAP4rev2` (RFC 9051).
    pub imap4rev2: bool,
    /// Server advertises `IDLE` (RFC 2177 / RFC 9051).
    pub idle: bool,
    /// Server advertises `CONDSTORE` (RFC 7162).
    pub condstore: bool,
    /// Server advertises `QRESYNC` (RFC 7162).
    pub qresync: bool,
    /// Server advertises `COMPRESS=DEFLATE` (RFC 4978).
    pub compress_deflate: bool,
    /// Server advertises `MOVE` (RFC 6851 / RFC 9051).
    pub r#move: bool,
    /// Server advertises `ACL` (RFC 4314).
    pub acl: bool,
    /// Server advertises Gmail IMAP extensions (`X-GM-EXT-1`).
    pub gmail_ext: bool,
    /// Server advertises `SPECIAL-USE` (RFC 6154).
    pub special_use: bool,
    /// Server advertises `AUTH=PLAIN` (RFC 4616).
    pub auth_plain: bool,
    /// Server advertises `SASL-IR` initial client response (RFC 4959).
    pub sasl_ir: bool,
    /// Server advertises `LOGINDISABLED` (forbids `LOGIN`, requires SASL `AUTHENTICATE`).
    pub login_disabled: bool,
    /// Server advertises RFC 2971 `ID` client identification extension (required by NetEase 163/126).
    pub id: bool,
}

impl ImapCapabilities {
    /// Parses an IMAP `* CAPABILITY ...` or `[CAPABILITY ...]` token list.
    #[must_use]
    pub fn parse(line: &str) -> Self {
        let mut caps = Self::default();
        let cleaned = line.replace(['[', ']', '(', ')'], " ");
        for tok in cleaned.split_whitespace() {
            match tok.to_ascii_uppercase().as_str() {
                "IMAP4REV2" => {
                    caps.imap4rev2 = true;
                    caps.idle = true;
                    caps.r#move = true;
                    caps.special_use = true;
                }
                "IDLE" => caps.idle = true,
                "CONDSTORE" => caps.condstore = true,
                "QRESYNC" => {
                    caps.qresync = true;
                    caps.condstore = true;
                }
                "COMPRESS=DEFLATE" => caps.compress_deflate = true,
                "MOVE" => caps.r#move = true,
                "ACL" => caps.acl = true,
                "X-GM-EXT-1" => caps.gmail_ext = true,
                "SPECIAL-USE" => caps.special_use = true,
                "AUTH=PLAIN" => caps.auth_plain = true,
                "SASL-IR" => caps.sasl_ir = true,
                "LOGINDISABLED" => caps.login_disabled = true,
                "ID" => caps.id = true,
                _ => {}
            }
        }
        caps
    }
}

impl std::str::FromStr for ImapCapabilities {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse(s))
    }
}

/// Gmail IMAP extension attributes parsed from a `FETCH` response (`X-GM-EXT-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailImapExtensions {
    /// Unique 64-bit Gmail message ID (`X-GM-MSGID`).
    pub msg_id: u64,
    /// Unique 64-bit Gmail thread ID (`X-GM-THRID`).
    pub thread_id: u64,
    /// Gmail labels attached to this message (`X-GM-LABELS`).
    pub labels: BTreeSet<String>,
}

/// RFC 4314 IMAP ACL right flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ImapAclRight {
    /// `l` - lookup (mailbox is visible to `LIST`).
    Lookup,
    /// `r` - read (`SELECT`, `FETCH`, `SEARCH`).
    Read,
    /// `s` - keep `\Seen` per-user state.
    Seen,
    /// `w` - write flags other than `\Seen` and `\Deleted`.
    WriteFlags,
    /// `i` - insert (`APPEND`, `COPY`).
    Insert,
    /// `p` - post mail to submission address.
    Post,
    /// `k` - create child mailboxes.
    CreateMailbox,
    /// `x` - delete mailbox.
    DeleteMailbox,
    /// `t` - set/clear `\Deleted` flag.
    DeleteMessages,
    /// `e` - perform `EXPUNGE`.
    Expunge,
    /// `a` - administer ACL (`SETACL`, `DELETEACL`, `GETACL`).
    Admin,
}

/// Parsed RFC 4314 ACL grant entry for a delegated or shared mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapAclEntry {
    /// Mailbox path to which this ACL applies.
    pub mailbox: String,
    /// Principal identifier (email, username, or `"anyone"`).
    pub identifier: String,
    /// Granted RFC 4314 rights.
    pub rights: BTreeSet<ImapAclRight>,
}

/// Parsed RFC 7162 `SELECT` / `EXAMINE` mailbox metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedMailboxState {
    /// Selected mailbox name.
    pub mailbox: String,
    /// Total message count (`EXISTS`).
    pub exists: u64,
    /// Mailbox `UIDVALIDITY`.
    pub uid_validity: Option<u64>,
    /// Predicted next UID (`UIDNEXT`).
    pub uid_next: Option<u64>,
    /// Highest modification sequence (`HIGHESTMODSEQ`).
    pub highest_mod_seq: Option<u64>,
    /// UIDs reported vanished during `QRESYNC` `SELECT`.
    pub vanished_uids: Vec<u64>,
}

/// RFC 4978 raw-DEFLATE frame codec for `COMPRESS=DEFLATE` IMAP streams.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImapDeflateCodec;

impl ImapDeflateCodec {
    /// Compresses `plaintext` using raw RFC 1951 DEFLATE (no zlib header, per RFC 4978 §4).
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if compression fails.
    pub fn compress(plaintext: &[u8]) -> ProtocolResult<Vec<u8>> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(plaintext)
            .map_err(|err| ProtocolError::Transport(format!("imap deflate write: {err}")))?;
        encoder
            .finish()
            .map_err(|err| ProtocolError::Transport(format!("imap deflate finish: {err}")))
    }

    /// Decompresses raw RFC 1951 DEFLATE bytes received on an IMAP `COMPRESS=DEFLATE` stream.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Parse`] if the compressed stream is corrupted.
    pub fn decompress(compressed: &[u8]) -> ProtocolResult<Vec<u8>> {
        let mut decoder = DeflateDecoder::new(compressed);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| ProtocolError::Parse(format!("imap inflate failed: {err}")))?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// RFC 3501 §5.1.3 IMAP Modified UTF-7 Mailbox Name Codec
// ---------------------------------------------------------------------------

const MUTF7_B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Encodes a Unicode IMAP mailbox name into RFC 3501 §5.1.3 Modified UTF-7 (`&...-`).
///
/// Printable US-ASCII (`0x20..=0x7E`) except `&` passes through literally, `&` becomes `&-`,
/// and contiguous runs of non-ASCII Unicode characters are encoded as UTF-16BE in Modified
/// Base64 (using `,` instead of `/` and no `=` padding).
#[must_use]
pub fn encode_imap_mutf7(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_utf16: Vec<u16> = Vec::new();

    let flush_shift = |units: &mut Vec<u16>, dest: &mut String| {
        if units.is_empty() {
            return;
        }
        let mut raw_bytes = Vec::with_capacity(units.len() * 2);
        for u in units.drain(..) {
            raw_bytes.extend_from_slice(&u.to_be_bytes());
        }
        dest.push('&');
        let mut i = 0usize;
        while i < raw_bytes.len() {
            let b0 = raw_bytes[i];
            let b1 = raw_bytes.get(i + 1).copied();
            let b2 = raw_bytes.get(i + 2).copied();
            dest.push(MUTF7_B64_ALPHABET[(b0 >> 2) as usize] as char);
            match (b1, b2) {
                (Some(b1), Some(b2)) => {
                    dest.push(
                        MUTF7_B64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char,
                    );
                    dest.push(
                        MUTF7_B64_ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char,
                    );
                    dest.push(MUTF7_B64_ALPHABET[(b2 & 0x3F) as usize] as char);
                }
                (Some(b1), None) => {
                    dest.push(
                        MUTF7_B64_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char,
                    );
                    dest.push(MUTF7_B64_ALPHABET[((b1 & 0x0F) << 2) as usize] as char);
                }
                (None, _) => {
                    dest.push(MUTF7_B64_ALPHABET[((b0 & 0x03) << 4) as usize] as char);
                }
            }
            i += 3;
        }
        dest.push('-');
    };

    for ch in input.chars() {
        if ch == '&' {
            flush_shift(&mut pending_utf16, &mut out);
            out.push_str("&-");
        } else if (' '..='~').contains(&ch) {
            flush_shift(&mut pending_utf16, &mut out);
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            pending_utf16.extend_from_slice(ch.encode_utf16(&mut buf));
        }
    }
    flush_shift(&mut pending_utf16, &mut out);
    out
}

/// Decodes an RFC 3501 §5.1.3 Modified UTF-7 IMAP mailbox name back into UTF-8.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if a shift sequence is unterminated, contains invalid
/// Modified Base64 characters, has non-zero padding bits, or decodes to unpaired UTF-16 surrogates.
pub fn decode_imap_mutf7(input: &str) -> ProtocolResult<String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'-') {
            let _ = chars.next();
            out.push('&');
            continue;
        }

        let mut encoded = Vec::new();
        let mut closed = false;
        for next in chars.by_ref() {
            if next == '-' {
                closed = true;
                break;
            }
            let val = decode_mutf7_sextet(next).ok_or_else(|| {
                ProtocolError::Parse(format!(
                    "invalid IMAP Modified UTF-7 character `{next}` in `{input}`"
                ))
            })?;
            encoded.push(val);
        }
        if !closed || encoded.is_empty() {
            return Err(ProtocolError::Parse(format!(
                "unterminated or empty IMAP Modified UTF-7 shift sequence in `{input}`"
            )));
        }

        let mut bytes = Vec::with_capacity((encoded.len() * 6) / 8);
        let mut bit_buf: u32 = 0;
        let mut bit_count: u32 = 0;
        for sextet in encoded {
            bit_buf = (bit_buf << 6) | u32::from(sextet);
            bit_count += 6;
            while bit_count >= 8 {
                bit_count -= 8;
                bytes.push(((bit_buf >> bit_count) & 0xFF) as u8);
            }
        }
        if bit_count > 0 {
            let mask = (1u32 << bit_count) - 1;
            if (bit_buf & mask) != 0 {
                return Err(ProtocolError::Parse(format!(
                    "non-zero trailing padding bits in IMAP Modified UTF-7 `{input}`"
                )));
            }
        }
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return Err(ProtocolError::Parse(format!(
                "odd UTF-16BE byte length in IMAP Modified UTF-7 `{input}`"
            )));
        }

        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect();
        for decoded in char::decode_utf16(units) {
            let c = decoded.map_err(|err| {
                ProtocolError::Parse(format!("invalid UTF-16 surrogate in IMAP MUTF-7: {err}"))
            })?;
            out.push(c);
        }
    }

    Ok(out)
}

fn decode_mutf7_sextet(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some((ch as u8) - b'A'),
        'a'..='z' => Some((ch as u8) - b'a' + 26),
        '0'..='9' => Some((ch as u8) - b'0' + 52),
        '+' => Some(62),
        ',' => Some(63),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Strict Command Input Validators (P0-07 Anti-Injection)
// ---------------------------------------------------------------------------

/// Validates an IMAP command tag (non-empty ASCII alphanumeric, `-`, `_`, or `.`).
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` is empty or contains whitespace/control/special chars.
pub fn validate_imap_tag(tag: &str) -> ProtocolResult<()> {
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid IMAP command tag `{tag}`"
        )));
    }
    Ok(())
}

/// Validates an IMAP UID sequence-set token (digits, `,`, `:`, `*` only; zero control chars).
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `uid_set` is empty or contains unsafe characters.
pub fn validate_imap_uid_set(uid_set: &str) -> ProtocolResult<()> {
    if uid_set.is_empty()
        || uid_set.starts_with(',')
        || uid_set.ends_with(',')
        || !uid_set
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b',' | b':' | b'*'))
    {
        return Err(ProtocolError::InvalidInput(format!(
            "invalid IMAP UID sequence set `{uid_set}`"
        )));
    }
    Ok(())
}

/// Validates a single IMAP flag or keyword atom (rejects control chars, whitespace, and delimiters).
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `flag` contains injection or non-atom characters.
pub fn validate_imap_flag_atom(flag: &str) -> ProtocolResult<()> {
    if flag.is_empty() {
        return Err(ProtocolError::InvalidInput(
            "IMAP flag token must not be empty".to_owned(),
        ));
    }
    validate_no_control_chars(flag, "imap flag")?;
    let body = flag.strip_prefix('\\').unwrap_or(flag);
    if body.is_empty() {
        return Err(ProtocolError::InvalidInput(
            "IMAP system flag missing name after backslash".to_owned(),
        ));
    }
    for b in body.bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'(' | b')' | b'{' | b'}' | b'%' | b'*' | b'"' | b'\\' | b']'
            )
        {
            return Err(ProtocolError::InvalidInput(format!(
                "IMAP flag `{flag}` contains forbidden byte 0x{b:02X}"
            )));
        }
    }
    Ok(())
}

/// Escapes and quotes an IMAP string safely for wire transmission, rejecting CR, LF, NUL,
/// and all ASCII control characters.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `value` contains any ASCII control character.
pub fn quote_imap_string(value: &str) -> ProtocolResult<String> {
    validate_no_control_chars(value, "imap quoted string")?;
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

/// Formats a [`FlagSet`] as an IMAP parenthesized flag list (e.g., `(\Seen \Flagged $Forwarded)`).
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if any custom keyword contains control or non-atom chars.
pub fn format_imap_flags(flags: &FlagSet) -> ProtocolResult<String> {
    let mut parts = Vec::with_capacity(flags.standard.len() + flags.keywords.len());
    for f in &flags.standard {
        let tok = match f {
            MessageFlag::Seen => "\\Seen",
            MessageFlag::Flagged => "\\Flagged",
            MessageFlag::Answered => "\\Answered",
            MessageFlag::Draft => "\\Draft",
            MessageFlag::Deleted => "\\Deleted",
            MessageFlag::Forwarded => "$Forwarded",
            MessageFlag::Junk => "$Junk",
        };
        parts.push(tok.to_owned());
    }
    for kw in &flags.keywords {
        validate_imap_flag_atom(kw)?;
        parts.push(kw.clone());
    }
    Ok(format!("({})", parts.join(" ")))
}

/// Parses an IMAP parenthesized flag list into a [`FlagSet`].
#[must_use]
pub fn parse_imap_flags(raw: &str) -> FlagSet {
    let mut set = FlagSet::new();
    let trimmed = raw.trim().trim_start_matches('(').trim_end_matches(')');
    for tok in trimmed.split_whitespace() {
        match tok.to_ascii_lowercase().as_str() {
            "\\seen" => {
                set.standard.insert(MessageFlag::Seen);
            }
            "\\flagged" => {
                set.standard.insert(MessageFlag::Flagged);
            }
            "\\answered" => {
                set.standard.insert(MessageFlag::Answered);
            }
            "\\draft" => {
                set.standard.insert(MessageFlag::Draft);
            }
            "\\deleted" => {
                set.standard.insert(MessageFlag::Deleted);
            }
            "$forwarded" => {
                set.standard.insert(MessageFlag::Forwarded);
            }
            "$junk" | "junk" => {
                set.standard.insert(MessageFlag::Junk);
            }
            other if !other.starts_with('\\') => {
                set.keywords.insert(tok.to_owned());
            }
            _ => {}
        }
    }
    set
}

/// Selection mode for IMAP `SELECT` commands (plain, RFC 7162 `CONDSTORE`, or `QRESYNC`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImapSelectMode<'a> {
    /// Standard IMAP `SELECT`.
    Plain,
    /// RFC 7162 `SELECT <mailbox> (CONDSTORE)`.
    Condstore,
    /// RFC 7162 `SELECT <mailbox> (QRESYNC (uidvalidity modseq [known_uids]))`.
    Qresync {
        /// Last known mailbox `UIDVALIDITY`.
        uid_validity: u64,
        /// Highest known `MODSEQ`.
        highest_mod_seq: u64,
        /// Optional known UID sequence set.
        known_uids: Option<&'a str>,
    },
}

/// Flag modification mode for IMAP `UID STORE` commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImapStoreMode {
    /// Add flags (`+FLAGS.SILENT`).
    Add,
    /// Remove flags (`-FLAGS.SILENT`).
    Remove,
    /// Replace flags (`FLAGS.SILENT`).
    Replace,
}

/// Encodes an IMAP `SELECT` command with optional RFC 7162 `QRESYNC` or `CONDSTORE` parameters.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag`, `mailbox`, or `known_uids` contains invalid characters.
pub fn encode_select_command(
    tag: &str,
    mailbox: &str,
    mode: ImapSelectMode<'_>,
) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    let quoted = quote_imap_string(mailbox)?;
    match mode {
        ImapSelectMode::Qresync {
            uid_validity,
            highest_mod_seq,
            known_uids,
        } => match known_uids {
            Some(uids) => {
                validate_imap_uid_set(uids)?;
                Ok(format!(
                    "{tag} SELECT {quoted} (QRESYNC ({uid_validity} {highest_mod_seq} {uids}))\r\n"
                ))
            }
            None => Ok(format!(
                "{tag} SELECT {quoted} (QRESYNC ({uid_validity} {highest_mod_seq}))\r\n"
            )),
        },
        ImapSelectMode::Condstore => Ok(format!("{tag} SELECT {quoted} (CONDSTORE)\r\n")),
        ImapSelectMode::Plain => Ok(format!("{tag} SELECT {quoted}\r\n")),
    }
}

/// Encodes an RFC 7162 conditional `UID STORE ... (UNCHANGEDSINCE <modseq>)` command.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag`, `uid_set`, or any flag keyword is unsafe.
pub fn encode_condstore_uid_store(
    tag: &str,
    uid_set: &str,
    mode: ImapStoreMode,
    flags: &FlagSet,
    unchanged_since: Option<u64>,
) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    validate_imap_uid_set(uid_set)?;
    let op = match mode {
        ImapStoreMode::Add => "+FLAGS.SILENT",
        ImapStoreMode::Remove => "-FLAGS.SILENT",
        ImapStoreMode::Replace => "FLAGS.SILENT",
    };
    let flag_list = format_imap_flags(flags)?;
    match unchanged_since {
        Some(modseq) => Ok(format!(
            "{tag} UID STORE {uid_set} (UNCHANGEDSINCE {modseq}) {op} {flag_list}\r\n"
        )),
        None => Ok(format!("{tag} UID STORE {uid_set} {op} {flag_list}\r\n")),
    }
}

/// Encodes a Gmail-aware `UID FETCH` requesting `UID`, `FLAGS`, `MODSEQ`, `X-GM-MSGID`, `X-GM-THRID`, `X-GM-LABELS`.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` or `uid_set` is unsafe.
pub fn encode_gmail_uid_fetch(
    tag: &str,
    uid_set: &str,
    changed_since: Option<u64>,
) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    validate_imap_uid_set(uid_set)?;
    match changed_since {
        Some(modseq) => Ok(format!(
            "{tag} UID FETCH {uid_set} (UID FLAGS MODSEQ RFC822.SIZE ENVELOPE X-GM-MSGID X-GM-THRID X-GM-LABELS) (CHANGEDSINCE {modseq} VANISHED)\r\n"
        )),
        None => Ok(format!(
            "{tag} UID FETCH {uid_set} (UID FLAGS MODSEQ RFC822.SIZE ENVELOPE X-GM-MSGID X-GM-THRID X-GM-LABELS)\r\n"
        )),
    }
}

/// Encodes an IMAP `UID SEARCH TEXT <query>` command rejecting control characters.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` or `query` contains forbidden characters.
pub fn encode_uid_search_text(tag: &str, query: &str) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    let quoted = quote_imap_string(query)?;
    Ok(format!("{tag} UID SEARCH TEXT {quoted}\r\n"))
}

/// Encodes an RFC 4978 `COMPRESS DEFLATE` command.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` is invalid.
pub fn encode_compress_deflate(tag: &str) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    Ok(format!("{tag} COMPRESS DEFLATE\r\n"))
}

/// Encodes an RFC 2177 / RFC 9051 `IDLE` command.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` is invalid.
pub fn encode_idle(tag: &str) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    Ok(format!("{tag} IDLE\r\n"))
}

/// Encodes an RFC 4314 `GETACL` command for inspecting delegated/shared mailbox permissions.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag` or `mailbox` contains unsafe characters.
pub fn encode_getacl(tag: &str, mailbox: &str) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    Ok(format!("{tag} GETACL {}\r\n", quote_imap_string(mailbox)?))
}

/// Encodes a Base64 RFC 4616 `PLAIN` SASL payload (`\0username\0password`), rejecting CR, LF,
/// and NUL injection while supporting arbitrary UTF-8 usernames and passwords cleanly.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `username` or `password` contains control chars or is empty.
pub fn encode_plain_sasl_payload(
    username: &str,
    password: &str,
) -> ProtocolResult<Zeroizing<String>> {
    validate_no_control_chars(username, "imap plain username")?;
    validate_no_control_chars(password, "imap plain password")?;
    if username.is_empty() || password.is_empty() {
        return Err(ProtocolError::InvalidInput(
            "imap username and password must not be empty".to_owned(),
        ));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(2 + username.len() + password.len()));
    raw.push(0);
    raw.extend_from_slice(username.as_bytes());
    raw.push(0);
    raw.extend_from_slice(password.as_bytes());
    Ok(Zeroizing::new(STANDARD.encode(&raw)))
}

/// Encodes a single-shot IMAP `AUTHENTICATE PLAIN <initial-response>` command (RFC 4616 + RFC 4959 `SASL-IR`).
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag`, `username`, or `password` contains unsafe chars.
pub fn encode_plain_authenticate(
    tag: &str,
    username: &str,
    password: &str,
) -> ProtocolResult<Zeroizing<String>> {
    validate_imap_tag(tag)?;
    let b64 = encode_plain_sasl_payload(username, password)?;
    Ok(Zeroizing::new(format!(
        "{tag} AUTHENTICATE PLAIN {}\r\n",
        b64.as_str()
    )))
}

/// Encodes an IMAP `AUTHENTICATE XOAUTH2` command, rejecting CR, LF, NUL, and SOH (`0x01`) injection.
///
/// # Errors
/// Returns [`ProtocolError::InvalidInput`] if `tag`, `email`, or `access_token` contains control chars.
pub fn encode_xoauth2_authenticate(
    tag: &str,
    email: &str,
    access_token: &str,
) -> ProtocolResult<String> {
    validate_imap_tag(tag)?;
    validate_no_control_chars(email, "xoauth2 email")?;
    validate_no_control_chars(access_token, "xoauth2 access_token")?;
    if email.is_empty() || access_token.is_empty() {
        return Err(ProtocolError::InvalidInput(
            "xoauth2 email and access_token must not be empty".to_owned(),
        ));
    }
    let sasl = Zeroizing::new(format!(
        "user={email}\x01auth=Bearer {access_token}\x01\x01"
    ));
    Ok(format!(
        "{tag} AUTHENTICATE XOAUTH2 {}\r\n",
        STANDARD.encode(sasl.as_bytes())
    ))
}

/// Expands an IMAP UID sequence-set string (e.g., `"1,3:5,10"`) into sorted unique `u64` UIDs.
///
/// Caps single range expansion at `100_000` entries to defend against adversarial server responses.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] on malformed numbers or unbounded ranges.
pub fn parse_uid_set(spec: &str) -> ProtocolResult<Vec<u64>> {
    const MAX_EXPANSION: u64 = 100_000;
    let mut out = BTreeSet::new();
    for segment in spec.trim().split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = seg.split_once(':') {
            let start = start_s.parse::<u64>().map_err(|err| {
                ProtocolError::Parse(format!("invalid UID range start `{start_s}`: {err}"))
            })?;
            let end = end_s.parse::<u64>().map_err(|err| {
                ProtocolError::Parse(format!("invalid UID range end `{end_s}`: {err}"))
            })?;
            let (lo, hi) = if start <= end {
                (start, end)
            } else {
                (end, start)
            };
            if hi.saturating_sub(lo) > MAX_EXPANSION {
                return Err(ProtocolError::Parse(format!(
                    "UID range {lo}:{hi} exceeds safety limit"
                )));
            }
            for uid in lo..=hi {
                out.insert(uid);
            }
        } else {
            let uid = seg
                .parse::<u64>()
                .map_err(|err| ProtocolError::Parse(format!("invalid UID `{seg}`: {err}")))?;
            out.insert(uid);
        }
    }
    Ok(out.into_iter().collect())
}

/// Parses an RFC 7162 `* VANISHED [ (EARLIER) ] <uid-set>` untagged response.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the line is not a valid `VANISHED` response.
pub fn parse_vanished_response(line: &str) -> ProtocolResult<(bool, Vec<u64>)> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("* VANISHED")
        .or_else(|| trimmed.strip_prefix("* vanished"))
        .ok_or_else(|| ProtocolError::Parse(format!("not a VANISHED line: {trimmed}")))?
        .trim();
    let (earlier, uid_spec) = if let Some(after) = rest.strip_prefix("(EARLIER)") {
        (true, after.trim())
    } else if let Some(after) = rest.strip_prefix("(earlier)") {
        (true, after.trim())
    } else {
        (false, rest)
    };
    let uids = parse_uid_set(uid_spec)?;
    Ok((earlier, uids))
}

/// Extracts `[MODIFIED <uid-set>]` UIDs from a tagged RFC 7162 CONDSTORE response line.
///
/// Example: `A005 OK [MODIFIED 7,9:10] Conditional STORE failed` -> `Some(vec![7, 9, 10])`.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if `[MODIFIED ...]` is present but malformed.
pub fn parse_condstore_modified(line: &str) -> ProtocolResult<Option<Vec<u64>>> {
    let upper = line.to_ascii_uppercase();
    let Some(start) = upper.find("[MODIFIED ") else {
        return Ok(None);
    };
    let after = &line[start + "[MODIFIED ".len()..];
    let Some(end) = after.find(']') else {
        return Err(ProtocolError::Parse(format!(
            "unclosed [MODIFIED ...] response code: {line}"
        )));
    };
    let uids = parse_uid_set(&after[..end])?;
    Ok(Some(uids))
}

/// Extracts numeric response-code brackets like `[UIDVALIDITY 12345]`, `[UIDNEXT 67]`, `[HIGHESTMODSEQ 99]`.
#[must_use]
pub fn parse_bracket_u64(line: &str, key: &str) -> Option<u64> {
    let needle = format!("[{} ", key.to_ascii_uppercase());
    let upper = line.to_ascii_uppercase();
    let start = upper.find(&needle)?;
    let rest = &line[start + needle.len()..];
    let end = rest.find(']')?;
    rest[..end].trim().parse::<u64>().ok()
}

/// Extracts `(uidvalidity, uid)` from an IMAP `[APPENDUID <uidvalidity> <uid>]` response code.
#[must_use]
pub fn parse_appenduid(line: &str) -> Option<(u64, u64)> {
    let upper = line.to_ascii_uppercase();
    let start = upper.find("[APPENDUID ")?;
    let rest = &line[start + "[APPENDUID ".len()..];
    let end = rest.find(']')?;
    let mut parts = rest[..end].split_whitespace();
    let uid_val = parts.next()?.parse::<u64>().ok()?;
    let uid = parts.next()?.parse::<u64>().ok()?;
    Some((uid_val, uid))
}

/// Parses Gmail `X-GM-MSGID`, `X-GM-THRID`, and `X-GM-LABELS` fields from a `FETCH` response line.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if required Gmail tokens are absent or malformed.
pub fn parse_gmail_fetch_extensions(line: &str) -> ProtocolResult<GmailImapExtensions> {
    let msg_id = extract_numeric_field(line, "X-GM-MSGID").ok_or_else(|| {
        ProtocolError::Parse(format!("missing X-GM-MSGID in FETCH response: {line}"))
    })?;
    let thread_id = extract_numeric_field(line, "X-GM-THRID").ok_or_else(|| {
        ProtocolError::Parse(format!("missing X-GM-THRID in FETCH response: {line}"))
    })?;
    let labels = extract_gmail_labels(line);
    Ok(GmailImapExtensions {
        msg_id,
        thread_id,
        labels,
    })
}

fn extract_numeric_field(line: &str, field: &str) -> Option<u64> {
    let upper = line.to_ascii_uppercase();
    let needle = format!("{} ", field.to_ascii_uppercase());
    let start = upper.find(&needle)?;
    let rest = line[start + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn extract_parenthesized_field<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let upper = line.to_ascii_uppercase();
    let needle = format!("{} (", field.to_ascii_uppercase());
    let start = upper.find(&needle)?;
    let rest = &line[start + needle.len()..];
    let mut depth = 1u32;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '(' if !in_quotes => depth += 1,
            ')' if !in_quotes => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_gmail_labels(line: &str) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    let upper = line.to_ascii_uppercase();
    let Some(start) = upper.find("X-GM-LABELS (") else {
        return labels;
    };
    let rest = &line[start + "X-GM-LABELS (".len()..];
    let mut chars = rest.chars().peekable();
    let mut current = String::new();
    let mut in_quotes = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                if !in_quotes && !current.is_empty() {
                    labels.insert(std::mem::take(&mut current));
                }
            }
            '\\' if in_quotes => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            ')' if !in_quotes => {
                if !current.is_empty() {
                    labels.insert(std::mem::take(&mut current));
                }
                break;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    labels.insert(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    labels
}

/// Parses an RFC 4314 `* ACL <mailbox> <id1> <rights1> [<id2> <rights2> ...]` response.
///
/// # Errors
/// Returns [`ProtocolError::Parse`] if the response is malformed or has an unpaired identifier.
pub fn parse_acl_response(line: &str) -> ProtocolResult<Vec<ImapAclEntry>> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("* ACL ")
        .or_else(|| trimmed.strip_prefix("* acl "))
        .ok_or_else(|| ProtocolError::Parse(format!("not an IMAP ACL response: {trimmed}")))?;

    let tokens = tokenize_imap_atoms(rest);
    if tokens.is_empty() {
        return Err(ProtocolError::Parse(
            "IMAP ACL response missing mailbox name".to_owned(),
        ));
    }
    let mailbox = tokens[0].clone();
    let pairs = &tokens[1..];
    if !pairs.len().is_multiple_of(2) {
        return Err(ProtocolError::Parse(format!(
            "IMAP ACL response has unpaired identifier/rights tokens: {trimmed}"
        )));
    }

    let mut entries = Vec::with_capacity(pairs.len() / 2);
    for chunk in pairs.as_chunks::<2>().0 {
        let identifier = chunk[0].clone();
        let rights = parse_acl_rights(&chunk[1]);
        entries.push(ImapAclEntry {
            mailbox: mailbox.clone(),
            identifier,
            rights,
        });
    }
    Ok(entries)
}

fn parse_acl_rights(raw: &str) -> BTreeSet<ImapAclRight> {
    let mut rights = BTreeSet::new();
    for ch in raw.chars() {
        let r = match ch {
            'l' => ImapAclRight::Lookup,
            'r' => ImapAclRight::Read,
            's' => ImapAclRight::Seen,
            'w' => ImapAclRight::WriteFlags,
            'i' => ImapAclRight::Insert,
            'p' => ImapAclRight::Post,
            'k' | 'c' => ImapAclRight::CreateMailbox,
            'x' | 'd' => ImapAclRight::DeleteMailbox,
            't' => ImapAclRight::DeleteMessages,
            'e' => ImapAclRight::Expunge,
            'a' => ImapAclRight::Admin,
            _ => continue,
        };
        rights.insert(r);
    }
    rights
}

fn tokenize_imap_atoms(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                if !in_quotes {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            '\\' if in_quotes => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Maps IMAP RFC 6154 `SPECIAL-USE` attributes or well-known mailbox names to [`MailboxRole`].
#[must_use]
pub fn classify_imap_mailbox_role(name: &str, attrs: &str) -> MailboxRole {
    let upper_attrs = attrs.to_ascii_uppercase();
    if upper_attrs.contains("\\SENT") {
        return MailboxRole::Sent;
    }
    if upper_attrs.contains("\\DRAFTS") {
        return MailboxRole::Drafts;
    }
    if upper_attrs.contains("\\ARCHIVE") {
        return MailboxRole::Archive;
    }
    if upper_attrs.contains("\\TRASH") {
        return MailboxRole::Trash;
    }
    if upper_attrs.contains("\\JUNK") {
        return MailboxRole::Spam;
    }
    if upper_attrs.contains("\\FLAGGED") {
        return MailboxRole::Flagged;
    }
    if upper_attrs.contains("\\ALL") {
        return MailboxRole::AllMail;
    }
    match name.to_ascii_lowercase().as_str() {
        "inbox" => MailboxRole::Inbox,
        "sent" | "sent items" | "sent mail" => MailboxRole::Sent,
        "drafts" => MailboxRole::Drafts,
        "archive" | "all mail" => MailboxRole::Archive,
        "trash" | "deleted items" | "bin" => MailboxRole::Trash,
        "spam" | "junk" | "junk email" => MailboxRole::Spam,
        _ => MailboxRole::Custom,
    }
}

/// Parses an untagged `* LIST (<attrs>) <delim> <mailbox>` response (with optional literal name).
#[must_use]
pub fn parse_imap_list_line(line: &str, literal_name: Option<&[u8]>) -> Option<Mailbox> {
    let trimmed = line.trim();
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("* LIST ") && !upper.starts_with("* LSUB ") {
        return None;
    }
    let after_cmd = &trimmed[7..].trim_start();
    if !after_cmd.starts_with('(') {
        return None;
    }
    let close_paren = after_cmd.find(')')?;
    let attrs = &after_cmd[1..close_paren];
    let rest = after_cmd[close_paren + 1..].trim_start();

    let (delimiter, after_delim) = if let Some(rem) = rest
        .strip_prefix("NIL")
        .or_else(|| rest.strip_prefix("nil"))
    {
        (None, rem.trim_start())
    } else {
        let rem = rest.strip_prefix('"')?;
        let mut chars = rem.chars();
        let first = chars.next()?;
        let delim = if first == '\\' { chars.next()? } else { first };
        let close_q = rem.find('"').map_or(rem.len(), |idx| idx + 1);
        let after = if first == '\\' {
            rem.get(2..)
                .and_then(|s| s.find('"').map(|i| &s[i + 1..]))
                .unwrap_or("")
        } else {
            &rem[close_q..]
        };
        (Some(delim), after.trim_start())
    };

    let raw_name = if let Some(lit) = literal_name {
        String::from_utf8_lossy(lit).into_owned()
    } else {
        let trimmed_name = after_delim.trim();
        if trimmed_name.starts_with('"') && trimmed_name.ends_with('"') && trimmed_name.len() >= 2 {
            unescape_imap_quoted(&trimmed_name[1..trimmed_name.len() - 1])
        } else {
            trimmed_name.to_owned()
        }
    };

    if raw_name.is_empty() {
        return None;
    }

    let decoded_name = decode_imap_mutf7(&raw_name).unwrap_or_else(|_| raw_name.clone());
    let selectable = !attrs.to_ascii_uppercase().contains("\\NOSELECT");
    let role = classify_imap_mailbox_role(&decoded_name, attrs);

    Some(Mailbox {
        id: decoded_name.clone(),
        name: decoded_name,
        delimiter,
        role,
        uid_validity: None,
        uid_next: None,
        highest_mod_seq: None,
        total_messages: 0,
        unread_messages: 0,
        selectable,
        delegated_owner: None,
    })
}

fn unescape_imap_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Live Async Wire Session (Implicit TLS & Explicit STARTTLS)
// ---------------------------------------------------------------------------

struct ImapResponseItem {
    line: String,
    literals: Vec<Vec<u8>>,
}

struct ImapCommandResponse {
    untagged: Vec<ImapResponseItem>,
    tagged_line: String,
}

struct ImapWireSession<R, W> {
    reader: BufReader<R>,
    writer: W,
    io_timeout: Duration,
    tag_seq: u32,
    caps: ImapCapabilities,
}

impl<R, W> ImapWireSession<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    fn next_tag(&mut self) -> String {
        self.tag_seq = self.tag_seq.saturating_add(1);
        format!("E{:04}", self.tag_seq)
    }

    async fn write_all_timeout(&mut self, bytes: &[u8], context: &str) -> ProtocolResult<()> {
        timeout(self.io_timeout, self.writer.write_all(bytes))
            .await
            .map_err(|_| {
                ProtocolError::Transport(format!(
                    "{context}: timed out after {:?}",
                    self.io_timeout
                ))
            })?
            .map_err(|err| ProtocolError::Transport(format!("{context}: {err}")))?;
        timeout(self.io_timeout, self.writer.flush())
            .await
            .map_err(|_| {
                ProtocolError::Transport(format!(
                    "{context} flush: timed out after {:?}",
                    self.io_timeout
                ))
            })?
            .map_err(|err| ProtocolError::Transport(format!("{context} flush: {err}")))
    }

    async fn read_line_opt(&mut self, context: &str) -> ProtocolResult<Option<String>> {
        read_bounded_line(
            &mut self.reader,
            MAX_IMAP_LINE_BYTES,
            self.io_timeout,
            context,
        )
        .await
    }

    async fn read_exact_timeout(&mut self, len: usize, context: &str) -> ProtocolResult<Vec<u8>> {
        if len > MAX_IMAP_LITERAL_BYTES {
            return Err(ProtocolError::Parse(format!(
                "{context}: literal size {len} exceeds {MAX_IMAP_LITERAL_BYTES}-byte limit"
            )));
        }
        let mut buf = vec![0u8; len];
        timeout(self.io_timeout, self.reader.read_exact(&mut buf))
            .await
            .map_err(|_| {
                ProtocolError::Transport(format!(
                    "{context}: timed out after {:?}",
                    self.io_timeout
                ))
            })?
            .map_err(|err| ProtocolError::Transport(format!("{context}: {err}")))?;
        Ok(buf)
    }

    async fn read_response(&mut self, tag: &str) -> ProtocolResult<ImapCommandResponse> {
        let tag_prefix = format!("{tag} ");
        let mut untagged = Vec::new();

        loop {
            let Some(mut line) = self.read_line_opt("imap response read").await? else {
                return Err(ProtocolError::Transport(
                    "imap connection closed unexpectedly".to_owned(),
                ));
            };

            if line.starts_with(&tag_prefix) {
                return Ok(ImapCommandResponse {
                    untagged,
                    tagged_line: line,
                });
            }

            let mut literals = Vec::new();
            while let Some(lit_len) = trailing_imap_literal_len(&line) {
                let lit_bytes = self
                    .read_exact_timeout(lit_len, "imap literal read")
                    .await?;
                literals.push(lit_bytes);
                let Some(cont) = self.read_line_opt("imap post-literal line").await? else {
                    return Err(ProtocolError::Transport(
                        "imap connection closed after literal".to_owned(),
                    ));
                };
                line.push_str(&cont);
            }

            untagged.push(ImapResponseItem { line, literals });
        }
    }

    async fn run_command(&mut self, cmd_body: &str) -> ProtocolResult<ImapCommandResponse> {
        let tag = self.next_tag();
        let wire = format!("{tag} {cmd_body}\r\n");
        self.write_all_timeout(wire.as_bytes(), "imap command write")
            .await?;
        let resp = self.read_response(&tag).await?;
        check_imap_tagged_ok(&tag, &resp.tagged_line)?;
        Ok(resp)
    }

    async fn run_raw_tagged_command(
        &mut self,
        tag: &str,
        wire_cmd: &str,
    ) -> ProtocolResult<ImapCommandResponse> {
        self.write_all_timeout(wire_cmd.as_bytes(), "imap tagged write")
            .await?;
        let resp = self.read_response(tag).await?;
        check_imap_tagged_ok(tag, &resp.tagged_line)?;
        Ok(resp)
    }

    async fn select_mailbox(
        &mut self,
        mailbox: &str,
        mode: ImapSelectMode<'_>,
    ) -> ProtocolResult<SelectedMailboxState> {
        let wire_name = self.encode_mailbox_for_wire(mailbox)?;
        let tag = self.next_tag();
        let cmd = encode_select_command(&tag, &wire_name, mode)?;
        let resp = self.run_raw_tagged_command(&tag, &cmd).await?;

        let mut state = SelectedMailboxState {
            mailbox: mailbox.to_owned(),
            ..Default::default()
        };

        for item in &resp.untagged {
            let trimmed = item.line.trim();
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("* ") && upper.ends_with(" EXISTS") {
                let num_part = trimmed[2..trimmed.len() - " EXISTS".len()].trim();
                if let Ok(n) = num_part.parse::<u64>() {
                    state.exists = n;
                }
            }
            if let Some(uv) = parse_bracket_u64(trimmed, "UIDVALIDITY") {
                state.uid_validity = Some(uv);
            }
            if let Some(un) = parse_bracket_u64(trimmed, "UIDNEXT") {
                state.uid_next = Some(un);
            }
            if let Some(ms) = parse_bracket_u64(trimmed, "HIGHESTMODSEQ") {
                state.highest_mod_seq = Some(ms);
            }
            if upper.starts_with("* VANISHED")
                && let Ok((_, uids)) = parse_vanished_response(trimmed)
            {
                state.vanished_uids.extend(uids);
            }
        }
        if let Some(uv) = parse_bracket_u64(&resp.tagged_line, "UIDVALIDITY") {
            state.uid_validity = Some(uv);
        }
        if let Some(un) = parse_bracket_u64(&resp.tagged_line, "UIDNEXT") {
            state.uid_next = Some(un);
        }
        if let Some(ms) = parse_bracket_u64(&resp.tagged_line, "HIGHESTMODSEQ") {
            state.highest_mod_seq = Some(ms);
        }

        Ok(state)
    }

    fn encode_mailbox_for_wire(&self, mailbox: &str) -> ProtocolResult<String> {
        validate_no_control_chars(mailbox, "imap mailbox")?;
        if mailbox.is_empty() {
            return Err(ProtocolError::InvalidInput(
                "imap mailbox name must not be empty".to_owned(),
            ));
        }
        if self.caps.imap4rev2 {
            Ok(mailbox.to_owned())
        } else {
            Ok(encode_imap_mutf7(mailbox))
        }
    }

    async fn read_continuation_or_tagged(
        &mut self,
        tag: &str,
        context: &str,
    ) -> ProtocolResult<Result<Vec<ImapResponseItem>, ImapCommandResponse>> {
        let tag_prefix = format!("{tag} ");
        let mut untagged = Vec::new();
        loop {
            let Some(line) = self.read_line_opt(context).await? else {
                return Err(ProtocolError::Transport(format!(
                    "imap connection closed during {context}"
                )));
            };
            if line.starts_with('+') {
                return Ok(Ok(untagged));
            }
            if line.starts_with(&tag_prefix) {
                return Ok(Err(ImapCommandResponse {
                    untagged,
                    tagged_line: line,
                }));
            }
            untagged.push(ImapResponseItem {
                line,
                literals: Vec::new(),
            });
        }
    }

    async fn authenticate_plain_mode(
        &mut self,
        username: &str,
        password: &str,
        use_sasl_ir: bool,
    ) -> ProtocolResult<(String, ImapCommandResponse)> {
        let auth_tag = self.next_tag();
        if use_sasl_ir {
            let auth_cmd = encode_plain_authenticate(&auth_tag, username, password)?;
            self.write_all_timeout(auth_cmd.as_bytes(), "imap AUTHENTICATE PLAIN write")
                .await?;
            let resp = self.read_response(&auth_tag).await?;
            return Ok((auth_tag, resp));
        }

        let b64 = encode_plain_sasl_payload(username, password)?;
        let start_cmd = format!("{auth_tag} AUTHENTICATE PLAIN\r\n");
        self.write_all_timeout(start_cmd.as_bytes(), "imap AUTHENTICATE PLAIN start")
            .await?;

        match self
            .read_continuation_or_tagged(&auth_tag, "AUTHENTICATE PLAIN continuation")
            .await?
        {
            Ok(mut untagged) => {
                let payload_line = Zeroizing::new(format!("{}\r\n", b64.as_str()));
                self.write_all_timeout(payload_line.as_bytes(), "imap AUTHENTICATE PLAIN payload")
                    .await?;
                let mut resp = self.read_response(&auth_tag).await?;
                if !untagged.is_empty() {
                    untagged.extend(resp.untagged);
                    resp.untagged = untagged;
                }
                Ok((auth_tag, resp))
            }
            Err(early_resp) => Ok((auth_tag, early_resp)),
        }
    }

    async fn login_command(
        &mut self,
        username: &str,
        password: &str,
    ) -> ProtocolResult<(String, ImapCommandResponse)> {
        validate_no_control_chars(username, "imap login username")?;
        validate_no_control_chars(password, "imap login password")?;
        if username.is_empty() || password.is_empty() {
            return Err(ProtocolError::InvalidInput(
                "imap username and password must not be empty".to_owned(),
            ));
        }

        let tag = self.next_tag();
        if username.is_ascii() && password.is_ascii() {
            let login_cmd = Zeroizing::new(format!(
                "{tag} LOGIN {} {}\r\n",
                quote_imap_string(username)?,
                quote_imap_string(password)?
            ));
            self.write_all_timeout(login_cmd.as_bytes(), "imap login write")
                .await?;
            let resp = self.read_response(&tag).await?;
            return Ok((tag, resp));
        }

        // RFC 3501 synchronizing literals support arbitrary UTF-8 usernames/passwords safely.
        let mut untagged = Vec::new();
        if username.is_ascii() {
            let start = format!(
                "{tag} LOGIN {} {{{}}}\r\n",
                quote_imap_string(username)?,
                password.len()
            );
            self.write_all_timeout(start.as_bytes(), "imap literal login start")
                .await?;
            match self
                .read_continuation_or_tagged(&tag, "LOGIN password literal continuation")
                .await?
            {
                Ok(pre) => untagged.extend(pre),
                Err(early_resp) => return Ok((tag, early_resp)),
            }
        } else {
            let start = format!("{tag} LOGIN {{{}}}\r\n", username.len());
            self.write_all_timeout(start.as_bytes(), "imap literal login user start")
                .await?;
            match self
                .read_continuation_or_tagged(&tag, "LOGIN username literal continuation")
                .await?
            {
                Ok(pre) => untagged.extend(pre),
                Err(early_resp) => return Ok((tag, early_resp)),
            }
            let mid = format!("{username} {{{}}}\r\n", password.len());
            self.write_all_timeout(mid.as_bytes(), "imap literal login password start")
                .await?;
            match self
                .read_continuation_or_tagged(&tag, "LOGIN password literal continuation")
                .await?
            {
                Ok(pre) => untagged.extend(pre),
                Err(mut early_resp) => {
                    if !untagged.is_empty() {
                        untagged.extend(early_resp.untagged);
                        early_resp.untagged = untagged;
                    }
                    return Ok((tag, early_resp));
                }
            }
        }

        let pw_wire = Zeroizing::new(format!("{password}\r\n"));
        self.write_all_timeout(pw_wire.as_bytes(), "imap literal login password payload")
            .await?;
        let mut resp = self.read_response(&tag).await?;
        if !untagged.is_empty() {
            untagged.extend(resp.untagged);
            resp.untagged = untagged;
        }
        Ok((tag, resp))
    }

    async fn authenticate_password(
        &mut self,
        username: &str,
        password: &str,
    ) -> ProtocolResult<(String, ImapCommandResponse)> {
        let prefer_plain = self.caps.login_disabled
            || (self.caps.auth_plain && self.caps.sasl_ir)
            || (self.caps.auth_plain && !password.is_ascii());
        if prefer_plain {
            let (mut best_tag, mut best_resp) = self
                .authenticate_plain_mode(username, password, self.caps.sasl_ir)
                .await?;
            if is_imap_tagged_ok(&best_tag, &best_resp.tagged_line)
                || is_imap_rate_limit_line(&best_resp.tagged_line)
            {
                return Ok((best_tag, best_resp));
            }
            // Fallback 1: If SASL-IR AUTHENTICATE PLAIN was rejected, try 2-step AUTHENTICATE PLAIN.
            if self.caps.sasl_ir
                && let Ok((fb_tag, fb_resp)) = self
                    .authenticate_plain_mode(username, password, false)
                    .await
            {
                if is_imap_tagged_ok(&fb_tag, &fb_resp.tagged_line)
                    || is_imap_rate_limit_line(&fb_resp.tagged_line)
                {
                    return Ok((fb_tag, fb_resp));
                }
                if is_imap_tagged_bad(&best_tag, &best_resp.tagged_line) {
                    best_tag = fb_tag;
                    best_resp = fb_resp;
                }
            }
            // Fallback 2: If AUTHENTICATE PLAIN failed and LOGIN is allowed, try classic LOGIN.
            if !self.caps.login_disabled
                && let Ok((fb_tag, fb_resp)) = self.login_command(username, password).await
            {
                if is_imap_tagged_ok(&fb_tag, &fb_resp.tagged_line)
                    || is_imap_rate_limit_line(&fb_resp.tagged_line)
                {
                    return Ok((fb_tag, fb_resp));
                }
                if is_imap_tagged_bad(&best_tag, &best_resp.tagged_line) {
                    best_tag = fb_tag;
                    best_resp = fb_resp;
                }
            }
            Ok((best_tag, best_resp))
        } else {
            let (mut best_tag, mut best_resp) = self.login_command(username, password).await?;
            if is_imap_tagged_ok(&best_tag, &best_resp.tagged_line)
                || is_imap_rate_limit_line(&best_resp.tagged_line)
            {
                return Ok((best_tag, best_resp));
            }
            if self.caps.auth_plain
                && let Ok((fb_tag, fb_resp)) = self
                    .authenticate_plain_mode(username, password, self.caps.sasl_ir)
                    .await
            {
                if is_imap_tagged_ok(&fb_tag, &fb_resp.tagged_line)
                    || is_imap_rate_limit_line(&fb_resp.tagged_line)
                {
                    return Ok((fb_tag, fb_resp));
                }
                if is_imap_tagged_bad(&best_tag, &best_resp.tagged_line) {
                    best_tag = fb_tag;
                    best_resp = fb_resp;
                }
            }
            Ok((best_tag, best_resp))
        }
    }

    async fn logout(mut self) {
        let tag = self.next_tag();
        let _ = self
            .write_all_timeout(format!("{tag} LOGOUT\r\n").as_bytes(), "imap logout")
            .await;
    }
}

fn trailing_imap_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let without_close = trimmed.strip_suffix('}')?;
    let open = without_close.rfind('{')?;
    let digits = &without_close[open + 1..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

fn is_imap_tagged_ok(tag: &str, tagged_line: &str) -> bool {
    tagged_line
        .strip_prefix(tag)
        .map(str::trim_start)
        .is_some_and(|rest| rest.to_ascii_uppercase().starts_with("OK"))
}

fn is_imap_tagged_bad(tag: &str, tagged_line: &str) -> bool {
    tagged_line
        .strip_prefix(tag)
        .map(str::trim_start)
        .is_some_and(|rest| rest.to_ascii_uppercase().starts_with("BAD"))
}

/// Returns `true` when an IMAP server reply indicates temporary login/connection rate limiting
/// (e.g., Yahoo's `E0002 NO [LIMIT] AUTHENTICATE Rate limit hit.`), so EcclesiaMail immediately
/// stops auth retries and backs off cleanly instead of hammering the server.
fn is_imap_rate_limit_line(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("[LIMIT]")
        || upper.contains("RATE LIMIT")
        || upper.contains("TOO MANY")
        || upper.contains("MAX CONNECTIONS")
        || upper.contains("TRY AGAIN LATER")
        || upper.contains("TEMPORARILY UNAVAILABLE")
}

/// Classifies an untagged line received while inside IMAP `IDLE`:
/// - `Some(Ok(event))` for real mailbox mutations (`EXISTS`, `EXPUNGE`, `VANISHED`, `FETCH`)
/// - `Some(Err(err))` when the server disconnects (`* BYE`)
/// - `None` for benign keepalive/informational lines (`* OK Still here`, `* CAPABILITY`, `* RECENT`)
///   so keepalives never trigger redundant syncs or reconnect storms.
fn classify_idle_untagged_line(mailbox_id: &str, line: &str) -> Option<ProtocolResult<IdleEvent>> {
    let trimmed = line.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("* BYE") {
        return Some(Err(ProtocolError::Transport(format!(
            "imap server closed IDLE with BYE: {trimmed}"
        ))));
    }
    if upper.starts_with("* OK")
        || upper.starts_with("* CAPABILITY")
        || upper.starts_with("* NOOP")
        || (upper.starts_with("* ") && upper.ends_with(" RECENT"))
    {
        return None;
    }
    if upper.starts_with("* ") && upper.ends_with(" EXISTS") {
        let count = trimmed[2..trimmed.len() - " EXISTS".len()]
            .trim()
            .parse::<u64>()
            .ok();
        return Some(Ok(IdleEvent::MailboxUpdated {
            mailbox_id: mailbox_id.to_owned(),
            exists_count: count,
            uid_next: None,
        }));
    }
    if upper.starts_with("* ") && upper.ends_with(" EXPUNGE") {
        let seq = trimmed[2..trimmed.len() - " EXPUNGE".len()]
            .trim()
            .to_owned();
        return Some(Ok(IdleEvent::Expunged {
            mailbox_id: mailbox_id.to_owned(),
            ids: vec![seq],
        }));
    }
    if upper.starts_with("* VANISHED")
        && let Ok((_, uids)) = parse_vanished_response(trimmed)
    {
        return Some(Ok(IdleEvent::Expunged {
            mailbox_id: mailbox_id.to_owned(),
            ids: uids.into_iter().map(|u| u.to_string()).collect(),
        }));
    }
    if upper.starts_with("* ") && upper.contains(" FETCH ") {
        return Some(Ok(IdleEvent::MailboxUpdated {
            mailbox_id: mailbox_id.to_owned(),
            exists_count: None,
            uid_next: None,
        }));
    }
    None
}

fn check_imap_tagged_ok(tag: &str, tagged_line: &str) -> ProtocolResult<()> {
    let rest = tagged_line
        .strip_prefix(tag)
        .map(str::trim_start)
        .unwrap_or(tagged_line);
    let upper = rest.to_ascii_uppercase();
    if upper.starts_with("OK") {
        Ok(())
    } else if upper.starts_with("NO") || upper.starts_with("BAD") {
        Err(ProtocolError::Transport(format!(
            "imap command rejected: {}",
            tagged_line.trim()
        )))
    } else {
        Err(ProtocolError::Parse(format!(
            "unexpected imap tagged response: {}",
            tagged_line.trim()
        )))
    }
}

type TlsImapWireSession = ImapWireSession<
    tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
>;

/// Persistent authenticated IMAP session that reuses a single TCP + TLS connection across
/// `LIST`, multiple mailbox delta syncs, and batched `UID FETCH` message downloads.
pub struct ImapSyncSession {
    wire: TlsImapWireSession,
    selected_mailbox: Option<String>,
}

impl std::fmt::Debug for ImapSyncSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapSyncSession")
            .field("caps", &self.wire.caps)
            .field("selected_mailbox", &self.selected_mailbox)
            .finish_non_exhaustive()
    }
}

impl ImapSyncSession {
    /// Returns the negotiated [`ImapCapabilities`] for this live session.
    #[must_use]
    pub fn capabilities(&self) -> &ImapCapabilities {
        &self.wire.caps
    }

    /// Lists all accessible mailboxes on this authenticated session.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] or [`ProtocolError::Parse`] if `LIST` fails.
    pub async fn list_mailboxes(&mut self) -> ProtocolResult<Vec<Mailbox>> {
        let resp = self.wire.run_command("LIST \"\" \"*\"").await?;
        let mut mailboxes = Vec::new();
        for item in &resp.untagged {
            if let Some(mb) =
                parse_imap_list_line(&item.line, item.literals.first().map(Vec::as_slice))
            {
                mailboxes.push(mb);
            }
        }
        Ok(mailboxes)
    }

    /// Selects `mailbox_id` and performs an incremental delta sync from `cursor` on this session.
    ///
    /// Short-circuits immediately without issuing `UID FETCH` whenever `HIGHESTMODSEQ`
    /// (CONDSTORE) or `UIDNEXT` (non-CONDSTORE) confirms zero remote changes since `cursor`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`], [`ProtocolError::UidValidityRollover`],
    /// [`ProtocolError::Transport`], or [`ProtocolError::Parse`] on failure.
    pub async fn sync_delta(
        &mut self,
        mailbox_id: &str,
        cursor: &SyncCursor,
    ) -> ProtocolResult<SyncDelta> {
        let effective_mailbox = if !mailbox_id.is_empty() {
            mailbox_id.to_owned()
        } else if !cursor.mailbox_id.is_empty() {
            cursor.mailbox_id.clone()
        } else {
            "INBOX".to_owned()
        };
        validate_no_control_chars(&effective_mailbox, "sync_delta mailbox_id")?;

        let select_mode = match (
            self.wire.caps.qresync,
            self.wire.caps.condstore,
            cursor.uid_validity,
            cursor.highest_mod_seq,
        ) {
            (true, _, Some(uv), Some(ms)) => ImapSelectMode::Qresync {
                uid_validity: uv,
                highest_mod_seq: ms,
                known_uids: None,
            },
            (_, true, _, _) => ImapSelectMode::Condstore,
            _ => ImapSelectMode::Plain,
        };

        self.selected_mailbox = None;
        let selected = self
            .wire
            .select_mailbox(&effective_mailbox, select_mode)
            .await?;
        self.selected_mailbox = Some(effective_mailbox.clone());

        if let (Some(prev), Some(curr)) = (cursor.uid_validity, selected.uid_validity)
            && prev != curr
        {
            return Err(ProtocolError::UidValidityRollover {
                mailbox: effective_mailbox,
                previous: prev,
                current: curr,
            });
        }

        let mut vanished_ids: Vec<String> =
            selected.vanished_uids.iter().map(u64::to_string).collect();

        if should_short_circuit_delta(cursor, &selected) {
            return Ok(SyncDelta {
                upserted: Vec::new(),
                flag_changes: Vec::new(),
                vanished_ids,
                next_cursor: SyncCursor {
                    mailbox_id: effective_mailbox,
                    uid_validity: selected.uid_validity.or(cursor.uid_validity),
                    highest_uid: cursor.highest_uid,
                    highest_mod_seq: selected.highest_mod_seq.or(cursor.highest_mod_seq),
                    state_token: cursor.state_token.clone(),
                },
                has_more: false,
            });
        }

        let mut upserted = Vec::new();
        let mut flag_changes = Vec::new();
        let mut max_uid = cursor.highest_uid;
        let mut max_mod_seq = selected.highest_mod_seq.or(cursor.highest_mod_seq);

        if selected.exists > 0 {
            let modseq_item = if self.wire.caps.condstore {
                " MODSEQ"
            } else {
                ""
            };
            let gm_item = if self.wire.caps.gmail_ext {
                " X-GM-MSGID X-GM-THRID X-GM-LABELS"
            } else {
                ""
            };
            let fetch_items = format!(
                "(UID FLAGS{modseq_item} RFC822.SIZE{gm_item} BODY.PEEK[HEADER.FIELDS (MESSAGE-ID FROM TO CC SUBJECT DATE IN-REPLY-TO REFERENCES)])"
            );

            let cmd = if let (Some(ms), true) = (cursor.highest_mod_seq, self.wire.caps.condstore) {
                let vanished_mod = if self.wire.caps.qresync {
                    " VANISHED"
                } else {
                    ""
                };
                format!("UID FETCH 1:* {fetch_items} (CHANGEDSINCE {ms}{vanished_mod})")
            } else if let Some(last_uid) = cursor.highest_uid {
                let start = last_uid.saturating_add(1);
                format!("UID FETCH {start}:* {fetch_items}")
            } else if selected.exists > INITIAL_IMAP_HEADER_WINDOW {
                let start_seq = selected
                    .exists
                    .saturating_sub(INITIAL_IMAP_HEADER_WINDOW - 1)
                    .max(1);
                format!("FETCH {start_seq}:* {fetch_items}")
            } else {
                format!("UID FETCH 1:* {fetch_items}")
            };

            let fetch_resp = self.wire.run_command(&cmd).await?;
            for item in &fetch_resp.untagged {
                let trimmed = item.line.trim();
                if trimmed.to_ascii_uppercase().starts_with("* VANISHED")
                    && let Ok((_, uids)) = parse_vanished_response(trimmed)
                {
                    vanished_ids.extend(uids.into_iter().map(|u| u.to_string()));
                    continue;
                }
                parse_fetch_item_into_delta(
                    item,
                    &effective_mailbox,
                    cursor.highest_uid,
                    &mut upserted,
                    &mut flag_changes,
                    &mut max_uid,
                    &mut max_mod_seq,
                );
            }
        }

        Ok(SyncDelta {
            upserted,
            flag_changes,
            vanished_ids,
            next_cursor: SyncCursor {
                mailbox_id: effective_mailbox,
                uid_validity: selected.uid_validity.or(cursor.uid_validity),
                highest_uid: max_uid,
                highest_mod_seq: max_mod_seq,
                state_token: cursor.state_token.clone(),
            },
            has_more: false,
        })
    }

    /// Fetches a batch of complete RFC 5322 messages for `remote_ids` in `mailbox_id`, skipping
    /// `SELECT` when `mailbox_id` is already the currently selected mailbox on this session.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`] or [`ProtocolError::Transport`] if mailbox
    /// validation or selection fails; individual message errors are returned inside each tuple.
    pub async fn fetch_messages_batch(
        &mut self,
        mailbox_id: &str,
        remote_ids: &[String],
    ) -> ProtocolResult<Vec<(String, ProtocolResult<RawMessage>)>> {
        validate_no_control_chars(mailbox_id, "fetch_messages_batch mailbox_id")?;
        if remote_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut parsed_ids: Vec<(String, Option<u64>)> = Vec::with_capacity(remote_ids.len());
        let mut valid_uids: Vec<u64> = Vec::with_capacity(remote_ids.len());
        for raw_id in remote_ids {
            match raw_id.trim().parse::<u64>() {
                Ok(uid) if uid > 0 => {
                    parsed_ids.push((raw_id.clone(), Some(uid)));
                    valid_uids.push(uid);
                }
                _ => parsed_ids.push((raw_id.clone(), None)),
            }
        }

        if valid_uids.is_empty() {
            return Ok(parsed_ids
                .into_iter()
                .map(|(id, _)| {
                    let err = ProtocolError::InvalidInput(format!(
                        "IMAP remote_id must be a positive UID: `{id}`"
                    ));
                    (id, Err(err))
                })
                .collect());
        }

        if self.selected_mailbox.as_deref() != Some(mailbox_id) {
            self.selected_mailbox = None;
            let _ = self
                .wire
                .select_mailbox(mailbox_id, ImapSelectMode::Plain)
                .await?;
            self.selected_mailbox = Some(mailbox_id.to_owned());
        }

        let modseq_tok = if self.wire.caps.condstore {
            " MODSEQ"
        } else {
            ""
        };

        let mut fetched_by_uid: std::collections::BTreeMap<u64, RawMessage> =
            std::collections::BTreeMap::new();
        let mut errors_by_uid: std::collections::BTreeMap<u64, ProtocolError> =
            std::collections::BTreeMap::new();

        for chunk in valid_uids.chunks(IMAP_FETCH_BATCH_SIZE) {
            let uid_set = chunk
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let cmd =
                format!("UID FETCH {uid_set} (UID FLAGS{modseq_tok} RFC822.SIZE BODY.PEEK[])");
            let batch_ok = match self.wire.run_command(&cmd).await {
                Ok(resp) => {
                    for item in resp.untagged {
                        if let Some(raw_bytes) = item.literals.into_iter().next() {
                            let item_uid = extract_numeric_field(&item.line, "UID")
                                .or_else(|| (chunk.len() == 1).then_some(chunk[0]));
                            if let Some(uid) = item_uid {
                                let flags = extract_parenthesized_field(&item.line, "FLAGS")
                                    .map(parse_imap_flags)
                                    .unwrap_or_default();
                                let mod_seq = extract_parenthesized_field(&item.line, "MODSEQ")
                                    .and_then(|s| s.trim().parse::<u64>().ok());
                                let size_bytes = extract_numeric_field(&item.line, "RFC822.SIZE")
                                    .unwrap_or(raw_bytes.len() as u64);
                                let envelope = parse_rfc5322_headers_to_envelope(
                                    &raw_bytes,
                                    uid.to_string(),
                                    Some(uid),
                                    mailbox_id,
                                    flags,
                                    mod_seq,
                                    size_bytes,
                                );
                                fetched_by_uid.insert(
                                    uid,
                                    RawMessage {
                                        envelope,
                                        raw_rfc5322: raw_bytes,
                                    },
                                );
                            }
                        }
                    }
                    true
                }
                Err(_) => false,
            };

            // Fallback on the SAME authenticated session for any UID missing from the batch.
            for &uid in chunk {
                if fetched_by_uid.contains_key(&uid) {
                    continue;
                }
                if !batch_ok || chunk.len() > 1 {
                    let single_cmd =
                        format!("UID FETCH {uid} (UID FLAGS{modseq_tok} RFC822.SIZE BODY.PEEK[])");
                    match self.wire.run_command(&single_cmd).await {
                        Ok(resp) => {
                            if let Some((line, raw_bytes)) = resp
                                .untagged
                                .into_iter()
                                .find_map(|i| i.literals.into_iter().next().map(|b| (i.line, b)))
                            {
                                let flags = extract_parenthesized_field(&line, "FLAGS")
                                    .map(parse_imap_flags)
                                    .unwrap_or_default();
                                let mod_seq = extract_parenthesized_field(&line, "MODSEQ")
                                    .and_then(|s| s.trim().parse::<u64>().ok());
                                let size_bytes = extract_numeric_field(&line, "RFC822.SIZE")
                                    .unwrap_or(raw_bytes.len() as u64);
                                let envelope = parse_rfc5322_headers_to_envelope(
                                    &raw_bytes,
                                    uid.to_string(),
                                    Some(uid),
                                    mailbox_id,
                                    flags,
                                    mod_seq,
                                    size_bytes,
                                );
                                fetched_by_uid.insert(
                                    uid,
                                    RawMessage {
                                        envelope,
                                        raw_rfc5322: raw_bytes,
                                    },
                                );
                            }
                        }
                        Err(err) => {
                            errors_by_uid.insert(uid, err);
                        }
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(parsed_ids.len());
        for (raw_id, uid_opt) in parsed_ids {
            match uid_opt {
                Some(uid) => {
                    if let Some(msg) = fetched_by_uid.remove(&uid) {
                        out.push((raw_id, Ok(msg)));
                    } else if let Some(err) = errors_by_uid.remove(&uid) {
                        out.push((raw_id, Err(err)));
                    } else {
                        out.push((
                            raw_id,
                            Err(ProtocolError::NotFound(format!(
                                "IMAP UID {uid} not found in mailbox `{mailbox_id}`"
                            ))),
                        ));
                    }
                }
                None => out.push((
                    raw_id.clone(),
                    Err(ProtocolError::InvalidInput(format!(
                        "IMAP remote_id must be a positive UID: `{raw_id}`"
                    ))),
                )),
            }
        }
        Ok(out)
    }

    /// Sends a best-effort IMAP `LOGOUT` command once at the end of a sync pass.
    pub async fn logout(mut self) {
        self.selected_mailbox = None;
        self.wire.logout().await;
    }
}

/// IMAP4rev2 (RFC 9051) provider adapter supporting implicit TLS, explicit `STARTTLS`,
/// `IDLE`, `CONDSTORE`/`QRESYNC`, `COMPRESS=DEFLATE`, Modified UTF-7, Gmail `X-GM-*`
/// extensions, and RFC 4314 delegated ACLs.
#[derive(Clone)]
pub struct ImapAdapter {
    config: ImapConfig,
    caps: ImapCapabilities,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl std::fmt::Debug for ImapAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapAdapter")
            .field("config", &self.config)
            .field("caps", &self.caps)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish_non_exhaustive()
    }
}

impl ImapAdapter {
    /// Creates a new [`ImapAdapter`] with default RFC 9051 capability assumptions until negotiated.
    #[must_use]
    pub fn new(config: ImapConfig) -> Self {
        Self {
            config,
            caps: ImapCapabilities {
                imap4rev2: true,
                idle: true,
                condstore: true,
                qresync: true,
                compress_deflate: true,
                r#move: true,
                acl: true,
                gmail_ext: false,
                special_use: true,
                ..ImapCapabilities::default()
            },
            tls_config: None,
            connect_timeout: DEFAULT_IMAP_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IMAP_IO_TIMEOUT,
        }
    }

    /// Creates an [`ImapAdapter`] pre-populated with explicit negotiated [`ImapCapabilities`].
    #[must_use]
    pub fn with_capabilities(config: ImapConfig, caps: ImapCapabilities) -> Self {
        Self {
            config,
            caps,
            tls_config: None,
            connect_timeout: DEFAULT_IMAP_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IMAP_IO_TIMEOUT,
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

    /// Returns the negotiated [`ImapCapabilities`].
    #[must_use]
    pub fn imap_capabilities(&self) -> &ImapCapabilities {
        &self.caps
    }

    async fn connect_authenticated(&self) -> ProtocolResult<TlsImapWireSession> {
        validate_no_control_chars(&self.config.host, "imap host")?;
        if self.config.host.trim().is_empty() {
            return Err(ProtocolError::InvalidInput(
                "imap host must not be empty".to_owned(),
            ));
        }

        let addr = format!("{}:{}", self.config.host, self.config.port);
        let tcp = timeout(self.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                ProtocolError::Transport(format!(
                    "imap connect {addr} timed out after {:?}",
                    self.connect_timeout
                ))
            })?
            .map_err(|err| ProtocolError::Transport(format!("imap connect {addr}: {err}")))?;
        let _ = tcp.set_nodelay(true);

        let tls_cfg = match &self.tls_config {
            Some(cfg) => Arc::clone(cfg),
            None => build_tls13_client_config()?,
        };
        let server_name = rustls::pki_types::ServerName::try_from(self.config.host.clone())
            .map_err(|err| ProtocolError::InvalidInput(format!("invalid imap host: {err}")))?;
        let connector = TlsConnector::from(tls_cfg);

        let (tls_stream, greeting_caps) = match self.config.tls_mode {
            TlsMode::ImplicitTls => {
                let tls = timeout(self.io_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        ProtocolError::Transport(format!(
                            "imap tls handshake timed out after {:?}",
                            self.io_timeout
                        ))
                    })?
                    .map_err(|err| {
                        ProtocolError::Transport(format!("imap tls handshake: {err}"))
                    })?;
                (tls, None)
            }
            TlsMode::StartTls => {
                let mut plain_reader = BufReader::new(tcp);
                let Some(greeting) = read_bounded_line(
                    &mut plain_reader,
                    MAX_IMAP_LINE_BYTES,
                    self.io_timeout,
                    "imap starttls greeting",
                )
                .await?
                else {
                    return Err(ProtocolError::Transport(
                        "imap server closed before greeting".to_owned(),
                    ));
                };
                if !greeting.to_ascii_uppercase().starts_with("* OK") {
                    return Err(ProtocolError::Transport(format!(
                        "unexpected imap greeting before STARTTLS: {}",
                        greeting.trim()
                    )));
                }
                timeout(
                    self.io_timeout,
                    plain_reader.get_mut().write_all(b"T000 STARTTLS\r\n"),
                )
                .await
                .map_err(|_| ProtocolError::Transport("imap STARTTLS write timed out".to_owned()))?
                .map_err(|err| ProtocolError::Transport(format!("imap STARTTLS write: {err}")))?;

                loop {
                    let Some(line) = read_bounded_line(
                        &mut plain_reader,
                        MAX_IMAP_LINE_BYTES,
                        self.io_timeout,
                        "imap STARTTLS reply",
                    )
                    .await?
                    else {
                        return Err(ProtocolError::Transport(
                            "imap connection closed during STARTTLS".to_owned(),
                        ));
                    };
                    if line.starts_with("T000 ") {
                        check_imap_tagged_ok("T000", &line)?;
                        break;
                    }
                }
                if !plain_reader.buffer().is_empty() {
                    return Err(ProtocolError::Transport(
                        "imap server injected pipelined plaintext bytes before STARTTLS upgrade"
                            .to_owned(),
                    ));
                }
                let plain_tcp = plain_reader.into_inner();
                let tls = timeout(self.io_timeout, connector.connect(server_name, plain_tcp))
                    .await
                    .map_err(|_| {
                        ProtocolError::Transport(format!(
                            "imap starttls handshake timed out after {:?}",
                            self.io_timeout
                        ))
                    })?
                    .map_err(|err| {
                        ProtocolError::Transport(format!("imap starttls handshake: {err}"))
                    })?;
                (tls, Some(ImapCapabilities::default()))
            }
        };

        let (read_half, write_half) = tokio::io::split(tls_stream);
        let mut session = ImapWireSession {
            reader: BufReader::with_capacity(IMAP_READ_BUF_CAPACITY, read_half),
            writer: write_half,
            io_timeout: self.io_timeout,
            tag_seq: 0,
            caps: greeting_caps.unwrap_or_default(),
        };

        let mut saw_pre_auth_caps = false;
        if self.config.tls_mode == TlsMode::ImplicitTls {
            let Some(greeting) = session.read_line_opt("imap greeting read").await? else {
                return Err(ProtocolError::Transport(
                    "imap connection closed before greeting".to_owned(),
                ));
            };
            if greeting.to_ascii_uppercase().contains("CAPABILITY") {
                session.caps = ImapCapabilities::parse(&greeting);
                saw_pre_auth_caps = true;
            }
        }
        if !saw_pre_auth_caps && let Ok(cap_resp) = session.run_command("CAPABILITY").await {
            for item in &cap_resp.untagged {
                if item.line.to_ascii_uppercase().contains("CAPABILITY") {
                    session.caps = ImapCapabilities::parse(&item.line);
                }
            }
        }

        let mut saw_post_auth_caps = false;
        let (auth_tag, auth_resp) = match &self.config.auth {
            ImapAuth::Login { username, password } => {
                session
                    .authenticate_password(username, password.as_str())
                    .await?
            }
            ImapAuth::XOAuth2 {
                email,
                access_token,
            } => {
                let tag = session.next_tag();
                let auth_cmd = encode_xoauth2_authenticate(&tag, email, access_token.as_str())?;
                session
                    .write_all_timeout(auth_cmd.as_bytes(), "imap xoauth2 write")
                    .await?;
                let resp = session.read_response(&tag).await?;
                (tag, resp)
            }
        };
        for item in &auth_resp.untagged {
            if item.line.to_ascii_uppercase().contains("CAPABILITY") {
                session.caps = ImapCapabilities::parse(&item.line);
                saw_post_auth_caps = true;
            }
        }
        if auth_resp
            .tagged_line
            .to_ascii_uppercase()
            .contains("CAPABILITY")
        {
            session.caps = ImapCapabilities::parse(&auth_resp.tagged_line);
            saw_post_auth_caps = true;
        }
        if let Err(err) = check_imap_tagged_ok(&auth_tag, &auth_resp.tagged_line) {
            if is_imap_rate_limit_line(&auth_resp.tagged_line) {
                return Err(ProtocolError::RateLimited {
                    message: auth_resp.tagged_line.trim().to_owned(),
                    retry_after: Some(Duration::from_secs(180)),
                });
            }
            return Err(ProtocolError::AuthenticationFailed(err.to_string()));
        }

        if !saw_post_auth_caps && let Ok(cap_resp) = session.run_command("CAPABILITY").await {
            for item in &cap_resp.untagged {
                if item.line.to_ascii_uppercase().contains("CAPABILITY") {
                    session.caps = ImapCapabilities::parse(&item.line);
                }
            }
        }

        // Send RFC 2971 client ID only for hosts that require it before SELECT (NetEase 163/126/yeah/netease).
        if session.caps.id && host_requires_imap_id(&self.config.host) {
            let _ = session
                .run_command(
                    r#"ID ("name" "EcclesiaMail" "version" "0.10" "vendor" "EccleSoftLabs")"#,
                )
                .await;
        }

        Ok(session)
    }

    /// Opens a reusable authenticated [`ImapSyncSession`] over a single TCP + TLS connection
    /// for multi-mailbox `LIST`, `SELECT`/`UID FETCH` delta syncs, and batched downloads.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`], [`ProtocolError::Transport`], or
    /// [`ProtocolError::AuthenticationFailed`] if connection, TLS handshake, or login fails.
    pub async fn open_sync_session(&self) -> ProtocolResult<ImapSyncSession> {
        let wire = self.connect_authenticated().await?;
        Ok(ImapSyncSession {
            wire,
            selected_mailbox: None,
        })
    }

    /// Keeps a single authenticated IMAP TCP+TLS session alive across up to `max_cycles` RFC 2177
    /// `IDLE` cycles (`IDLE` -> `DONE` -> `IDLE` without logging out or re-authenticating) so
    /// strict providers like Yahoo Mail see ~2 logins/hour instead of constant reconnect storms.
    ///
    /// Ignores benign server keepalive lines (`* OK Still here`) in-place instead of waking sync.
    ///
    /// # Errors
    /// Returns [`ProtocolError::RateLimited`], [`ProtocolError::AuthenticationFailed`], or
    /// [`ProtocolError::Transport`] on server rejection or disconnect.
    pub async fn watch_idle_session(
        &self,
        mailbox_id: &str,
        cycle_timeout: Duration,
        max_cycles: usize,
    ) -> ProtocolResult<IdleEvent> {
        validate_no_control_chars(mailbox_id, "imap idle mailbox")?;
        let mut session = self.connect_authenticated().await?;
        let _ = session
            .select_mailbox(mailbox_id, ImapSelectMode::Plain)
            .await?;

        let cycles = max_cycles.max(1);
        if !session.caps.idle {
            session.logout().await;
            tokio::time::sleep(cycle_timeout).await;
            return Ok(IdleEvent::Timeout);
        }

        for _ in 0..cycles {
            let tag = session.next_tag();
            let idle_cmd = encode_idle(&tag)?;
            session
                .write_all_timeout(idle_cmd.as_bytes(), "imap IDLE write")
                .await?;
            let Some(cont) = session.read_line_opt("imap IDLE continuation").await? else {
                return Err(ProtocolError::Transport(
                    "imap connection closed entering IDLE".to_owned(),
                ));
            };
            if !cont.starts_with('+') {
                session.logout().await;
                return Err(ProtocolError::Transport(format!(
                    "imap server rejected IDLE: {}",
                    cont.trim()
                )));
            }

            let deadline = tokio::time::Instant::now() + cycle_timeout;
            let mut cycle_event: Option<IdleEvent> = None;
            loop {
                let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now())
                else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                match timeout(
                    remaining,
                    read_bounded_line(
                        &mut session.reader,
                        MAX_IMAP_LINE_BYTES,
                        remaining.saturating_add(Duration::from_secs(1)),
                        "imap IDLE wait",
                    ),
                )
                .await
                {
                    Ok(Ok(Some(line))) => {
                        if let Some(classified) = classify_idle_untagged_line(mailbox_id, &line) {
                            match classified {
                                Ok(ev) => {
                                    cycle_event = Some(ev);
                                    break;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    }
                    Ok(Ok(None)) => {
                        return Err(ProtocolError::Transport(
                            "imap connection closed during IDLE".to_owned(),
                        ));
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_) => break,
                }
            }

            if let Some(ev) = cycle_event {
                let _ = session.write_all_timeout(b"DONE\r\n", "imap DONE").await;
                let _ = session.read_response(&tag).await;
                session.logout().await;
                return Ok(ev);
            }

            session.write_all_timeout(b"DONE\r\n", "imap DONE").await?;
            let done_resp = session.read_response(&tag).await?;
            check_imap_tagged_ok(&tag, &done_resp.tagged_line)?;
        }

        session.logout().await;
        Ok(IdleEvent::Timeout)
    }

    /// Opens an authenticated TLS (`ImplicitTls` or `STARTTLS`) IMAP session and returns
    /// negotiated server capabilities.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] or [`ProtocolError::AuthenticationFailed`] if login fails.
    pub async fn connect_and_probe_capabilities(&self) -> ProtocolResult<ImapCapabilities> {
        let session = self.connect_authenticated().await?;
        let caps = session.caps.clone();
        session.logout().await;
        Ok(caps)
    }
}

fn parse_fetch_item_into_delta(
    item: &ImapResponseItem,
    mailbox_id: &str,
    cursor_highest_uid: Option<u64>,
    upserted: &mut Vec<MessageEnvelope>,
    flag_changes: &mut Vec<FlagChange>,
    max_uid: &mut Option<u64>,
    max_mod_seq: &mut Option<u64>,
) {
    let upper = item.line.to_ascii_uppercase();
    if !upper.starts_with("* ") || !upper.contains(" FETCH (") {
        return;
    }

    let Some(uid) = extract_numeric_field(&item.line, "UID") else {
        return;
    };
    *max_uid = Some(max_uid.map_or(uid, |prev| prev.max(uid)));

    let flags = extract_parenthesized_field(&item.line, "FLAGS")
        .map(parse_imap_flags)
        .unwrap_or_default();
    let mod_seq = extract_parenthesized_field(&item.line, "MODSEQ")
        .and_then(|s| s.trim().parse::<u64>().ok());
    if let Some(ms) = mod_seq {
        *max_mod_seq = Some(max_mod_seq.map_or(ms, |prev| prev.max(ms)));
    }
    let size_bytes = extract_numeric_field(&item.line, "RFC822.SIZE").unwrap_or(0);

    let is_existing = cursor_highest_uid.is_some_and(|prev| uid <= prev);
    if let Some(header_bytes) = item.literals.first() {
        let mut env = parse_rfc5322_headers_to_envelope(
            header_bytes,
            uid.to_string(),
            Some(uid),
            mailbox_id,
            flags,
            mod_seq,
            size_bytes.max(header_bytes.len() as u64),
        );
        if let Ok(gm) = parse_gmail_fetch_extensions(&item.line) {
            env.remote_thread_id = Some(gm.thread_id.to_string());
            for lbl in gm.labels {
                env.mailbox_ids.insert(lbl);
            }
        }
        if is_existing {
            flag_changes.push(FlagChange {
                remote_id: uid.to_string(),
                remote_uid: Some(uid),
                flags: env.flags.clone(),
                mod_seq,
            });
        } else {
            upserted.push(env);
        }
    } else if is_existing {
        flag_changes.push(FlagChange {
            remote_id: uid.to_string(),
            remote_uid: Some(uid),
            flags,
            mod_seq,
        });
    } else {
        let mut mailbox_ids = BTreeSet::new();
        mailbox_ids.insert(mailbox_id.to_owned());
        upserted.push(MessageEnvelope {
            remote_id: uid.to_string(),
            remote_uid: Some(uid),
            canonical_msg_id: format!("imap:{mailbox_id}:{uid}"),
            remote_thread_id: None,
            mailbox_ids,
            from: None,
            to: Vec::new(),
            cc: Vec::new(),
            subject: String::new(),
            date: chrono::Utc::now(),
            snippet: None,
            flags,
            size_bytes,
            mod_seq,
            in_reply_to: None,
            references: Vec::new(),
            has_attachments: false,
        });
    }
}

impl EmailProvider for ImapAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "imap4rev2".to_owned(),
            supports_idle_push: self.caps.idle,
            supports_condstore: self.caps.condstore,
            supports_multi_label: self.caps.gmail_ext,
            supports_server_search: true,
            supports_delegation: self.caps.acl,
            supports_native_send: false,
            max_message_bytes: None,
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let mut session = self.open_sync_session().await?;
            let result = session.list_mailboxes().await;
            session.logout().await;
            result
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            let mailbox_id = if cursor.mailbox_id.is_empty() {
                "INBOX".to_owned()
            } else {
                cursor.mailbox_id.clone()
            };
            validate_no_control_chars(&mailbox_id, "sync_delta mailbox_id")?;

            let mut session = self.open_sync_session().await?;
            let result = session.sync_delta(&mailbox_id, &cursor).await;
            session.logout().await;
            result
        })
    }

    fn fetch_message(
        &self,
        mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        let mailbox_id = mailbox_id.to_owned();
        let remote_id = remote_id.to_owned();
        Box::pin(async move {
            validate_no_control_chars(&mailbox_id, "fetch_message mailbox_id")?;
            let uid = remote_id.trim().parse::<u64>().map_err(|_| {
                ProtocolError::InvalidInput(format!("IMAP remote_id must be a UID: `{remote_id}`"))
            })?;
            if uid == 0 {
                return Err(ProtocolError::InvalidInput(
                    "IMAP UID must be >= 1".to_owned(),
                ));
            }

            let mut session = self.connect_authenticated().await?;
            let _ = session
                .select_mailbox(&mailbox_id, ImapSelectMode::Plain)
                .await?;
            let modseq_tok = if session.caps.condstore {
                " MODSEQ"
            } else {
                ""
            };
            let resp = session
                .run_command(&format!(
                    "UID FETCH {uid} (UID FLAGS{modseq_tok} RFC822.SIZE BODY.PEEK[])"
                ))
                .await?;
            session.logout().await;

            for item in resp.untagged {
                if let Some(raw_bytes) = item.literals.into_iter().next() {
                    let flags = extract_parenthesized_field(&item.line, "FLAGS")
                        .map(parse_imap_flags)
                        .unwrap_or_default();
                    let mod_seq = extract_parenthesized_field(&item.line, "MODSEQ")
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let size_bytes = extract_numeric_field(&item.line, "RFC822.SIZE")
                        .unwrap_or(raw_bytes.len() as u64);
                    let envelope = parse_rfc5322_headers_to_envelope(
                        &raw_bytes,
                        uid.to_string(),
                        Some(uid),
                        &mailbox_id,
                        flags,
                        mod_seq,
                        size_bytes,
                    );
                    return Ok(RawMessage {
                        envelope,
                        raw_rfc5322: raw_bytes,
                    });
                }
            }

            Err(ProtocolError::NotFound(format!(
                "IMAP UID {uid} not found in mailbox `{mailbox_id}`"
            )))
        })
    }

    fn fetch_messages_batch<'a>(
        &'a self,
        mailbox_id: &'a str,
        remote_ids: &'a [String],
    ) -> BoxFuture<'a, ProtocolResult<Vec<(String, ProtocolResult<RawMessage>)>>> {
        Box::pin(async move {
            validate_no_control_chars(mailbox_id, "fetch_messages_batch mailbox_id")?;
            if remote_ids.is_empty() {
                return Ok(Vec::new());
            }

            let has_valid_uid = remote_ids
                .iter()
                .any(|raw_id| raw_id.trim().parse::<u64>().is_ok_and(|uid| uid > 0));
            if !has_valid_uid {
                return Ok(remote_ids
                    .iter()
                    .map(|id| {
                        let err = ProtocolError::InvalidInput(format!(
                            "IMAP remote_id must be a positive UID: `{id}`"
                        ));
                        (id.clone(), Err(err))
                    })
                    .collect());
            }

            let mut session = self.open_sync_session().await?;
            let result = session.fetch_messages_batch(mailbox_id, remote_ids).await;
            session.logout().await;
            result
        })
    }

    fn apply_flags(
        &self,
        mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let mailbox = mailbox_id.to_owned();
        let uids = remote_ids.to_vec();
        let mutation = mutation.clone();
        Box::pin(async move {
            validate_no_control_chars(&mailbox, "apply_flags mailbox")?;
            if uids.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "apply_flags requires at least one remote UID".to_owned(),
                ));
            }
            for id in &uids {
                validate_imap_uid_set(id)?;
            }
            let uid_set = uids.join(",");
            validate_imap_uid_set(&uid_set)?;

            let has_add = !mutation.add.standard.is_empty() || !mutation.add.keywords.is_empty();
            let has_rem =
                !mutation.remove.standard.is_empty() || !mutation.remove.keywords.is_empty();
            if !has_add && !has_rem {
                return Ok(());
            }

            let mut session = self.connect_authenticated().await?;
            let sel_mode = if mutation.unchanged_since_mod_seq.is_some() || session.caps.condstore {
                ImapSelectMode::Condstore
            } else {
                ImapSelectMode::Plain
            };
            let _ = session.select_mailbox(&mailbox, sel_mode).await?;

            if has_add {
                let tag = session.next_tag();
                let cmd = encode_condstore_uid_store(
                    &tag,
                    &uid_set,
                    ImapStoreMode::Add,
                    &mutation.add,
                    mutation.unchanged_since_mod_seq,
                )?;
                let resp = session.run_raw_tagged_command(&tag, &cmd).await?;
                if let Some(modified_uids) = parse_condstore_modified(&resp.tagged_line)?
                    && !modified_uids.is_empty()
                {
                    session.logout().await;
                    return Err(ProtocolError::ConditionConflict {
                        mailbox,
                        modified_uids,
                    });
                }
            }

            if has_rem {
                let tag = session.next_tag();
                let cmd = encode_condstore_uid_store(
                    &tag,
                    &uid_set,
                    ImapStoreMode::Remove,
                    &mutation.remove,
                    mutation.unchanged_since_mod_seq,
                )?;
                let resp = session.run_raw_tagged_command(&tag, &cmd).await?;
                if let Some(modified_uids) = parse_condstore_modified(&resp.tagged_line)?
                    && !modified_uids.is_empty()
                {
                    session.logout().await;
                    return Err(ProtocolError::ConditionConflict {
                        mailbox,
                        modified_uids,
                    });
                }
            }

            session.logout().await;
            Ok(())
        })
    }

    fn move_message(
        &self,
        source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let src = source_mailbox_id.to_owned();
        let dst = target_mailbox_id.to_owned();
        let ids = remote_ids.to_vec();
        Box::pin(async move {
            if ids.is_empty() || src.is_empty() || dst.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "IMAP MOVE requires source mailbox, target mailbox, and UIDs".to_owned(),
                ));
            }
            validate_no_control_chars(&src, "imap move source")?;
            validate_no_control_chars(&dst, "imap move target")?;
            for id in &ids {
                validate_imap_uid_set(id)?;
            }
            let uid_set = ids.join(",");
            validate_imap_uid_set(&uid_set)?;

            let mut session = self.connect_authenticated().await?;
            let _ = session.select_mailbox(&src, ImapSelectMode::Plain).await?;
            let wire_dst = session.encode_mailbox_for_wire(&dst)?;
            let quoted_dst = quote_imap_string(&wire_dst)?;

            if session.caps.r#move {
                let _ = session
                    .run_command(&format!("UID MOVE {uid_set} {quoted_dst}"))
                    .await?;
            } else {
                let _ = session
                    .run_command(&format!("UID COPY {uid_set} {quoted_dst}"))
                    .await?;
                let tag = session.next_tag();
                let del_cmd = encode_condstore_uid_store(
                    &tag,
                    &uid_set,
                    ImapStoreMode::Add,
                    &FlagSet::new().with_flag(MessageFlag::Deleted),
                    None,
                )?;
                let _ = session.run_raw_tagged_command(&tag, &del_cmd).await?;
                let _ = session.run_command("EXPUNGE").await?;
            }

            session.logout().await;
            Ok(())
        })
    }

    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        let mailbox_id = mailbox_id.to_owned();
        let raw = raw_rfc5322.to_vec();
        let flags = flags.clone();
        Box::pin(async move {
            if mailbox_id.is_empty() || raw.is_empty() {
                return Err(ProtocolError::InvalidInput(
                    "IMAP APPEND requires mailbox and non-empty message".to_owned(),
                ));
            }
            validate_no_control_chars(&mailbox_id, "imap append mailbox")?;
            let flag_str = if flags.standard.is_empty() && flags.keywords.is_empty() {
                String::new()
            } else {
                format!(" {}", format_imap_flags(&flags)?)
            };

            let mut session = self.connect_authenticated().await?;
            let wire_mb = session.encode_mailbox_for_wire(&mailbox_id)?;
            let quoted_mb = quote_imap_string(&wire_mb)?;
            let tag = session.next_tag();
            let header_cmd = format!("{tag} APPEND {quoted_mb}{flag_str} {{{}}}\r\n", raw.len());
            session
                .write_all_timeout(header_cmd.as_bytes(), "imap append header write")
                .await?;

            // Expect `+ ` continuation response before streaming literal bytes.
            let Some(cont_line) = session.read_line_opt("imap append continuation").await? else {
                return Err(ProtocolError::Transport(
                    "imap connection closed waiting for APPEND continuation".to_owned(),
                ));
            };
            if !cont_line.starts_with('+') {
                return Err(ProtocolError::Transport(format!(
                    "imap server rejected APPEND literal: {}",
                    cont_line.trim()
                )));
            }

            session
                .write_all_timeout(&raw, "imap append payload write")
                .await?;
            session
                .write_all_timeout(b"\r\n", "imap append crlf write")
                .await?;
            let resp = session.read_response(&tag).await?;
            check_imap_tagged_ok(&tag, &resp.tagged_line)?;
            let appended_id = parse_appenduid(&resp.tagged_line)
                .map(|(_, uid)| uid.to_string())
                .unwrap_or_else(|| format!("append:{mailbox_id}:{}", raw.len()));
            session.logout().await;
            Ok(appended_id)
        })
    }

    fn send_message(
        &self,
        _message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        Box::pin(async {
            Err(ProtocolError::Unsupported(
                "IMAP cannot submit outbound mail; use DispatchRouter TLS ESMTP".to_owned(),
            ))
        })
    }

    fn idle_watch(
        &self,
        mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        let mailbox_id = mailbox_id.to_owned();
        Box::pin(async move { self.watch_idle_session(&mailbox_id, watch_timeout, 1).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_auth_plain_sasl_ir_login_disabled_and_id_capabilities() {
        let caps = ImapCapabilities::parse(
            "* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR LOGINDISABLED ID IDLE NAMESPACE",
        );
        assert!(caps.auth_plain);
        assert!(caps.sasl_ir);
        assert!(caps.login_disabled);
        assert!(caps.id);
        assert!(caps.idle);
    }

    #[test]
    fn encodes_rfc4616_authenticate_plain_with_utf8_and_rejects_control_chars() {
        let cmd = encode_plain_authenticate("A001", "0xabc@ethermail.io", "p@ss-π-123")
            .expect("valid plain auth");
        assert!(cmd.starts_with("A001 AUTHENTICATE PLAIN "));
        assert!(cmd.ends_with("\r\n"));
        let b64 = cmd
            .trim()
            .strip_prefix("A001 AUTHENTICATE PLAIN ")
            .expect("prefix");
        let decoded = STANDARD.decode(b64).expect("base64");
        assert_eq!(decoded, b"\00xabc@ethermail.io\0p@ss-\xcf\x80-123");

        assert!(encode_plain_authenticate("A001", "user\r\n", "pass").is_err());
        assert!(encode_plain_authenticate("A001", "user", "pass\0bad").is_err());
    }

    #[test]
    fn host_requires_imap_id_matches_only_netease_domains() {
        assert!(host_requires_imap_id("imap.163.com"));
        assert!(host_requires_imap_id("163.com"));
        assert!(host_requires_imap_id("IMAP.126.COM."));
        assert!(host_requires_imap_id("imap.yeah.net"));
        assert!(host_requires_imap_id("imap.qiye.netease.com"));

        assert!(!host_requires_imap_id("imap.gmail.com"));
        assert!(!host_requires_imap_id("imap.fastmail.com"));
        assert!(!host_requires_imap_id("imap.mail.me.com"));
        assert!(!host_requires_imap_id("imap.mail.yahoo.com"));
        assert!(!host_requires_imap_id("evil163.com"));
        assert!(!host_requires_imap_id("127.0.0.1"));
    }

    #[test]
    fn should_short_circuit_delta_handles_highestmodseq_and_uidnext() {
        let base_cursor = SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            uid_validity: Some(4242),
            highest_uid: Some(101),
            highest_mod_seq: Some(77),
            state_token: None,
        };

        // 1. CONDSTORE unchanged: UIDVALIDITY and HIGHESTMODSEQ both match.
        let condstore_same = SelectedMailboxState {
            mailbox: "INBOX".to_owned(),
            exists: 50,
            uid_validity: Some(4242),
            uid_next: Some(102),
            highest_mod_seq: Some(77),
            vanished_uids: Vec::new(),
        };
        assert!(should_short_circuit_delta(&base_cursor, &condstore_same));

        // CONDSTORE changed (e.g., flag mutation bumped HIGHESTMODSEQ even with same UIDNEXT).
        let condstore_changed = SelectedMailboxState {
            highest_mod_seq: Some(78),
            ..condstore_same.clone()
        };
        assert!(!should_short_circuit_delta(
            &base_cursor,
            &condstore_changed
        ));

        // UIDVALIDITY mismatch must never short-circuit.
        let uv_rollover = SelectedMailboxState {
            uid_validity: Some(9999),
            ..condstore_same.clone()
        };
        assert!(!should_short_circuit_delta(&base_cursor, &uv_rollover));

        // Fresh cursor without UIDVALIDITY must never short-circuit.
        let fresh_cursor = SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            ..Default::default()
        };
        assert!(!should_short_circuit_delta(&fresh_cursor, &condstore_same));

        // 2. Non-CONDSTORE unchanged: HIGHESTMODSEQ is None and UIDNEXT == highest_uid + 1.
        let non_condstore_cursor = SyncCursor {
            mailbox_id: "INBOX".to_owned(),
            uid_validity: Some(4242),
            highest_uid: Some(101),
            highest_mod_seq: None,
            state_token: None,
        };
        let non_condstore_same = SelectedMailboxState {
            mailbox: "INBOX".to_owned(),
            exists: 50,
            uid_validity: Some(4242),
            uid_next: Some(102),
            highest_mod_seq: None,
            vanished_uids: Vec::new(),
        };
        assert!(should_short_circuit_delta(
            &non_condstore_cursor,
            &non_condstore_same
        ));

        // Non-CONDSTORE with new message (UIDNEXT advanced to 103) must fetch.
        let non_condstore_new = SelectedMailboxState {
            uid_next: Some(103),
            ..non_condstore_same
        };
        assert!(!should_short_circuit_delta(
            &non_condstore_cursor,
            &non_condstore_new
        ));
    }

    #[tokio::test]
    async fn authenticate_password_falls_back_from_plain_no_to_login_and_preserves_eof_errors() {
        use tokio::io::AsyncBufReadExt as _;

        // Case 1: Server rejects SASL-IR and 2-step AUTHENTICATE PLAIN with NO, then accepts LOGIN.
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let (sr, mut sw) = tokio::io::split(server_io);
            let mut lines = BufReader::new(sr).lines();

            let l1 = lines.next_line().await.expect("l1").expect("some");
            assert!(l1.starts_with("E0001 AUTHENTICATE PLAIN "));
            sw.write_all(b"E0001 NO [AUTHENTICATIONFAILED] SASL-IR rejected\r\n")
                .await
                .expect("w1");

            let l2 = lines.next_line().await.expect("l2").expect("some");
            assert_eq!(l2, "E0002 AUTHENTICATE PLAIN");
            sw.write_all(b"+ \r\n").await.expect("w2a");
            let _b64 = lines.next_line().await.expect("l2b").expect("some");
            sw.write_all(b"E0002 NO [AUTHENTICATIONFAILED] 2-step rejected\r\n")
                .await
                .expect("w2b");

            let l3 = lines.next_line().await.expect("l3").expect("some");
            assert_eq!(l3, "E0003 LOGIN \"alias@ethermail.io\" \" My Pass! \"");
            sw.write_all(b"E0003 OK LOGIN completed\r\n")
                .await
                .expect("w3");
        });

        let (cr, cw) = tokio::io::split(client_io);
        let mut session = ImapWireSession {
            reader: BufReader::new(cr),
            writer: cw,
            io_timeout: Duration::from_secs(5),
            tag_seq: 0,
            caps: ImapCapabilities::parse("* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR"),
        };
        let (tag, resp) = session
            .authenticate_password("alias@ethermail.io", " My Pass! ")
            .await
            .expect("fallback succeeds");
        assert!(is_imap_tagged_ok(&tag, &resp.tagged_line));
        server_task.await.expect("server task");

        // Case 2: Server rejects AUTHENTICATE PLAIN with NO and immediately drops the connection.
        let (client_io2, server_io2) = tokio::io::duplex(4096);
        let server_task2 = tokio::spawn(async move {
            let (sr, mut sw) = tokio::io::split(server_io2);
            let mut lines = BufReader::new(sr).lines();
            let _l1 = lines.next_line().await.expect("l1").expect("some");
            sw.write_all(b"E0001 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                .await
                .expect("w1");
            // Drop socket immediately to verify original NO error is preserved instead of EOF.
        });
        let (cr2, cw2) = tokio::io::split(client_io2);
        let mut session2 = ImapWireSession {
            reader: BufReader::new(cr2),
            writer: cw2,
            io_timeout: Duration::from_secs(5),
            tag_seq: 0,
            caps: ImapCapabilities::parse("* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR"),
        };
        let (tag2, resp2) = session2
            .authenticate_password("alias@ethermail.io", "wrong")
            .await
            .expect("original NO preserved");
        assert_eq!(tag2, "E0001");
        assert!(resp2.tagged_line.contains("AUTHENTICATIONFAILED"));
        server_task2.await.expect("server task 2");

        // Case 3: Non-ASCII UTF-8 password uses RFC 3501 synchronizing literal over LOGIN.
        let (client_io3, server_io3) = tokio::io::duplex(4096);
        let server_task3 = tokio::spawn(async move {
            let (sr, mut sw) = tokio::io::split(server_io3);
            let mut reader = BufReader::new(sr);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("l1");
            let pw = "p@ss-π-123";
            assert_eq!(
                line,
                format!("E0001 LOGIN \"alias@ethermail.io\" {{{}}}\r\n", pw.len())
            );
            sw.write_all(b"+ ready\r\n").await.expect("cont");
            let mut pw_line = String::new();
            reader.read_line(&mut pw_line).await.expect("pw");
            assert_eq!(pw_line, format!("{pw}\r\n"));
            sw.write_all(b"E0001 OK LOGIN completed\r\n")
                .await
                .expect("ok");
        });
        let (cr3, cw3) = tokio::io::split(client_io3);
        let mut session3 = ImapWireSession {
            reader: BufReader::new(cr3),
            writer: cw3,
            io_timeout: Duration::from_secs(5),
            tag_seq: 0,
            caps: ImapCapabilities::parse("* CAPABILITY IMAP4rev1"),
        };
        let (tag3, resp3) = session3
            .authenticate_password("alias@ethermail.io", "p@ss-π-123")
            .await
            .expect("utf8 literal login succeeds");
        assert!(is_imap_tagged_ok(&tag3, &resp3.tagged_line));
        server_task3.await.expect("server task 3");
    }

    #[tokio::test]
    async fn rate_limit_auth_reply_short_circuits_fallbacks_and_keepalive_lines_do_not_wake_idle() {
        use tokio::io::AsyncBufReadExt as _;

        // Server returns Yahoo's `[LIMIT] AUTHENTICATE Rate limit hit.` on first command;
        // client MUST stop immediately and NOT send 2-step PLAIN or LOGIN fallbacks.
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let (sr, mut sw) = tokio::io::split(server_io);
            let mut lines = BufReader::new(sr).lines();
            let l1 = lines.next_line().await.expect("l1").expect("some");
            assert!(l1.starts_with("E0001 AUTHENTICATE PLAIN "));
            sw.write_all(b"E0001 NO [LIMIT] AUTHENTICATE Rate limit hit.\r\n")
                .await
                .expect("w1");
            // Drop writer; confirm no extra commands arrive.
            drop(sw);
            assert!(
                lines.next_line().await.expect("eof").is_none(),
                "must NOT send fallback auth commands after rate-limit response"
            );
        });
        let (cr, cw) = tokio::io::split(client_io);
        let mut session = ImapWireSession {
            reader: BufReader::new(cr),
            writer: cw,
            io_timeout: Duration::from_secs(5),
            tag_seq: 0,
            caps: ImapCapabilities::parse("* CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR"),
        };
        let (tag, resp) = session
            .authenticate_password("user@yahoo.com", "app-password")
            .await
            .expect("returns rate limit response");
        drop(session);
        assert_eq!(tag, "E0001");
        assert!(is_imap_rate_limit_line(&resp.tagged_line));
        server_task.await.expect("server task");

        // Keepalive `* OK Still here` must be ignored; `* 12 EXISTS` wakes IDLE; `* BYE` errors.
        assert!(classify_idle_untagged_line("INBOX", "* OK Still here").is_none());
        assert!(classify_idle_untagged_line("INBOX", "* 0 RECENT").is_none());
        assert!(matches!(
            classify_idle_untagged_line("INBOX", "* 12 EXISTS"),
            Some(Ok(IdleEvent::MailboxUpdated {
                exists_count: Some(12),
                ..
            }))
        ));
        assert!(matches!(
            classify_idle_untagged_line("INBOX", "* BYE Autologout"),
            Some(Err(ProtocolError::Transport(_)))
        ));
    }
}
