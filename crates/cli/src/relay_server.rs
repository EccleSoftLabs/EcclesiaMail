//! Standalone self-hostable Zero-Knowledge Relay (`ecclesiamail-relay`).
//!
//! Stores and forwards strictly two blind primitives:
//! 1. Blind `UIDNEXT` wake beacons keyed by hashed account/mailbox identifiers (`[u8; 32]`),
//! 2. Authenticated E2EE CRDT store-and-forward frames carrying a 24-byte nonce and opaque
//!    base64 ciphertext.
//!
//! Hardened against DoS and unauthenticated abuse:
//! - Bounded line framing (`MAX_LINE_BYTES = 64 KiB`, preventing unbounded `read_line` OOM),
//! - Bounded room and wake tables (`MAX_ROOMS`, `MAX_WAKES`) with oldest-entry eviction,
//! - Constant-time bearer-token authentication (`RelayConfig::auth_token`),
//! - Loopback-only default binding (`127.0.0.1`), refusing non-loopback binds without auth token,
//! - Per-connection read idle timeout (`CONNECTION_IDLE_TIMEOUT_SECS`).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Maximum buffered E2EE CRDT frames retained per room before oldest eviction.
pub const MAX_FRAMES_PER_ROOM: usize = 512;

/// Maximum distinct CRDT rooms tracked in memory before oldest eviction.
pub const MAX_ROOMS: usize = 4_096;

/// Maximum distinct blind wake watermarks tracked in memory before oldest eviction.
pub const MAX_WAKES: usize = 16_384;

/// Hard maximum JSON request line length in bytes (`64 KiB`) preventing OOM attacks.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// Maximum single frame ciphertext size in bytes (`48 KiB`).
pub const MAX_CIPHERTEXT_BYTES: usize = 48 * 1024;

/// Idle read timeout per TCP client connection in seconds.
pub const CONNECTION_IDLE_TIMEOUT_SECS: u64 = 30;

/// Minimum ciphertext bytes required for an authenticated AEAD frame (16-byte Poly1305 tag + 1 byte).
pub const MIN_CIPHERTEXT_BYTES: usize = 17;

/// Blind mailbox wake notification containing zero user metadata or message content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidNextWake {
    /// Hex-encoded 32-byte blind hash of the account identifier.
    pub account_hash_hex: String,
    /// Hex-encoded 32-byte blind hash of the mailbox identifier.
    pub mailbox_hash_hex: String,
    /// Latest server `UIDNEXT` watermark observed by a wake worker.
    pub uid_next: u64,
    /// Unix epoch milliseconds when the wake was recorded.
    pub updated_at_ms: u64,
}

/// Opaque end-to-end encrypted CRDT update stored for offline teammates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCrdtFrame {
    /// Hex-encoded 32-byte blind hash of the collaborative draft room.
    pub room_hash_hex: String,
    /// Monotonic relay-assigned sequence number (`0` on submission).
    pub seq: u64,
    /// Base64-encoded 24-byte XChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Base64-encoded authenticated ciphertext (`17..=49152` bytes).
    pub ciphertext_b64: String,
}

/// Authenticated request envelope accepted over the wire.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEnvelope {
    /// Optional shared bearer token required when authentication is configured.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// Underlying blind relay operation.
    #[serde(flatten)]
    pub request: RelayRequest,
}

impl fmt::Debug for RelayEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayEnvelope")
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("request", &self.request)
            .finish()
    }
}

/// JSON request frame accepted by [`ZeroKnowledgeRelay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RelayRequest {
    /// Record or advance a blind `UIDNEXT` wake watermark.
    PublishWake {
        /// Blind wake notice.
        wake: UidNextWake,
    },
    /// Query the latest blind `UIDNEXT` watermark for a hashed account/mailbox pair.
    PollWake {
        /// 64-hex-char account hash.
        account_hash_hex: String,
        /// 64-hex-char mailbox hash.
        mailbox_hash_hex: String,
    },
    /// Append an opaque E2EE CRDT frame to a room's store-and-forward queue.
    PushCrdtFrame {
        /// Encrypted CRDT frame.
        frame: EncryptedCrdtFrame,
    },
    /// Fetch all opaque E2EE CRDT frames strictly after `since_seq`.
    PullCrdtFrames {
        /// 64-hex-char room hash.
        room_hash_hex: String,
        /// Last sequence number seen by the client.
        since_seq: u64,
    },
}

/// JSON response frame returned by [`ZeroKnowledgeRelay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RelayResponse {
    /// Wake recorded cleanly.
    WakeAccepted {
        /// Monotonic `UIDNEXT` now stored.
        uid_next: u64,
    },
    /// Latest blind wake watermark (if any).
    WakeState {
        /// Stored wake notice.
        wake: Option<UidNextWake>,
    },
    /// Encrypted CRDT frame queued cleanly.
    FrameAccepted {
        /// Assigned monotonic sequence number.
        seq: u64,
    },
    /// Queued encrypted CRDT frames after the requested cursor.
    Frames {
        /// Ordered opaque frames.
        frames: Vec<EncryptedCrdtFrame>,
    },
    /// Request rejected due to validation or authorization error.
    Error {
        /// Machine-readable reason.
        message: String,
    },
}

/// Validation and authorization errors raised by [`ZeroKnowledgeRelay`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RelayError {
    /// Request lacked a valid bearer token when relay authentication is enabled.
    #[error("unauthorized relay request")]
    Unauthorized,
    /// Blind identifier hash is not 64 lowercase hexadecimal characters (rejects raw emails/names).
    #[error("blind hash must be 64 lowercase hex chars")]
    InvalidBlindHash,
    /// `uid_next` value is zero or sentinel `u64::MAX` poisoning attempt.
    #[error("invalid UIDNEXT watermark")]
    InvalidUidNext,
    /// Nonce is not a valid base64-encoded 24-byte value or is all zeros.
    #[error("invalid 24-byte AEAD nonce")]
    InvalidNonce,
    /// Ciphertext is invalid base64, too small for an AEAD tag, or exceeds `MAX_CIPHERTEXT_BYTES`.
    #[error("invalid or out-of-bounds ciphertext payload")]
    InvalidCiphertext,
    /// Refused to bind a non-loopback address without an authentication token.
    #[error("non-loopback relay bind requires an authentication token")]
    InsecureBindWithoutAuth,
}

/// In-memory zero-knowledge relay state storing only blind hashes and opaque ciphertexts.
#[derive(Default)]
pub struct ZeroKnowledgeRelay {
    auth_token: Option<Zeroizing<String>>,
    wakes: BTreeMap<(String, String), UidNextWake>,
    rooms: BTreeMap<String, Vec<EncryptedCrdtFrame>>,
    next_seq: u64,
}

impl fmt::Debug for ZeroKnowledgeRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroKnowledgeRelay")
            .field("auth_enabled", &self.auth_token.is_some())
            .field("wakes_len", &self.wakes.len())
            .field("rooms_len", &self.rooms.len())
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl ZeroKnowledgeRelay {
    /// Creates an empty zero-knowledge relay instance (no bearer token required for local tests).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a zero-knowledge relay requiring `auth_token` on every request envelope.
    #[must_use]
    pub fn with_auth_token(token: impl Into<String>) -> Self {
        Self {
            auth_token: Some(Zeroizing::new(token.into())),
            ..Self::default()
        }
    }

    /// Validates bearer authentication (if configured) and dispatches a [`RelayEnvelope`].
    #[must_use]
    pub fn handle_envelope(&mut self, envelope: RelayEnvelope) -> RelayResponse {
        if let Some(expected) = &self.auth_token {
            let supplied = envelope.auth_token.as_deref().unwrap_or("");
            if !constant_time_eq(expected.as_str().as_bytes(), supplied.as_bytes()) {
                return RelayResponse::Error {
                    message: RelayError::Unauthorized.to_string(),
                };
            }
        }
        self.handle(envelope.request)
    }

    /// Processes a [`RelayRequest`] directly and returns a [`RelayResponse`].
    #[must_use]
    pub fn handle(&mut self, request: RelayRequest) -> RelayResponse {
        match request {
            RelayRequest::PublishWake { wake } => match self.publish_wake(wake) {
                Ok(uid_next) => RelayResponse::WakeAccepted { uid_next },
                Err(err) => RelayResponse::Error {
                    message: err.to_string(),
                },
            },
            RelayRequest::PollWake {
                account_hash_hex,
                mailbox_hash_hex,
            } => {
                if !is_blind_hash(&account_hash_hex) || !is_blind_hash(&mailbox_hash_hex) {
                    return RelayResponse::Error {
                        message: RelayError::InvalidBlindHash.to_string(),
                    };
                }
                let wake = self
                    .wakes
                    .get(&(account_hash_hex, mailbox_hash_hex))
                    .cloned();
                RelayResponse::WakeState { wake }
            }
            RelayRequest::PushCrdtFrame { frame } => match self.push_frame(frame) {
                Ok(seq) => RelayResponse::FrameAccepted { seq },
                Err(err) => RelayResponse::Error {
                    message: err.to_string(),
                },
            },
            RelayRequest::PullCrdtFrames {
                room_hash_hex,
                since_seq,
            } => {
                if !is_blind_hash(&room_hash_hex) {
                    return RelayResponse::Error {
                        message: RelayError::InvalidBlindHash.to_string(),
                    };
                }
                let frames = self
                    .rooms
                    .get(&room_hash_hex)
                    .map(|list| list.iter().filter(|f| f.seq > since_seq).cloned().collect())
                    .unwrap_or_default();
                RelayResponse::Frames { frames }
            }
        }
    }

    /// Records a blind `UIDNEXT` wake monotonically within bounded capacity.
    ///
    /// # Errors
    /// Returns [`RelayError::InvalidBlindHash`] or [`RelayError::InvalidUidNext`] on invalid input.
    pub fn publish_wake(&mut self, wake: UidNextWake) -> Result<u64, RelayError> {
        if !is_blind_hash(&wake.account_hash_hex) || !is_blind_hash(&wake.mailbox_hash_hex) {
            return Err(RelayError::InvalidBlindHash);
        }
        if wake.uid_next == 0 || wake.uid_next == u64::MAX {
            return Err(RelayError::InvalidUidNext);
        }
        let key = (wake.account_hash_hex.clone(), wake.mailbox_hash_hex.clone());
        if !self.wakes.contains_key(&key) && self.wakes.len() >= MAX_WAKES {
            let _ = self.wakes.pop_first();
        }
        let effective = match self.wakes.get(&key) {
            Some(prev) if prev.uid_next >= wake.uid_next => prev.uid_next,
            _ => {
                let uid = wake.uid_next;
                self.wakes.insert(key, wake);
                uid
            }
        };
        Ok(effective)
    }

    /// Validates and enqueues an opaque E2EE CRDT frame within bounded room/frame limits.
    ///
    /// # Errors
    /// Returns [`RelayError`] if the room hash, 24-byte nonce, or ciphertext is invalid.
    pub fn push_frame(&mut self, mut frame: EncryptedCrdtFrame) -> Result<u64, RelayError> {
        if !is_blind_hash(&frame.room_hash_hex) {
            return Err(RelayError::InvalidBlindHash);
        }
        let nonce = BASE64_STANDARD
            .decode(&frame.nonce_b64)
            .map_err(|_| RelayError::InvalidNonce)?;
        if nonce.len() != 24 || nonce.iter().all(|&b| b == 0) {
            return Err(RelayError::InvalidNonce);
        }
        let ct = BASE64_STANDARD
            .decode(&frame.ciphertext_b64)
            .map_err(|_| RelayError::InvalidCiphertext)?;
        if ct.len() < MIN_CIPHERTEXT_BYTES || ct.len() > MAX_CIPHERTEXT_BYTES {
            return Err(RelayError::InvalidCiphertext);
        }

        if !self.rooms.contains_key(&frame.room_hash_hex) && self.rooms.len() >= MAX_ROOMS {
            let _ = self.rooms.pop_first();
        }
        self.next_seq = self.next_seq.saturating_add(1);
        frame.seq = self.next_seq;
        let queue = self.rooms.entry(frame.room_hash_hex.clone()).or_default();
        if queue.len() >= MAX_FRAMES_PER_ROOM {
            queue.remove(0);
        }
        queue.push(frame);
        Ok(self.next_seq)
    }
}

/// Validates that non-loopback bind addresses always enforce bearer authentication.
///
/// # Errors
/// Returns [`RelayError::InsecureBindWithoutAuth`] when binding outside loopback without a token.
pub fn validate_bind_policy(bind_addr: &str, auth_token: Option<&str>) -> Result<(), RelayError> {
    let is_loopback = bind_addr
        .parse::<SocketAddr>()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or_else(|_| bind_addr.starts_with("127.0.0.1:") || bind_addr.starts_with("[::1]:"));
    if !is_loopback && auth_token.map(str::trim).unwrap_or("").is_empty() {
        return Err(RelayError::InsecureBindWithoutAuth);
    }
    Ok(())
}

/// Runs the bounded, authenticated newline-delimited JSON zero-knowledge relay TCP listener.
///
/// # Errors
/// Returns `std::io::Error` if policy validation fails or binding the TCP socket fails.
pub async fn serve_tcp(bind_addr: &str, auth_token: Option<String>) -> std::io::Result<()> {
    validate_bind_policy(bind_addr, auth_token.as_deref())
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::PermissionDenied, err))?;

    let listener = TcpListener::bind(bind_addr).await?;
    let relay_state = match auth_token {
        Some(tok) if !tok.trim().is_empty() => ZeroKnowledgeRelay::with_auth_token(tok),
        _ => ZeroKnowledgeRelay::new(),
    };
    let relay = Arc::new(Mutex::new(relay_state));
    let timeout = Duration::from_secs(CONNECTION_IDLE_TIMEOUT_SECS);

    loop {
        let (stream, _) = listener.accept().await?;
        let relay = Arc::clone(&relay);
        tokio::spawn(async move {
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut buf = Vec::with_capacity(1024);

            loop {
                buf.clear();
                let read_result = tokio::time::timeout(timeout, async {
                    let mut limited = (&mut reader).take((MAX_LINE_BYTES + 1) as u64);
                    limited.read_until(b'\n', &mut buf).await
                })
                .await;

                let Ok(Ok(n)) = read_result else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if buf.len() > MAX_LINE_BYTES {
                    let err_resp = RelayResponse::Error {
                        message: format!("frame exceeds {MAX_LINE_BYTES} byte limit"),
                    };
                    if let Ok(encoded) = serde_json::to_string(&err_resp) {
                        let _ = write_half.write_all(encoded.as_bytes()).await;
                        let _ = write_half.write_all(b"\n").await;
                    }
                    break;
                }

                let line = String::from_utf8_lossy(&buf);
                let response = match serde_json::from_str::<RelayEnvelope>(line.trim()) {
                    Ok(env) => match relay.lock() {
                        Ok(mut guard) => guard.handle_envelope(env),
                        Err(_) => RelayResponse::Error {
                            message: "relay state lock unavailable".to_owned(),
                        },
                    },
                    Err(err) => RelayResponse::Error {
                        message: format!("invalid request JSON: {err}"),
                    },
                };
                let Ok(encoded) = serde_json::to_string(&response) else {
                    break;
                };
                if write_half.write_all(encoded.as_bytes()).await.is_err()
                    || write_half.write_all(b"\n").await.is_err()
                {
                    break;
                }
            }
        });
    }
}

fn is_blind_hash(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
