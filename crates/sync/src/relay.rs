//! **Zero-Knowledge Relay** protocol (`ecclesiamail-relay`):
//! - Blind `UIDNEXT` mobile wakeup push envelopes containing ZERO credentials, subjects, or bodies.
//! - E2EE store-and-forward CRDT frame relay queue for offline teammates with TTL expiration.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{SyncError, SyncResult};

/// Default TTL for store-and-forward E2EE CRDT frames on the relay (14 days).
pub const DEFAULT_RELAY_FRAME_TTL_SECS: i64 = 14 * 86_400;

/// Blind watcher registration sent by a device to the Zero-Knowledge Relay.
///
/// Contains ONLY salted hashes of account and mailbox identifiers plus an opaque push token
/// -- never email addresses, passwords, OAuth tokens, or message bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidNextWatchRegistration {
    /// Salted SHA-256 hex digest of account identity.
    pub account_hash: String,
    /// Salted SHA-256 hex digest of watched mailbox name.
    pub mailbox_hash: String,
    /// Last known `UIDNEXT` observed by the device.
    pub last_uid_next: u64,
    /// Opaque mobile push gateway handle (APNs / FCM device token).
    pub device_push_token: String,
}

/// Plaintext payload sealed inside a [`BlindPushEnvelope`].
///
/// Even if decrypted, contains strictly numeric `uid_next` wakeup metadata -- zero email content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindWakeupPayload {
    /// Salted account hash matching registration.
    pub account_hash: String,
    /// Salted mailbox hash matching registration.
    pub mailbox_hash: String,
    /// Newly observed monotonic `UIDNEXT` triggering a direct client delta fetch.
    pub uid_next: u64,
    /// Relay observation timestamp in UTC.
    pub observed_at: DateTime<Utc>,
}

/// Authenticated encrypted silent wakeup envelope delivered by the Zero-Knowledge Relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindPushEnvelope {
    /// Envelope schema version (`1`).
    pub version: u8,
    /// Salted account routing hash (used solely to route the push notification).
    pub account_hash: String,
    /// Random 24-byte XChaCha20-Poly1305 nonce (base64).
    pub nonce_b64: String,
    /// Ciphertext + Poly1305 tag encrypting [`BlindWakeupPayload`] (base64).
    pub ciphertext_b64: String,
}

/// Computes a salted domain-separated SHA-256 hex hash so raw account/mailbox names never hit the relay.
#[must_use]
pub fn blind_identifier_hash(domain_tag: &str, salt: &[u8], value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain_tag.as_bytes());
    hasher.update(b":");
    hasher.update(salt);
    hasher.update(b":");
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Seals a [`BlindWakeupPayload`] into an authenticated [`BlindPushEnvelope`] using XChaCha20-Poly1305.
///
/// # Errors
/// Returns [`SyncError::Crypto`] or [`SyncError::Parse`] on serialization/encryption failure.
pub fn seal_blind_push_envelope(
    payload: &BlindWakeupPayload,
    device_key: &[u8; 32],
) -> SyncResult<BlindPushEnvelope> {
    let plaintext = serde_json::to_vec(payload)
        .map_err(|err| SyncError::Parse(format!("serialize wakeup payload: {err}")))?;
    let cipher = XChaCha20Poly1305::new(device_key.into());
    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = format!("ecclesiamail-blind-push-v1:{}", payload.account_hash);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SyncError::Crypto("failed to seal blind push envelope".to_owned()))?;
    Ok(BlindPushEnvelope {
        version: 1,
        account_hash: payload.account_hash.clone(),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(ciphertext),
    })
}

/// Opens and authenticates a [`BlindPushEnvelope`] on the receiving device.
///
/// # Errors
/// Returns [`SyncError::Crypto`] on tampering or wrong key, or [`SyncError::Parse`] on malformed data.
pub fn open_blind_push_envelope(
    envelope: &BlindPushEnvelope,
    device_key: &[u8; 32],
) -> SyncResult<BlindWakeupPayload> {
    if envelope.version != 1 {
        return Err(SyncError::Parse(format!(
            "unsupported blind push envelope version {}",
            envelope.version
        )));
    }
    let nonce_raw = STANDARD
        .decode(envelope.nonce_b64.as_bytes())
        .map_err(|err| SyncError::Parse(format!("blind push nonce base64: {err}")))?;
    if nonce_raw.len() != 24 {
        return Err(SyncError::Parse(
            "blind push nonce must be 24 bytes".to_owned(),
        ));
    }
    let ciphertext = STANDARD
        .decode(envelope.ciphertext_b64.as_bytes())
        .map_err(|err| SyncError::Parse(format!("blind push ciphertext base64: {err}")))?;

    let cipher = XChaCha20Poly1305::new(device_key.into());
    let aad = format!("ecclesiamail-blind-push-v1:{}", envelope.account_hash);
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_raw),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SyncError::Crypto("blind push envelope authentication failed".to_owned()))?;
    serde_json::from_slice(&plaintext)
        .map_err(|err| SyncError::Parse(format!("deserialize wakeup payload: {err}")))
}

/// Opaque end-to-end encrypted CRDT update frame stored and forwarded by the Zero-Knowledge Relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCrdtFrame {
    /// Monotonic relay-assigned sequence number within `channel_id`.
    pub seq: u64,
    /// Opaque channel/draft hash (relay cannot infer document title or participants).
    pub channel_id: String,
    /// Sender peer identifier hash.
    pub sender_id: String,
    /// Base64-encoded 24-byte AEAD nonce.
    pub nonce_b64: String,
    /// Base64-encoded opaque ciphertext (e.g., encrypted Yjs binary update).
    pub ciphertext_b64: String,
    /// UTC timestamp when accepted by the relay.
    pub stored_at: DateTime<Utc>,
    /// UTC timestamp after which the relay purges this frame.
    pub expires_at: DateTime<Utc>,
}

/// In-memory Zero-Knowledge Relay store-and-forward coordinator for both `UIDNEXT` watchers
/// and E2EE CRDT frames.
#[derive(Debug, Default)]
pub struct ZeroKnowledgeRelayStore {
    watchers: BTreeMap<(String, String), UidNextWatchRegistration>,
    channels: BTreeMap<String, Vec<RelayCrdtFrame>>,
    next_seq: BTreeMap<String, u64>,
}

impl ZeroKnowledgeRelayStore {
    /// Creates an empty [`ZeroKnowledgeRelayStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates a blind `UIDNEXT` watcher.
    pub fn register_watcher(&mut self, reg: UidNextWatchRegistration) {
        self.watchers
            .insert((reg.account_hash.clone(), reg.mailbox_hash.clone()), reg);
    }

    /// Evaluates a newly observed `UIDNEXT`; emits a sealed [`BlindPushEnvelope`] strictly when
    /// `observed_uid_next > last_uid_next`, returning `Ok(None)` when unchanged.
    ///
    /// # Errors
    /// Returns [`SyncError::NotFound`] if the watcher is unregistered, or [`SyncError::Crypto`].
    pub fn check_uid_next_and_seal(
        &mut self,
        account_hash: &str,
        mailbox_hash: &str,
        observed_uid_next: u64,
        observed_at: DateTime<Utc>,
        device_key: &[u8; 32],
    ) -> SyncResult<Option<BlindPushEnvelope>> {
        let key = (account_hash.to_owned(), mailbox_hash.to_owned());
        let reg = self
            .watchers
            .get_mut(&key)
            .ok_or_else(|| SyncError::NotFound("blind watcher not registered".to_owned()))?;
        if observed_uid_next <= reg.last_uid_next {
            return Ok(None);
        }
        reg.last_uid_next = observed_uid_next;
        let payload = BlindWakeupPayload {
            account_hash: account_hash.to_owned(),
            mailbox_hash: mailbox_hash.to_owned(),
            uid_next: observed_uid_next,
            observed_at,
        };
        let env = seal_blind_push_envelope(&payload, device_key)?;
        Ok(Some(env))
    }

    /// Stores an opaque E2EE CRDT frame for offline teammates and assigns a monotonic sequence number.
    pub fn enqueue_crdt_frame(
        &mut self,
        channel_id: impl Into<String>,
        sender_id: impl Into<String>,
        nonce_b64: impl Into<String>,
        ciphertext_b64: impl Into<String>,
        now_utc: DateTime<Utc>,
        ttl_secs: i64,
    ) -> RelayCrdtFrame {
        let channel = channel_id.into();
        let seq_counter = self.next_seq.entry(channel.clone()).or_insert(0);
        *seq_counter += 1;
        let seq = *seq_counter;
        let ttl = if ttl_secs <= 0 {
            DEFAULT_RELAY_FRAME_TTL_SECS
        } else {
            ttl_secs
        };
        let frame = RelayCrdtFrame {
            seq,
            channel_id: channel.clone(),
            sender_id: sender_id.into(),
            nonce_b64: nonce_b64.into(),
            ciphertext_b64: ciphertext_b64.into(),
            stored_at: now_utc,
            expires_at: now_utc + chrono::Duration::seconds(ttl),
        };
        self.channels
            .entry(channel)
            .or_default()
            .push(frame.clone());
        frame
    }

    /// Fetches all non-expired E2EE frames for `channel_id` strictly after `after_seq`.
    #[must_use]
    pub fn fetch_frames_since(
        &self,
        channel_id: &str,
        after_seq: u64,
        now_utc: DateTime<Utc>,
    ) -> Vec<RelayCrdtFrame> {
        self.channels
            .get(channel_id)
            .map(|list| {
                list.iter()
                    .filter(|f| f.seq > after_seq && f.expires_at > now_utc)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Purges all expired frames across every channel, returning the count removed.
    pub fn purge_expired(&mut self, now_utc: DateTime<Utc>) -> usize {
        let mut removed = 0usize;
        for frames in self.channels.values_mut() {
            let before = frames.len();
            frames.retain(|f| f.expires_at > now_utc);
            removed += before - frames.len();
        }
        removed
    }
}
