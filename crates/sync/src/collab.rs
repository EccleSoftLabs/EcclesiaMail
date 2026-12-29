//! E2EE **Yjs (`yrs`)** live shared drafting CRDT sync and structurally isolated **Team Notes**.
//!
//! Security invariant: [`TeamNotesStore`] is a completely separate type from [`SharedDraftSession`]
//! and [`OutboundDraftSnapshot`]. Serializing an outbound RFC 5322 email accepts ONLY an
//! [`OutboundDraftSnapshot`] -- never a [`TeamNotesStore`] -- making it structurally impossible
//! for internal Team Notes to leak into outbound email bytes.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yrs::updates::decoder::Decode as _;
use yrs::updates::encoder::Encode as _;
use yrs::{Doc, GetString as _, ReadTxn as _, StateVector, Text as _, Transact as _, Update};

use crate::{SyncError, SyncResult};

/// End-to-end encrypted Yjs CRDT delta frame ready for Zero-Knowledge Relay store-and-forward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCrdtFrame {
    /// Target shared draft identifier (authenticated as AEAD AAD).
    pub draft_id: String,
    /// Key epoch / rotation generation (authenticated as AEAD AAD).
    pub epoch: u32,
    /// Authoring peer identifier.
    pub author_id: String,
    /// Random 24-byte XChaCha20-Poly1305 nonce (base64).
    pub nonce_b64: String,
    /// Encrypted Yjs binary `v1` update payload + Poly1305 tag (base64).
    pub ciphertext_b64: String,
    /// UTC timestamp when the frame was sealed.
    pub created_at: DateTime<Utc>,
}

/// Pure outbound draft snapshot exported from [`SharedDraftSession`].
///
/// Intentionally contains ONLY outbound RFC 5322 email fields (subject, recipients, body)
/// and holds ZERO references to internal [`TeamNotesStore`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDraftSnapshot {
    /// Draft identifier.
    pub draft_id: String,
    /// Sender address.
    pub from: String,
    /// Recipient addresses.
    pub to: Vec<String>,
    /// Collaborative subject text materialized from the Yjs CRDT.
    pub subject: String,
    /// Collaborative body text materialized from the Yjs CRDT.
    pub body_plain: String,
}

impl OutboundDraftSnapshot {
    /// Serializes this outbound draft into a hardened RFC 5322 wire payload.
    ///
    /// Enforces strict header-injection defenses: rejects CR (`\r`), LF (`\n`), NUL (`\0`),
    /// and all ASCII control characters in `from`, `to`, `subject`, and `message_id`, encodes
    /// non-ASCII subjects with RFC 2047 UTF-8 Base64, and never emits a `Bcc:` header.
    ///
    /// Because this method takes only [`OutboundDraftSnapshot`], internal [`TeamNote`] records
    /// from [`TeamNotesStore`] are structurally excluded from outbound MIME serialization.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidInput`] if any header field is empty, malformed, or contains
    /// control characters (CR/LF/NUL injection), or if the body contains NUL bytes.
    pub fn to_rfc5322_bytes(
        &self,
        message_id: &str,
        now_utc: DateTime<Utc>,
    ) -> SyncResult<Vec<u8>> {
        reject_header_controls(&self.from, "From")?;
        if self.from.trim().is_empty() || !self.from.contains('@') {
            return Err(SyncError::InvalidInput(
                "outbound draft From address must be a valid email".to_owned(),
            ));
        }
        if self.to.is_empty() {
            return Err(SyncError::InvalidInput(
                "outbound draft must have at least one To recipient".to_owned(),
            ));
        }
        for rcpt in &self.to {
            reject_header_controls(rcpt, "To")?;
            if rcpt.trim().is_empty() || !rcpt.contains('@') {
                return Err(SyncError::InvalidInput(format!(
                    "outbound draft To address `{rcpt}` is invalid"
                )));
            }
        }
        reject_header_controls(&self.subject, "Subject")?;
        reject_header_controls(message_id, "Message-ID")?;
        if self.body_plain.as_bytes().contains(&0) {
            return Err(SyncError::InvalidInput(
                "outbound draft body must not contain NUL bytes".to_owned(),
            ));
        }

        let inner_id = message_id
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>');
        if inner_id.is_empty()
            || !inner_id.contains('@')
            || inner_id.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(SyncError::InvalidInput(format!(
                "invalid RFC 5322 Message-ID `{message_id}`"
            )));
        }
        let formatted_msg_id = format!("<{inner_id}>");
        let to_header = self
            .to
            .iter()
            .map(|r| r.trim())
            .collect::<Vec<_>>()
            .join(", ");
        let encoded_subject = encode_rfc2047_subject(&self.subject);
        let date_rfc2822 = now_utc.to_rfc2822();
        let normalized_body = self
            .body_plain
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");

        let raw = format!(
            "Date: {date_rfc2822}\r\n\
             Message-ID: {formatted_msg_id}\r\n\
             From: {}\r\n\
             To: {to_header}\r\n\
             Subject: {encoded_subject}\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             {normalized_body}\r\n",
            self.from.trim()
        );
        Ok(raw.into_bytes())
    }
}

fn reject_header_controls(value: &str, header_name: &str) -> SyncResult<()> {
    if let Some(byte) = value.bytes().find(|&b| b < 0x20 || b == 0x7F) {
        return Err(SyncError::InvalidInput(format!(
            "RFC 5322 {header_name} header contains forbidden control character 0x{byte:02X}"
        )));
    }
    Ok(())
}

fn encode_rfc2047_subject(subject: &str) -> String {
    if subject.is_ascii() {
        return subject.to_owned();
    }
    // Split UTF-8 bytes on char boundaries so each `=?UTF-8?B?...?=` word stays <= 75 octets.
    let mut chunks = Vec::new();
    let mut current = String::new();
    for ch in subject.chars() {
        if current.len() + ch.len_utf8() > 42 && !current.is_empty() {
            chunks.push(format!(
                "=?UTF-8?B?{}?=",
                STANDARD.encode(current.as_bytes())
            ));
            current.clear();
        }
        current.push(ch);
    }
    if !current.is_empty() {
        chunks.push(format!(
            "=?UTF-8?B?{}?=",
            STANDARD.encode(current.as_bytes())
        ));
    }
    chunks.join("\r\n ")
}

/// Live shared drafting CRDT document backed by `yrs::Doc` (Yjs v1 wire compatible).
pub struct SharedDraftSession {
    draft_id: String,
    epoch: u32,
    doc: Doc,
}

impl std::fmt::Debug for SharedDraftSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedDraftSession")
            .field("draft_id", &self.draft_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl SharedDraftSession {
    /// Creates a new collaborative Yjs draft session for `draft_id` with a deterministic client ID.
    #[must_use]
    pub fn new(draft_id: impl Into<String>, client_id: u64, epoch: u32) -> Self {
        let doc = Doc::with_client_id(client_id);
        // Pre-initialize shared text roots so concurrent peers converge on the same types.
        let _ = doc.get_or_insert_text("subject");
        let _ = doc.get_or_insert_text("body");
        Self {
            draft_id: draft_id.into(),
            epoch,
            doc,
        }
    }

    /// Returns the shared draft identifier.
    #[must_use]
    pub fn draft_id(&self) -> &str {
        &self.draft_id
    }

    /// Returns the active key rotation epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Inserts UTF-8 text into the shared subject at character offset `index`.
    pub fn insert_subject(&self, index: u32, text: &str) {
        let root = self.doc.get_or_insert_text("subject");
        let mut txn = self.doc.transact_mut();
        root.insert(&mut txn, index, text);
    }

    /// Inserts UTF-8 text into the shared body at character offset `index`.
    pub fn insert_body(&self, index: u32, text: &str) {
        let root = self.doc.get_or_insert_text("body");
        let mut txn = self.doc.transact_mut();
        root.insert(&mut txn, index, text);
    }

    /// Deletes `len` UTF-16/UTF-8 units from the shared body starting at `index`.
    pub fn delete_body(&self, index: u32, len: u32) {
        let root = self.doc.get_or_insert_text("body");
        let mut txn = self.doc.transact_mut();
        root.remove_range(&mut txn, index, len);
    }

    /// Reads the current converged subject text.
    #[must_use]
    pub fn subject_text(&self) -> String {
        let root = self.doc.get_or_insert_text("subject");
        let txn = self.doc.transact();
        root.get_string(&txn)
    }

    /// Reads the current converged body text.
    #[must_use]
    pub fn body_text(&self) -> String {
        let root = self.doc.get_or_insert_text("body");
        let txn = self.doc.transact();
        root.get_string(&txn)
    }

    /// Exports the local Yjs state vector (`v1` binary) for minimal delta sync with another peer.
    #[must_use]
    pub fn encode_state_vector(&self) -> Vec<u8> {
        let txn = self.doc.transact();
        txn.state_vector().encode_v1()
    }

    /// Exports an E2EE [`EncryptedCrdtFrame`] containing all Yjs updates missing from `remote_state_vector`.
    ///
    /// Pass `None` for `remote_state_vector` to export the full document state.
    ///
    /// # Errors
    /// Returns [`SyncError::Parse`] if `remote_state_vector` is invalid, or [`SyncError::Crypto`] on seal failure.
    pub fn export_encrypted_delta(
        &self,
        remote_state_vector: Option<&[u8]>,
        author_id: &str,
        shared_key: &[u8; 32],
        now_utc: DateTime<Utc>,
    ) -> SyncResult<EncryptedCrdtFrame> {
        let sv = match remote_state_vector {
            Some(bytes) => StateVector::decode_v1(bytes)
                .map_err(|err| SyncError::Parse(format!("decode Yjs state vector: {err}")))?,
            None => StateVector::default(),
        };
        let raw_update = {
            let txn = self.doc.transact();
            txn.encode_diff_v1(&sv)
        };

        let cipher = XChaCha20Poly1305::new(shared_key.into());
        let mut nonce_bytes = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let aad = crdt_aad(&self.draft_id, self.epoch);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &raw_update,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SyncError::Crypto("failed to encrypt Yjs CRDT frame".to_owned()))?;

        Ok(EncryptedCrdtFrame {
            draft_id: self.draft_id.clone(),
            epoch: self.epoch,
            author_id: author_id.to_owned(),
            nonce_b64: STANDARD.encode(nonce_bytes),
            ciphertext_b64: STANDARD.encode(ciphertext),
            created_at: now_utc,
        })
    }

    /// Decrypts, authenticates (verifying `draft_id` + `epoch` AAD), and merges an [`EncryptedCrdtFrame`].
    ///
    /// # Errors
    /// Returns [`SyncError::Crypto`] on tampered ciphertext/wrong key/draft mismatch, or [`SyncError::Parse`].
    pub fn apply_encrypted_delta(
        &self,
        frame: &EncryptedCrdtFrame,
        shared_key: &[u8; 32],
    ) -> SyncResult<()> {
        if frame.draft_id != self.draft_id || frame.epoch != self.epoch {
            return Err(SyncError::Crypto(format!(
                "CRDT frame scope mismatch: expected ({}, {}), got ({}, {})",
                self.draft_id, self.epoch, frame.draft_id, frame.epoch
            )));
        }
        let nonce_raw = STANDARD
            .decode(frame.nonce_b64.as_bytes())
            .map_err(|err| SyncError::Parse(format!("crdt nonce base64: {err}")))?;
        if nonce_raw.len() != 24 {
            return Err(SyncError::Parse("crdt nonce must be 24 bytes".to_owned()));
        }
        let ciphertext = STANDARD
            .decode(frame.ciphertext_b64.as_bytes())
            .map_err(|err| SyncError::Parse(format!("crdt ciphertext base64: {err}")))?;

        let cipher = XChaCha20Poly1305::new(shared_key.into());
        let aad = crdt_aad(&self.draft_id, self.epoch);
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce_raw),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                SyncError::Crypto("failed to authenticate/decrypt Yjs CRDT frame".to_owned())
            })?;

        let update = Update::decode_v1(&plaintext)
            .map_err(|err| SyncError::Parse(format!("decode Yjs v1 update: {err}")))?;
        let mut txn = self.doc.transact_mut();
        txn.apply_update(update)
            .map_err(|err| SyncError::Parse(format!("apply Yjs update: {err}")))?;
        Ok(())
    }

    /// Exports an [`OutboundDraftSnapshot`] structurally isolated from internal Team Notes.
    #[must_use]
    pub fn export_outbound_snapshot(&self, from: &str, to: Vec<String>) -> OutboundDraftSnapshot {
        OutboundDraftSnapshot {
            draft_id: self.draft_id.clone(),
            from: from.to_owned(),
            to,
            subject: self.subject_text(),
            body_plain: self.body_text(),
        }
    }
}

fn crdt_aad(draft_id: &str, epoch: u32) -> String {
    format!("ecclesiamail-yrs-v1:{draft_id}:epoch:{epoch}")
}

/// Private internal team discussion note attached to a thread or draft.
///
/// Structurally excluded from [`OutboundDraftSnapshot`] and outbound RFC 5322 serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamNote {
    /// Unique note identifier.
    pub note_id: String,
    /// Owning thread or draft identifier.
    pub scope_id: String,
    /// Teammate author email address.
    pub author_email: String,
    /// Internal-only Markdown/plain comment body.
    pub content: String,
    /// Creation timestamp in UTC.
    pub created_at: DateTime<Utc>,
    /// Mentioned teammate emails (internal notifications only).
    pub mentions: Vec<String>,
}

/// Isolated local store for internal [`TeamNote`] records, never connected to outbound MIME serialization.
#[derive(Debug, Default)]
pub struct TeamNotesStore {
    notes_by_scope: BTreeMap<String, Vec<TeamNote>>,
}

impl TeamNotesStore {
    /// Creates an empty [`TeamNotesStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a new internal [`TeamNote`] to `scope_id` (thread or draft ID).
    pub fn add_note(
        &mut self,
        scope_id: impl Into<String>,
        author_email: impl Into<String>,
        content: impl Into<String>,
        mentions: Vec<String>,
        created_at: DateTime<Utc>,
    ) -> TeamNote {
        let scope = scope_id.into();
        let note = TeamNote {
            note_id: Uuid::new_v4().to_string(),
            scope_id: scope.clone(),
            author_email: author_email.into(),
            content: content.into(),
            created_at,
            mentions,
        };
        self.notes_by_scope
            .entry(scope)
            .or_default()
            .push(note.clone());
        note
    }

    /// Returns all internal team notes for `scope_id` in chronological order.
    #[must_use]
    pub fn notes_for_scope(&self, scope_id: &str) -> &[TeamNote] {
        self.notes_by_scope
            .get(scope_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Deletes a specific note by `scope_id` and `note_id`, returning `true` if removed.
    pub fn remove_note(&mut self, scope_id: &str, note_id: &str) -> bool {
        let Some(list) = self.notes_by_scope.get_mut(scope_id) else {
            return false;
        };
        let before = list.len();
        list.retain(|n| n.note_id != note_id);
        list.len() != before
    }
}
