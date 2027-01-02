//! Dual-writer WAL SQLite/SQLCipher pool with `UI_MUTATION_WRITER` preemption.
//!
//! Separates interactive UI mutations (`UI_MUTATION_WRITER`) from background protocol ingestion
//! (`INGESTION_WRITER`). Bulk ingestion commits in bounded chunks (`<= 50` rows and `<= 20 ms`)
//! and yields immediately whenever a UI writer is pending so user triage actions commit in
//! single-digit milliseconds even under heavy sync load.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use ecclesiamail_core::{
    AccountId, AccountRecord, AttachmentId, AttachmentMeta, BlobHash, CanonicalMessageId,
    ContactId, EmailAddress, EventId, MailboxId, MailboxLink, MailboxRecord, MailboxRole,
    MessageFlags, MessageId, MessageRecord, MutationId, ProviderKind, Rule, RuleId, SenderDecision,
    StreamCategory, ThreadId, ThreadSummary,
};
use ecclesiamail_crypto::SecretKeyBytes;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params, params_from_iter};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::schema::{
    CachedDbCrypto, StoreError, apply_connection_pragmas, initialize_vault_schema,
    keyed_lookup_token_cached, open_column_cached, open_string_cached, read_schema_version,
    seal_column_cached, seal_string_cached, verify_existing_vault_key,
};

/// Maximum rows committed per `INGESTION_WRITER` chunk before checking UI preemption.
pub const INGESTION_CHUNK_MAX_ROWS: usize = 50;

/// Maximum wall-clock duration in milliseconds per `INGESTION_WRITER` chunk.
pub const INGESTION_CHUNK_MAX_MS: u64 = 20;

/// Default local tombstone retention period (30 days in milliseconds) preventing zombie resurrections.
pub const DEFAULT_TOMBSTONE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1_000;

const READER_POOL_SIZE: usize = 4;
const SQLITE_IN_CHUNK_SIZE: usize = 500;

/// Statistics reported by [`VaultPool::ingest_batch_chunked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IngestStats {
    /// Total number of messages inserted or deduplicated.
    pub messages_upserted: usize,
    /// Number of bounded WAL transactions committed.
    pub chunks_committed: usize,
    /// Number of times `INGESTION_WRITER` yielded to a preempting `UI_MUTATION_WRITER`.
    pub preemption_yields: usize,
}

/// Summary returned by [`VaultPool::prune_external_messages_older_than`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalRetentionPruneReport {
    /// Local message identifiers removed from SQLite.
    pub pruned_message_ids: Vec<MessageId>,
    /// Number of threads that became empty and were deleted.
    pub pruned_thread_count: usize,
    /// Content-addressed blob hashes no longer referenced by any message or attachment.
    pub unreferenced_blob_hashes: Vec<BlobHash>,
}

/// Paginated query specification for virtualized thread lists (`120Hz` scrolling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadListQuery {
    /// Account whose threads should be queried.
    pub account_id: AccountId,
    /// Optional mailbox/label filter joined through `message_mailboxes`.
    pub mailbox_id: Option<MailboxId>,
    /// Optional Stream Tab category filter (`All` matches every stream when `None`).
    pub stream_category: Option<StreamCategory>,
    /// Maximum thread rows to return.
    pub limit: usize,
    /// Row offset into the sorted thread list.
    pub offset: usize,
}

/// Category of local deletion or state-latch tombstone preventing remote sync resurrection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneKind {
    /// Message was deleted or expunged locally.
    Deleted,
    /// Message was archived locally and must not pop back into Inbox unread.
    Archived,
    /// Message was explicitly marked read locally (prevents zombie unread resurrection).
    MarkedRead,
}

impl TombstoneKind {
    /// Returns the canonical database string for this tombstone kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Archived => "archived",
            Self::MarkedRead => "marked_read",
        }
    }
}

/// Offline mutation waiting in `mutation_queue` with `canonical_msg_id` rollover resilience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedMutation {
    /// Unique mutation identifier.
    pub id: MutationId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Canonical message ID surviving server `UIDVALIDITY` resets.
    pub canonical_msg_id: CanonicalMessageId,
    /// Optional target mailbox identifier.
    pub mailbox_id: Option<MailboxId>,
    /// Optional last-known server UID in `mailbox_id`.
    pub remote_uid: Option<u32>,
    /// Operation tag (for example `set_flags`, `move_mailbox`, `delete`, `send`).
    pub op_kind: String,
    /// Encrypted-at-rest JSON or binary payload bytes.
    pub payload: Vec<u8>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: i64,
    /// Lease expiration timestamp in Unix milliseconds (`0` means immediately eligible).
    pub leased_until_ms: i64,
    /// Number of lease attempts made so far.
    pub attempt_count: u32,
}

/// Internal team note record stored in `team_notes` (structurally isolated from outbound MIME).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamNoteRecord {
    /// Unique note identifier.
    pub id: String,
    /// Associated thread identifier.
    pub thread_id: ThreadId,
    /// Author email address or display handle.
    pub author: String,
    /// Decrypted note body.
    pub body: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: i64,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at_ms: i64,
}

/// Persisted AEAD-encrypted composer draft stored in `drafts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftRecord {
    /// Unique draft identifier.
    pub id: String,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Optional thread identifier when replying or forwarding.
    pub thread_id: Option<ThreadId>,
    /// Draft subject line (AEAD-encrypted at rest).
    pub subject: String,
    /// Primary recipients (AEAD-encrypted at rest).
    pub to: Vec<EmailAddress>,
    /// Carbon-copy recipients (AEAD-encrypted at rest).
    pub cc: Vec<EmailAddress>,
    /// Blind carbon-copy recipients (AEAD-encrypted at rest).
    pub bcc: Vec<EmailAddress>,
    /// Plain-text draft body (AEAD-encrypted at rest).
    pub body_plain: String,
    /// Optional HTML draft body (AEAD-encrypted at rest).
    pub body_html: Option<String>,
    /// Serialized attachment metadata or blob hashes (AEAD-encrypted at rest).
    pub attachment_refs: Vec<String>,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at_ms: i64,
}

/// Persisted AEAD-encrypted reusable text snippet stored in `snippets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetRecord {
    /// Unique snippet identifier.
    pub id: String,
    /// Slash-command trigger key (for example `intro`).
    pub trigger_key: String,
    /// Human-readable snippet title (AEAD-encrypted at rest).
    pub title: String,
    /// Snippet expansion text (AEAD-encrypted at rest).
    pub body: String,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at_ms: i64,
}

/// Persisted AEAD-encrypted calendar event stored in `calendar_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEventRecord {
    /// Unique local event identifier.
    pub id: EventId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// CalDAV calendar collection path or local calendar name.
    pub calendar_href: String,
    /// RFC 5545 `UID`.
    pub uid: String,
    /// Event start timestamp in Unix milliseconds.
    pub start_ms: i64,
    /// Event end timestamp in Unix milliseconds.
    pub end_ms: i64,
    /// Optional CalDAV `ETag`.
    pub etag: Option<String>,
    /// Raw RFC 5545 iCalendar payload (AEAD-encrypted at rest).
    pub ics_payload: String,
}

/// Persisted AEAD-encrypted contact record stored in `contacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    /// Unique contact identifier.
    pub id: ContactId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Display name (AEAD-encrypted at rest).
    pub display_name: String,
    /// Primary email address (AEAD-encrypted at rest, indexed by keyed HMAC).
    pub email: String,
    /// Optional CardDAV `ETag`.
    pub etag: Option<String>,
    /// Raw RFC 6350 vCard payload (AEAD-encrypted at rest).
    pub vcard_payload: String,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct DraftRecipientsBundle {
    to: Vec<EmailAddress>,
    cc: Vec<EmailAddress>,
    bcc: Vec<EmailAddress>,
}

struct PreemptGate {
    ui_pending: AtomicUsize,
    wait_lock: Mutex<()>,
    wait_cv: Condvar,
}

impl PreemptGate {
    fn new() -> Self {
        Self {
            ui_pending: AtomicUsize::new(0),
            wait_lock: Mutex::new(()),
            wait_cv: Condvar::new(),
        }
    }

    fn enter_ui(&self) -> UiPreemptGuard<'_> {
        self.ui_pending.fetch_add(1, Ordering::AcqRel);
        UiPreemptGuard { gate: self }
    }

    fn is_ui_active(&self) -> bool {
        self.ui_pending.load(Ordering::Acquire) > 0
    }

    fn wait_while_ui_active(&self) -> bool {
        if !self.is_ui_active() {
            return false;
        }
        let mut yielded = false;
        if let Ok(mut guard) = self.wait_lock.lock() {
            while self.is_ui_active() {
                yielded = true;
                match self.wait_cv.wait_timeout(guard, Duration::from_millis(2)) {
                    Ok((g, _)) => guard = g,
                    Err(_) => break,
                }
            }
        }
        yielded
    }
}

struct UiPreemptGuard<'a> {
    gate: &'a PreemptGate,
}

impl Drop for UiPreemptGuard<'_> {
    fn drop(&mut self) {
        if self.gate.ui_pending.fetch_sub(1, Ordering::AcqRel) == 1
            && let Ok(_guard) = self.gate.wait_lock.lock()
        {
            self.gate.wait_cv.notify_all();
        }
    }
}

/// Dual-writer WAL connection pool backed by an encrypted SQLite/SQLCipher database.
pub struct VaultPool {
    db_path: PathBuf,
    vault_key: SecretKeyBytes,
    crypto: CachedDbCrypto,
    ui_writer: Mutex<Connection>,
    ingestion_writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
    gate: PreemptGate,
}

impl std::fmt::Debug for VaultPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultPool")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl VaultPool {
    /// Opens or initializes an encrypted [`VaultPool`] at `db_path` using `vault_key`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidVaultKey`] if `db_path` already exists with a different key,
    /// or [`StoreError::Sqlite`] / [`StoreError::Io`] on filesystem or SQLite errors.
    pub fn open(db_path: impl AsRef<Path>, vault_key: &SecretKeyBytes) -> Result<Self, StoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(feature = "sqlcipher")]
        migrate_plaintext_sqlite_to_sqlcipher(&db_path, vault_key)?;

        let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;

        let ui_conn = Connection::open_with_flags(&db_path, rw_flags)?;
        initialize_vault_schema(&ui_conn, vault_key)?;

        let ingestion_conn = Connection::open_with_flags(&db_path, rw_flags)?;
        apply_connection_pragmas(&ingestion_conn, vault_key)?;
        verify_existing_vault_key(&ingestion_conn, vault_key)?;

        let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        // Pre-open a single reader connection at cold start; `with_reader` lazily grows up to
        // `READER_POOL_SIZE` under concurrent read bursts to keep startup latency and RAM lean.
        let mut reader_conns = Vec::with_capacity(READER_POOL_SIZE);
        let reader = Connection::open_with_flags(&db_path, ro_flags)?;
        apply_connection_pragmas(&reader, vault_key)?;
        verify_existing_vault_key(&reader, vault_key)?;
        reader_conns.push(reader);

        let crypto = CachedDbCrypto::new(vault_key)?;

        Ok(Self {
            db_path,
            vault_key: vault_key.clone(),
            crypto,
            ui_writer: Mutex::new(ui_conn),
            ingestion_writer: Mutex::new(ingestion_conn),
            readers: Mutex::new(reader_conns),
            gate: PreemptGate::new(),
        })
    }

    /// Returns the filesystem path of the SQLite/SQLCipher database.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the active relational schema version stored in `vault_meta`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or integrity error.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        self.with_reader(read_schema_version)
    }

    /// Inserts or updates a mail account with AEAD-encrypted display name, email, and optional
    /// OAuth/password credentials payload.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn upsert_account(
        &self,
        account: &AccountRecord,
        credentials_plaintext: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let display_name_enc = seal_string_cached(
            &self.crypto,
            "accounts",
            account.id.as_str(),
            "display_name_enc",
            &account.display_name,
        )?;
        let email_enc = seal_string_cached(
            &self.crypto,
            "accounts",
            account.id.as_str(),
            "email_enc",
            &account.email,
        )?;
        let email_token =
            keyed_lookup_token_cached(&self.crypto, "accounts-email", &account.email)?;
        let cred_enc = match credentials_plaintext {
            Some(bytes) => Some(seal_column_cached(
                &self.crypto,
                "accounts",
                account.id.as_str(),
                "credentials_enc",
                bytes,
            )?),
            None => None,
        };
        tx.prepare(
            "INSERT INTO accounts
                (id, display_name, email, display_name_enc, email_enc, provider, is_default,
                 credentials_enc, created_at_ms)
             VALUES (?1, '', ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               display_name = '',
               email = excluded.email,
               display_name_enc = excluded.display_name_enc,
               email_enc = excluded.email_enc,
               provider = excluded.provider,
               is_default = excluded.is_default,
               credentials_enc = COALESCE(excluded.credentials_enc, accounts.credentials_enc)",
        )?
        .execute(params![
            account.id.as_str(),
            email_token,
            display_name_enc,
            email_enc,
            account.provider.as_str(),
            i64::from(account.is_default),
            cred_enc,
            account.created_at_ms
        ])?;
        tx.commit()?;
        Ok(())
    }

    /// Reads and decrypts the stored OAuth/password credentials secret for `account_id` into
    /// zeroizing memory.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_account_credentials(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.with_reader(|conn| {
            let raw: Option<Option<Vec<u8>>> = conn
                .prepare("SELECT credentials_enc FROM accounts WHERE id = ?1")?
                .query_row(params![account_id.as_str()], |r| r.get(0))
                .optional()?;
            match raw.flatten() {
                Some(blob) => {
                    let pt = open_column_cached(
                        &self.crypto,
                        "accounts",
                        account_id.as_str(),
                        "credentials_enc",
                        &blob,
                    )?;
                    Ok(Some(Zeroizing::new(pt)))
                }
                None => Ok(None),
            }
        })
    }

    /// Lists all configured accounts sorted by default flag descending, then creation time.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database, decryption, or enum parsing failure.
    pub fn list_accounts(&self) -> Result<Vec<AccountRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, display_name, email, display_name_enc, email_enc, provider, is_default,
                        created_at_ms
                 FROM accounts
                 ORDER BY is_default DESC, created_at_ms ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (
                    id,
                    legacy_display_name,
                    legacy_email,
                    display_name_enc,
                    email_enc,
                    provider_str,
                    is_default,
                    created_at_ms,
                ) = item?;
                let display_name = match display_name_enc {
                    Some(blob) => open_string_cached(
                        &self.crypto,
                        "accounts",
                        &id,
                        "display_name_enc",
                        &blob,
                    )?,
                    None => legacy_display_name,
                };
                let email = match email_enc {
                    Some(blob) => {
                        open_string_cached(&self.crypto, "accounts", &id, "email_enc", &blob)?
                    }
                    None => legacy_email,
                };
                let provider = ProviderKind::from_str(&provider_str)
                    .map_err(|e| StoreError::Integrity(e.to_string()))?;
                out.push(AccountRecord {
                    id: AccountId::new(id),
                    display_name,
                    email,
                    provider,
                    is_default: is_default != 0,
                    created_at_ms,
                });
            }
            Ok(out)
        })
    }

    /// Removes an account and all cascading mailboxes, messages, threads, and queued mutations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_account(&self, account_id: &AccountId) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM accounts WHERE id = ?1",
            params![account_id.as_str()],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Inserts or updates a mailbox or server label record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn upsert_mailbox(&self, mailbox: &MailboxRecord) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO mailboxes
                (id, account_id, name, remote_name, role, uid_validity, highest_mod_seq, total_count, unread_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                remote_name = excluded.remote_name,
                role = excluded.role,
                uid_validity = excluded.uid_validity,
                highest_mod_seq = excluded.highest_mod_seq,
                total_count = excluded.total_count,
                unread_count = excluded.unread_count",
            params![
                mailbox.id.as_str(),
                mailbox.account_id.as_str(),
                &mailbox.name,
                &mailbox.remote_name,
                mailbox.role.as_str(),
                mailbox.uid_validity.map(i64::from),
                mailbox.highest_mod_seq.and_then(|v| i64::try_from(v).ok()),
                i64::from(mailbox.total_count),
                i64::from(mailbox.unread_count),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all mailboxes belonging to `account_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_mailboxes(&self, account_id: &AccountId) -> Result<Vec<MailboxRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, name, remote_name, role, uid_validity, highest_mod_seq, total_count, unread_count
                 FROM mailboxes
                 WHERE account_id = ?1
                 ORDER BY role ASC, name ASC",
            )?;
            let rows = stmt.query_map(params![account_id.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (
                    id,
                    acct,
                    name,
                    remote_name,
                    role_str,
                    uid_validity,
                    highest_mod_seq,
                    total_count,
                    unread_count,
                ) = item?;
                let role = MailboxRole::from_str(&role_str)
                    .map_err(|e| StoreError::Integrity(e.to_string()))?;
                out.push(MailboxRecord {
                    id: MailboxId::new(id),
                    account_id: AccountId::new(acct),
                    name,
                    remote_name,
                    role,
                    uid_validity: uid_validity.and_then(|v| u32::try_from(v).ok()),
                    highest_mod_seq: highest_mod_seq.and_then(|v| u64::try_from(v).ok()),
                    total_count: u32::try_from(total_count).unwrap_or(0),
                    unread_count: u32::try_from(unread_count).unwrap_or(0),
                });
            }
            Ok(out)
        })
    }

    /// Upserts a single message deduplicated by `(account_id, canonical_msg_id)` and links it
    /// to all supplied mailboxes/labels inside `message_mailboxes`.
    ///
    /// Returns the canonical stored [`MessageId`] (reusing the existing row ID when deduplicating
    /// multi-label Gmail or multi-mailbox JMAP copies).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn upsert_message_with_labels(
        &self,
        msg: &MessageRecord,
        links: &[MailboxLink],
    ) -> Result<MessageId, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored_id = upsert_message_tx(&tx, &self.crypto, msg, links)?;
        refresh_thread_summary_tx(&tx, &self.crypto, &msg.thread_id)?;
        tx.commit()?;
        Ok(stored_id)
    }

    /// Bulk-ingests messages on `INGESTION_WRITER` in bounded chunks (`<= 50` rows and `<= 20 ms`),
    /// yielding whenever `UI_MUTATION_WRITER` signals preemption.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn ingest_batch_chunked(
        &self,
        batch: &[(MessageRecord, Vec<MailboxLink>)],
    ) -> Result<IngestStats, StoreError> {
        let mut stats = IngestStats::default();
        if batch.is_empty() {
            return Ok(stats);
        }

        let mut cursor = 0usize;
        let max_chunk_dur = Duration::from_millis(INGESTION_CHUNK_MAX_MS);

        while cursor < batch.len() {
            if self.gate.wait_while_ui_active() {
                stats.preemption_yields += 1;
            }

            let mut conn = self
                .ingestion_writer
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            let chunk_start = Instant::now();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut touched_threads: HashSet<ThreadId> = HashSet::new();
            let mut rows_in_chunk = 0usize;

            while cursor < batch.len() && rows_in_chunk < INGESTION_CHUNK_MAX_ROWS {
                if rows_in_chunk > 0
                    && (self.gate.is_ui_active() || chunk_start.elapsed() >= max_chunk_dur)
                {
                    break;
                }
                let (msg, links) = &batch[cursor];
                let _ = upsert_message_tx(&tx, &self.crypto, msg, links)?;
                touched_threads.insert(msg.thread_id.clone());
                cursor += 1;
                rows_in_chunk += 1;
                stats.messages_upserted += 1;
            }

            for thread_id in touched_threads {
                refresh_thread_summary_tx(&tx, &self.crypto, &thread_id)?;
            }

            tx.commit()?;
            drop(conn);
            stats.chunks_committed += 1;

            if self.gate.is_ui_active() {
                std::thread::yield_now();
            }
        }

        Ok(stats)
    }

    /// Updates message flags on the high-priority `UI_MUTATION_WRITER`, preempting background sync.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] if `message_id` does not exist.
    pub fn ui_update_message_flags(
        &self,
        message_id: &MessageId,
        add: MessageFlags,
        remove: MessageFlags,
    ) -> Result<MessageFlags, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let row: Option<(i64, String)> = tx
            .prepare("SELECT flags, thread_id FROM messages WHERE id = ?1")?
            .query_row(params![message_id.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;

        let Some((raw_flags, thread_id)) = row else {
            return Err(StoreError::NotFound(message_id.as_str().to_owned()));
        };

        let mut flags = MessageFlags::from_bits_truncate(u32::try_from(raw_flags).unwrap_or(0));
        flags.insert(add);
        flags.remove(remove);

        tx.prepare("UPDATE messages SET flags = ?1 WHERE id = ?2")?
            .execute(params![i64::from(flags.bits()), message_id.as_str()])?;
        refresh_thread_summary_tx(&tx, &self.crypto, &ThreadId::new(thread_id))?;
        tx.commit()?;
        Ok(flags)
    }

    /// Updates the encrypted preview snippet of `message_id` and refreshes its thread summary
    /// inside a single `UI_MUTATION_WRITER` immediate transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn update_message_snippet(
        &self,
        message_id: &MessageId,
        thread_id: &ThreadId,
        snippet: &str,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let snippet_enc = seal_string_cached(
            &self.crypto,
            "messages",
            message_id.as_str(),
            "snippet_enc",
            snippet,
        )?;
        tx.prepare("UPDATE messages SET snippet_enc = ?1 WHERE id = ?2")?
            .execute(params![snippet_enc, message_id.as_str()])?;
        refresh_thread_summary_tx(&tx, &self.crypto, thread_id)?;
        tx.commit()?;
        Ok(())
    }

    /// Marks every unseen message in `thread_id` as [`MessageFlags::SEEN`], records
    /// [`TombstoneKind::MarkedRead`] tombstones at `now_ms`, and refreshes the thread summary
    /// inside a single `UI_MUTATION_WRITER` immediate transaction.
    ///
    /// Returns the number of previously unseen messages updated.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn ui_mark_thread_read(
        &self,
        thread_id: &ThreadId,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let seen_bit = i64::from(MessageFlags::SEEN.bits());

        let unseen: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT account_id, canonical_msg_id
                 FROM messages
                 WHERE thread_id = ?1 AND (flags & ?2) = 0",
            )?;
            let rows = stmt.query_map(params![thread_id.as_str(), seen_bit], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(item?);
            }
            out
        };

        if unseen.is_empty() {
            tx.commit()?;
            return Ok(0);
        }

        let updated = tx
            .prepare(
                "UPDATE messages
                 SET flags = flags | ?1
                 WHERE thread_id = ?2 AND (flags & ?1) = 0",
            )?
            .execute(params![seen_bit, thread_id.as_str()])?;

        let expires_at_ms = now_ms.saturating_add(DEFAULT_TOMBSTONE_TTL_MS);
        {
            let mut tomb_stmt = tx.prepare(
                "INSERT INTO local_tombstones
                    (account_id, canonical_msg_id, tombstone_kind, created_at_ms, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_id, canonical_msg_id, tombstone_kind) DO UPDATE SET
                    created_at_ms = excluded.created_at_ms,
                    expires_at_ms = excluded.expires_at_ms",
            )?;
            for (account_id, canonical_msg_id) in &unseen {
                tomb_stmt.execute(params![
                    account_id,
                    canonical_msg_id,
                    TombstoneKind::MarkedRead.as_str(),
                    now_ms,
                    expires_at_ms,
                ])?;
            }
        }

        refresh_thread_summary_tx(&tx, &self.crypto, thread_id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Moves a message between mailboxes on `UI_MUTATION_WRITER`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn ui_move_message(
        &self,
        message_id: &MessageId,
        from_mailbox: Option<&MailboxId>,
        to_mailbox: &MailboxId,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if let Some(from_mb) = from_mailbox {
            tx.execute(
                "DELETE FROM message_mailboxes WHERE message_id = ?1 AND mailbox_id = ?2",
                params![message_id.as_str(), from_mb.as_str()],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO message_mailboxes (message_id, mailbox_id, remote_uid, mod_seq)
             VALUES (?1, ?2, NULL, NULL)",
            params![message_id.as_str(), to_mailbox.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Permanently deletes a message and all of its mailbox links and attachment metadata on
    /// `UI_MUTATION_WRITER` (used for Empty Trash, Empty Spam, and draft replacement).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn ui_delete_message_permanently(
        &self,
        message_id: &MessageId,
    ) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM message_mailboxes WHERE message_id = ?1",
            params![message_id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM attachments WHERE message_id = ?1",
            params![message_id.as_str()],
        )?;
        let deleted = tx.execute(
            "DELETE FROM messages WHERE id = ?1",
            params![message_id.as_str()],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Removes only the single `(message_id, mailbox_id)` link without deleting the message or
    /// its links in other mailboxes (used when purging Trash/Spam on multi-label threads).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn ui_unlink_message_from_mailbox(
        &self,
        message_id: &MessageId,
        mailbox_id: &MailboxId,
    ) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let removed = tx.execute(
            "DELETE FROM message_mailboxes WHERE message_id = ?1 AND mailbox_id = ?2",
            params![message_id.as_str(), mailbox_id.as_str()],
        )?;
        tx.commit()?;
        Ok(removed > 0)
    }

    /// Prunes locally cached external-account messages older than `cutoff_ms` from SQLite while
    /// preserving all `LocalOnly` account mail, starred (`FLAGGED`) messages, drafts, and outbox
    /// messages. Never modifies remote mail servers.
    ///
    /// Empty threads are removed cleanly and partially pruned threads have their summaries
    /// recomputed atomically. Returns the deleted [`MessageId`]s and any now-unreferenced
    /// [`BlobHash`]es ready for batched scrubbing from [`crate::BlobStore`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or column re-encryption failure.
    pub fn prune_external_messages_older_than(
        &self,
        cutoff_ms: i64,
    ) -> Result<LocalRetentionPruneReport, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let protected_flags = i64::from((MessageFlags::FLAGGED | MessageFlags::DRAFT).bits());
        let candidates: Vec<(String, String, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT m.id, m.thread_id, m.raw_blob_hash
                 FROM messages m
                 INNER JOIN accounts a ON a.id = m.account_id
                 WHERE a.provider != 'local_only'
                   AND m.date_ms < ?1
                   AND (m.flags & ?2) = 0
                   AND NOT EXISTS (
                       SELECT 1
                       FROM message_mailboxes mm
                       INNER JOIN mailboxes mb ON mb.id = mm.mailbox_id
                       WHERE mm.message_id = m.id
                         AND mb.role IN ('drafts', 'outbox')
                   )",
            )?;
            let mapped = stmt.query_map(params![cutoff_ms, protected_flags], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };

        if candidates.is_empty() {
            tx.commit()?;
            return Ok(LocalRetentionPruneReport::default());
        }

        let mut candidate_blobs: HashSet<String> = HashSet::new();
        let mut affected_threads: HashSet<String> = HashSet::new();
        let mut pruned_message_ids: Vec<MessageId> = Vec::with_capacity(candidates.len());

        {
            let mut att_blob_stmt = tx.prepare(
                "SELECT blob_hash FROM attachments WHERE message_id = ?1 AND blob_hash IS NOT NULL",
            )?;
            let mut del_links_stmt =
                tx.prepare("DELETE FROM message_mailboxes WHERE message_id = ?1")?;
            let mut del_atts_stmt = tx.prepare("DELETE FROM attachments WHERE message_id = ?1")?;
            let mut del_msg_stmt = tx.prepare("DELETE FROM messages WHERE id = ?1")?;

            for (msg_id, thread_id, raw_blob_hash) in candidates {
                if let Some(hash) = raw_blob_hash
                    && !hash.is_empty()
                {
                    candidate_blobs.insert(hash);
                }
                let att_hashes =
                    att_blob_stmt.query_map(params![&msg_id], |r| r.get::<_, String>(0))?;
                for hash in att_hashes {
                    let h = hash?;
                    if !h.is_empty() {
                        candidate_blobs.insert(h);
                    }
                }
                del_links_stmt.execute(params![&msg_id])?;
                del_atts_stmt.execute(params![&msg_id])?;
                let removed = del_msg_stmt.execute(params![&msg_id])?;
                if removed > 0 {
                    affected_threads.insert(thread_id);
                    pruned_message_ids.push(MessageId::new(msg_id));
                }
            }
        }

        let mut pruned_thread_count = 0usize;
        for thread_id_str in affected_threads {
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM messages WHERE thread_id = ?1",
                params![&thread_id_str],
                |r| r.get(0),
            )?;
            if remaining == 0 {
                let deleted_th =
                    tx.execute("DELETE FROM threads WHERE id = ?1", params![&thread_id_str])?;
                if deleted_th > 0 {
                    pruned_thread_count += 1;
                }
            } else {
                refresh_thread_summary_tx(&tx, &self.crypto, &ThreadId::new(thread_id_str))?;
            }
        }

        let mut unreferenced_blob_hashes = Vec::new();
        {
            let mut ref_check_stmt = tx.prepare(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE raw_blob_hash = ?1)
                     OR EXISTS(SELECT 1 FROM attachments WHERE blob_hash = ?1)",
            )?;
            for hash in candidate_blobs {
                let still_referenced: i64 =
                    ref_check_stmt.query_row(params![&hash], |r| r.get(0))?;
                if still_referenced == 0 {
                    unreferenced_blob_hashes.push(BlobHash::new(hash));
                }
            }
        }

        tx.commit()?;
        Ok(LocalRetentionPruneReport {
            pruned_message_ids,
            pruned_thread_count,
            unreferenced_blob_hashes,
        })
    }

    /// Fetches and decrypts a single [`MessageRecord`] by its local [`MessageId`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_message(&self, message_id: &MessageId) -> Result<Option<MessageRecord>, StoreError> {
        self.with_reader(|conn| load_message_by_id(conn, &self.crypto, message_id))
    }

    /// Resolves local [`MessageId`] rows matching `(account_id, canonical_msg_id)` (including
    /// any hash-disambiguated duplicates) for bidirectional delta reconciliation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn find_message_ids_by_canonical(
        &self,
        account_id: &AccountId,
        canonical_msg_id: &CanonicalMessageId,
    ) -> Result<Vec<MessageId>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id FROM messages WHERE account_id = ?1 AND canonical_msg_id = ?2",
            )?;
            let rows = stmt.query_map(
                params![account_id.as_str(), canonical_msg_id.as_str()],
                |r| r.get::<_, String>(0),
            )?;
            let mut out = Vec::new();
            for item in rows {
                out.push(MessageId::new(item?));
            }
            Ok(out)
        })
    }

    /// Fetches all mailbox/label associations for a stored message.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_message_mailboxes(
        &self,
        message_id: &MessageId,
    ) -> Result<Vec<MailboxLink>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT message_id, mailbox_id, remote_uid, mod_seq
                 FROM message_mailboxes
                 WHERE message_id = ?1
                 ORDER BY mailbox_id ASC",
            )?;
            let rows = stmt.query_map(params![message_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (mid, mb, uid, mod_seq) = item?;
                out.push(MailboxLink {
                    message_id: MessageId::new(mid),
                    mailbox_id: MailboxId::new(mb),
                    remote_uid: uid.and_then(|v| u32::try_from(v).ok()),
                    mod_seq: mod_seq.and_then(|v| u64::try_from(v).ok()),
                });
            }
            Ok(out)
        })
    }

    /// Counts distinct stored message rows in `messages` for an account.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn count_messages_for_account(&self, account_id: &AccountId) -> Result<u64, StoreError> {
        self.with_reader(|conn| {
            let count: i64 = conn
                .prepare("SELECT COUNT(*) FROM messages WHERE account_id = ?1")?
                .query_row(params![account_id.as_str()], |r| r.get(0))?;
            Ok(u64::try_from(count).unwrap_or(0))
        })
    }

    /// Queries paginated [`ThreadSummary`] rows for virtualized `120Hz` thread lists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_threads_virtualized(
        &self,
        query: &ThreadListQuery,
    ) -> Result<Vec<ThreadSummary>, StoreError> {
        self.with_reader(|conn| {
            let limit_i64 = i64::try_from(query.limit).unwrap_or(i64::MAX);
            let offset_i64 = i64::try_from(query.offset).unwrap_or(0);

            let mut rows_raw: Vec<RawThreadRow> = Vec::new();

            match (&query.mailbox_id, query.stream_category) {
                (Some(mb), Some(stream)) => {
                    let mut stmt = conn.prepare(
                        "SELECT DISTINCT t.id, t.account_id, t.subject_enc, t.snippet_enc,
                                t.participants_enc, t.message_count, t.unread_count,
                                t.has_attachments, t.is_flagged, t.is_muted,
                                t.stream_category, t.latest_timestamp_ms, t.latest_message_id
                         FROM threads t
                         INNER JOIN messages m ON m.thread_id = t.id
                         INNER JOIN message_mailboxes mm ON mm.message_id = m.id
                         WHERE t.account_id = ?1 AND mm.mailbox_id = ?2 AND t.stream_category = ?3
                         ORDER BY t.latest_timestamp_ms DESC, t.id ASC
                         LIMIT ?4 OFFSET ?5",
                    )?;
                    let mapped = stmt.query_map(
                        params![
                            query.account_id.as_str(),
                            mb.as_str(),
                            stream.as_str(),
                            limit_i64,
                            offset_i64
                        ],
                        extract_raw_thread_row,
                    )?;
                    for item in mapped {
                        rows_raw.push(item?);
                    }
                }
                (Some(mb), None) => {
                    let mut stmt = conn.prepare(
                        "SELECT DISTINCT t.id, t.account_id, t.subject_enc, t.snippet_enc,
                                t.participants_enc, t.message_count, t.unread_count,
                                t.has_attachments, t.is_flagged, t.is_muted,
                                t.stream_category, t.latest_timestamp_ms, t.latest_message_id
                         FROM threads t
                         INNER JOIN messages m ON m.thread_id = t.id
                         INNER JOIN message_mailboxes mm ON mm.message_id = m.id
                         WHERE t.account_id = ?1 AND mm.mailbox_id = ?2
                         ORDER BY t.latest_timestamp_ms DESC, t.id ASC
                         LIMIT ?3 OFFSET ?4",
                    )?;
                    let mapped = stmt.query_map(
                        params![
                            query.account_id.as_str(),
                            mb.as_str(),
                            limit_i64,
                            offset_i64
                        ],
                        extract_raw_thread_row,
                    )?;
                    for item in mapped {
                        rows_raw.push(item?);
                    }
                }
                (None, Some(stream)) => {
                    let mut stmt = conn.prepare(
                        "SELECT id, account_id, subject_enc, snippet_enc,
                                participants_enc, message_count, unread_count,
                                has_attachments, is_flagged, is_muted,
                                stream_category, latest_timestamp_ms, latest_message_id
                         FROM threads
                         WHERE account_id = ?1 AND stream_category = ?2
                         ORDER BY latest_timestamp_ms DESC, id ASC
                         LIMIT ?3 OFFSET ?4",
                    )?;
                    let mapped = stmt.query_map(
                        params![
                            query.account_id.as_str(),
                            stream.as_str(),
                            limit_i64,
                            offset_i64
                        ],
                        extract_raw_thread_row,
                    )?;
                    for item in mapped {
                        rows_raw.push(item?);
                    }
                }
                (None, None) => {
                    let mut stmt = conn.prepare(
                        "SELECT id, account_id, subject_enc, snippet_enc,
                                participants_enc, message_count, unread_count,
                                has_attachments, is_flagged, is_muted,
                                stream_category, latest_timestamp_ms, latest_message_id
                         FROM threads
                         WHERE account_id = ?1
                         ORDER BY latest_timestamp_ms DESC, id ASC
                         LIMIT ?2 OFFSET ?3",
                    )?;
                    let mapped = stmt.query_map(
                        params![query.account_id.as_str(), limit_i64, offset_i64],
                        extract_raw_thread_row,
                    )?;
                    for item in mapped {
                        rows_raw.push(item?);
                    }
                }
            }

            decode_thread_summaries(conn, &self.crypto, rows_raw)
        })
    }

    /// Lists thread identifiers with at least one unread message in `mailbox_id` without
    /// performing any AEAD column decryption.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_unread_thread_ids_in_mailbox(
        &self,
        account_id: &AccountId,
        mailbox_id: &MailboxId,
    ) -> Result<Vec<ThreadId>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT t.id
                 FROM threads t
                 INNER JOIN messages m ON m.thread_id = t.id
                 INNER JOIN message_mailboxes mm ON mm.message_id = m.id
                 WHERE t.account_id = ?1 AND mm.mailbox_id = ?2 AND t.unread_count > 0",
            )?;
            let rows = stmt.query_map(params![account_id.as_str(), mailbox_id.as_str()], |r| {
                r.get::<_, String>(0)
            })?;
            let mut out = Vec::new();
            for item in rows {
                out.push(ThreadId::new(item?));
            }
            Ok(out)
        })
    }

    /// Returns the set of all thread identifiers linked to `mailbox_id` for `account_id`
    /// without performing any AEAD column decryption.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_thread_ids_in_mailbox(
        &self,
        account_id: &AccountId,
        mailbox_id: &MailboxId,
    ) -> Result<HashSet<ThreadId>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT m.thread_id
                 FROM messages m
                 INNER JOIN message_mailboxes mm ON mm.message_id = m.id
                 WHERE m.account_id = ?1 AND mm.mailbox_id = ?2",
            )?;
            let rows = stmt.query_map(params![account_id.as_str(), mailbox_id.as_str()], |r| {
                r.get::<_, String>(0)
            })?;
            let mut out = HashSet::new();
            for item in rows {
                out.insert(ThreadId::new(item?));
            }
            Ok(out)
        })
    }

    /// Fetches decrypted [`ThreadSummary`] rows for `thread_ids` in batched SQL queries with a
    /// single batched mailbox lookup, preserving the first-seen order of `thread_ids`.
    ///
    /// Returns an empty `Vec` immediately when `thread_ids` is empty.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_thread_summaries_by_ids(
        &self,
        thread_ids: &[ThreadId],
    ) -> Result<Vec<ThreadSummary>, StoreError> {
        if thread_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut unique_ids: Vec<&str> = Vec::with_capacity(thread_ids.len());
        let mut order_index: HashMap<&str, usize> = HashMap::with_capacity(thread_ids.len());
        for tid in thread_ids {
            let s = tid.as_str();
            if !order_index.contains_key(s) {
                order_index.insert(s, unique_ids.len());
                unique_ids.push(s);
            }
        }

        self.with_reader(|conn| {
            let mut rows_raw: Vec<RawThreadRow> = Vec::with_capacity(unique_ids.len());
            for chunk in unique_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
                let mut sql = String::with_capacity(280 + chunk.len() * 2);
                sql.push_str(
                    "SELECT id, account_id, subject_enc, snippet_enc,
                            participants_enc, message_count, unread_count,
                            has_attachments, is_flagged, is_muted,
                            stream_category, latest_timestamp_ms, latest_message_id
                     FROM threads
                     WHERE id IN (",
                );
                push_placeholders(&mut sql, chunk.len());
                sql.push(')');

                let mut stmt = conn.prepare(&sql)?;
                let mapped = stmt.query_map(
                    params_from_iter(chunk.iter().copied()),
                    extract_raw_thread_row,
                )?;
                for item in mapped {
                    rows_raw.push(item?);
                }
            }

            let mut summaries = decode_thread_summaries(conn, &self.crypto, rows_raw)?;
            summaries.sort_by_key(|s| {
                order_index
                    .get(s.thread_id.as_str())
                    .copied()
                    .unwrap_or(usize::MAX)
            });
            Ok(summaries)
        })
    }

    /// Returns the set of all non-null remote server UIDs stored for `mailbox_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_known_remote_uids_for_mailbox(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<HashSet<u32>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT remote_uid
                 FROM message_mailboxes
                 WHERE mailbox_id = ?1 AND remote_uid IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![mailbox_id.as_str()], |r| r.get::<_, i64>(0))?;
            let mut out = HashSet::new();
            for item in rows {
                if let Ok(uid) = u32::try_from(item?) {
                    out.insert(uid);
                }
            }
            Ok(out)
        })
    }

    /// Loads all decrypted messages belonging to `thread_id` in chronological order using two
    /// batched queries (one for messages and one for all attachments in the thread).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_thread_messages(
        &self,
        thread_id: &ThreadId,
    ) -> Result<Vec<MessageRecord>, StoreError> {
        self.with_reader(|conn| {
            let raw_messages: Vec<RawMessageRow> = {
                let mut stmt = conn.prepare(
                    "SELECT id, account_id, thread_id, canonical_msg_id, subject_enc, from_enc, to_enc,
                            cc_enc, bcc_enc, reply_to_enc, in_reply_to, references_json, date_ms,
                            received_ms, snippet_enc, body_plain_enc, body_html_enc, raw_blob_hash,
                            size_bytes, flags, stream_category, sender_decision
                     FROM messages
                     WHERE thread_id = ?1
                     ORDER BY date_ms ASC, id ASC",
                )?;
                let mapped = stmt.query_map(params![thread_id.as_str()], extract_raw_message_row)?;
                let mut out = Vec::new();
                for item in mapped {
                    out.push(item?);
                }
                out
            };

            if raw_messages.is_empty() {
                return Ok(Vec::new());
            }

            let mut attachments_by_msg: HashMap<String, Vec<AttachmentMeta>> = HashMap::new();
            {
                let mut att_stmt = conn.prepare(
                    "SELECT id, message_id, filename_enc, content_type, content_id, size_bytes, is_inline, blob_hash
                     FROM attachments
                     WHERE message_id IN (SELECT id FROM messages WHERE thread_id = ?1)
                     ORDER BY message_id ASC, id ASC",
                )?;
                let att_rows = att_stmt.query_map(params![thread_id.as_str()], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                })?;
                for item in att_rows {
                    let (aid, msg_id, fn_enc, content_type, content_id, sz, inline, bhash) = item?;
                    let filename = open_string_cached(
                        &self.crypto,
                        "attachments",
                        &aid,
                        "filename_enc",
                        &fn_enc,
                    )?;
                    let meta = AttachmentMeta {
                        id: AttachmentId::new(aid),
                        message_id: MessageId::new(msg_id.clone()),
                        filename,
                        content_type,
                        content_id,
                        size_bytes: u64::try_from(sz).unwrap_or(0),
                        is_inline: inline != 0,
                        blob_hash: bhash.map(BlobHash::new),
                    };
                    attachments_by_msg.entry(msg_id).or_default().push(meta);
                }
            }

            let mut messages = Vec::with_capacity(raw_messages.len());
            for row in raw_messages {
                let attachments = attachments_by_msg.remove(&row.id).unwrap_or_default();
                messages.push(decode_message_row(&self.crypto, row, attachments)?);
            }
            Ok(messages)
        })
    }

    /// Records a local tombstone preventing zombie unread or deletion resurrection during sync.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn record_tombstone(
        &self,
        account_id: &AccountId,
        canonical_msg_id: &CanonicalMessageId,
        kind: TombstoneKind,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let expires_at_ms = now_ms.saturating_add(ttl_ms.max(0));
        tx.execute(
            "INSERT INTO local_tombstones
                (account_id, canonical_msg_id, tombstone_kind, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, canonical_msg_id, tombstone_kind) DO UPDATE SET
                created_at_ms = excluded.created_at_ms,
                expires_at_ms = excluded.expires_at_ms",
            params![
                account_id.as_str(),
                canonical_msg_id.as_str(),
                kind.as_str(),
                now_ms,
                expires_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Checks whether an unexpired local tombstone exists for `(account_id, canonical_msg_id, kind)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn has_active_tombstone(
        &self,
        account_id: &AccountId,
        canonical_msg_id: &CanonicalMessageId,
        kind: TombstoneKind,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        self.with_reader(|conn| {
            let exists: Option<i64> = conn
                .prepare(
                    "SELECT 1 FROM local_tombstones
                     WHERE account_id = ?1 AND canonical_msg_id = ?2
                       AND tombstone_kind = ?3 AND expires_at_ms > ?4",
                )?
                .query_row(
                    params![
                        account_id.as_str(),
                        canonical_msg_id.as_str(),
                        kind.as_str(),
                        now_ms
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(exists.is_some())
        })
    }

    /// Deletes all tombstones whose `expires_at_ms <= now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn prune_expired_tombstones(&self, now_ms: i64) -> Result<usize, StoreError> {
        let mut conn = self
            .ingestion_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM local_tombstones WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Enqueues an offline mutation keyed by `canonical_msg_id` with single-flight lease support.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn enqueue_mutation(&self, mutation: &QueuedMutation) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let payload_enc = seal_column_cached(
            &self.crypto,
            "mutation_queue",
            mutation.id.as_str(),
            "payload_enc",
            &mutation.payload,
        )?;
        tx.execute(
            "INSERT INTO mutation_queue
                (id, account_id, canonical_msg_id, mailbox_id, remote_uid, op_kind, payload_enc,
                 created_at_ms, leased_until_ms, attempt_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                mutation.id.as_str(),
                mutation.account_id.as_str(),
                mutation.canonical_msg_id.as_str(),
                mutation.mailbox_id.as_ref().map(MailboxId::as_str),
                mutation.remote_uid.map(i64::from),
                &mutation.op_kind,
                payload_enc,
                mutation.created_at_ms,
                mutation.leased_until_ms,
                i64::from(mutation.attempt_count),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically leases up to `limit` due mutations (`leased_until_ms <= now_ms`) for single-flight dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn lease_due_mutations(
        &self,
        account_id: &AccountId,
        now_ms: i64,
        lease_duration_ms: i64,
        limit: usize,
    ) -> Result<Vec<QueuedMutation>, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let mut rows = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, account_id, canonical_msg_id, mailbox_id, remote_uid, op_kind,
                        payload_enc, created_at_ms, leased_until_ms, attempt_count
                 FROM mutation_queue
                 WHERE account_id = ?1 AND leased_until_ms <= ?2
                 ORDER BY created_at_ms ASC, id ASC
                 LIMIT ?3",
            )?;
            let mapped = stmt.query_map(
                params![
                    account_id.as_str(),
                    now_ms,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )?;
            for item in mapped {
                rows.push(item?);
            }
        }

        let new_lease = now_ms.saturating_add(lease_duration_ms.max(1));
        let mut leased = Vec::with_capacity(rows.len());

        for (id, acct, cmid, mb, ruid, op_kind, payload_enc, created_at_ms, attempts) in rows {
            let next_attempts = attempts.saturating_add(1);
            tx.prepare(
                "UPDATE mutation_queue SET leased_until_ms = ?1, attempt_count = ?2 WHERE id = ?3",
            )?
            .execute(params![new_lease, next_attempts, &id])?;
            let payload = open_column_cached(
                &self.crypto,
                "mutation_queue",
                &id,
                "payload_enc",
                &payload_enc,
            )?;
            leased.push(QueuedMutation {
                id: MutationId::new(id),
                account_id: AccountId::new(acct),
                canonical_msg_id: CanonicalMessageId::new(cmid),
                mailbox_id: mb.map(MailboxId::new),
                remote_uid: ruid.and_then(|v| u32::try_from(v).ok()),
                op_kind,
                payload,
                created_at_ms,
                leased_until_ms: new_lease,
                attempt_count: u32::try_from(next_attempts).unwrap_or(u32::MAX),
            });
        }

        tx.commit()?;
        Ok(leased)
    }

    /// Removes a completed mutation from `mutation_queue`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn complete_mutation(&self, mutation_id: &MutationId) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM mutation_queue WHERE id = ?1",
            params![mutation_id.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all pending mutations matching `op_kind` across all accounts (ordered oldest first)
    /// without advancing their lease or attempt counters.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_mutations_by_op(
        &self,
        op_kind: &str,
        limit: usize,
    ) -> Result<Vec<QueuedMutation>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, canonical_msg_id, mailbox_id, remote_uid, op_kind,
                        payload_enc, created_at_ms, leased_until_ms, attempt_count
                 FROM mutation_queue
                 WHERE op_kind = ?1
                 ORDER BY created_at_ms ASC, id ASC
                 LIMIT ?2",
            )?;
            let mapped = stmt.query_map(
                params![op_kind, i64::try_from(limit).unwrap_or(i64::MAX)],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                },
            )?;
            let mut out = Vec::new();
            for item in mapped {
                let (
                    id,
                    acct,
                    cmid,
                    mb,
                    ruid,
                    kind,
                    payload_enc,
                    created_at_ms,
                    leased_until_ms,
                    attempts,
                ) = item?;
                let payload = open_column_cached(
                    &self.crypto,
                    "mutation_queue",
                    &id,
                    "payload_enc",
                    &payload_enc,
                )?;
                out.push(QueuedMutation {
                    id: MutationId::new(id),
                    account_id: AccountId::new(acct),
                    canonical_msg_id: CanonicalMessageId::new(cmid),
                    mailbox_id: mb.map(MailboxId::new),
                    remote_uid: ruid.and_then(|v| u32::try_from(v).ok()),
                    op_kind: kind,
                    payload,
                    created_at_ms,
                    leased_until_ms,
                    attempt_count: u32::try_from(attempts).unwrap_or(u32::MAX),
                });
            }
            Ok(out)
        })
    }

    /// Updates a queued mutation's next eligibility timestamp and encrypted payload atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn update_mutation_schedule(
        &self,
        mutation_id: &MutationId,
        leased_until_ms: i64,
        payload: &[u8],
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let payload_enc = seal_column_cached(
            &self.crypto,
            "mutation_queue",
            mutation_id.as_str(),
            "payload_enc",
            payload,
        )?;
        tx.execute(
            "UPDATE mutation_queue SET leased_until_ms = ?1, payload_enc = ?2 WHERE id = ?3",
            params![leased_until_ms, payload_enc, mutation_id.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Re-anchors queued offline mutations to a new server UID after a mailbox `UIDVALIDITY` rollover.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn reanchor_mutations_for_uidvalidity(
        &self,
        account_id: &AccountId,
        canonical_msg_id: &CanonicalMessageId,
        mailbox_id: &MailboxId,
        new_remote_uid: u32,
    ) -> Result<usize, StoreError> {
        let mut conn = self
            .ingestion_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE mutation_queue
             SET mailbox_id = ?1, remote_uid = ?2
             WHERE account_id = ?3 AND canonical_msg_id = ?4",
            params![
                mailbox_id.as_str(),
                i64::from(new_remote_uid),
                account_id.as_str(),
                canonical_msg_id.as_str()
            ],
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Stores a Sender Gate routing decision for a sender address (hashed for lookup, encrypted at rest).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn set_sender_decision(
        &self,
        account_id: &AccountId,
        sender_email: &str,
        decision: SenderDecision,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let normalized = sender_email.trim().to_ascii_lowercase();
        let addr_hash = keyed_lookup_token_cached(
            &self.crypto,
            &format!("sender-gate:{}", account_id.as_str()),
            &normalized,
        )?;
        let addr_enc = seal_string_cached(
            &self.crypto,
            "sender_gate",
            &addr_hash,
            "sender_addr_enc",
            &normalized,
        )?;
        tx.execute(
            "INSERT INTO sender_gate
                (account_id, sender_addr_hash, sender_addr_enc, decision, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account_id, sender_addr_hash) DO UPDATE SET
                decision = excluded.decision,
                updated_at_ms = excluded.updated_at_ms",
            params![
                account_id.as_str(),
                &addr_hash,
                addr_enc,
                decision.as_str(),
                now_ms
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up the Sender Gate decision for a sender address.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_sender_decision(
        &self,
        account_id: &AccountId,
        sender_email: &str,
    ) -> Result<Option<SenderDecision>, StoreError> {
        let normalized = sender_email.trim().to_ascii_lowercase();
        let addr_hash = keyed_lookup_token_cached(
            &self.crypto,
            &format!("sender-gate:{}", account_id.as_str()),
            &normalized,
        )?;
        self.with_reader(|conn| {
            let val: Option<String> = conn
                .prepare(
                    "SELECT decision FROM sender_gate
                     WHERE account_id = ?1 AND sender_addr_hash = ?2",
                )?
                .query_row(params![account_id.as_str(), &addr_hash], |r| r.get(0))
                .optional()?;
            match val {
                Some(s) => Ok(Some(
                    SenderDecision::from_str(&s)
                        .map_err(|e| StoreError::Integrity(e.to_string()))?,
                )),
                None => Ok(None),
            }
        })
    }

    /// Persists an AEAD-encrypted composer draft in `drafts`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database, serialization, or encryption failure.
    pub fn upsert_draft(&self, draft: &DraftRecord) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let subject_enc = seal_string_cached(
            &self.crypto,
            "drafts",
            &draft.id,
            "subject_enc",
            &draft.subject,
        )?;
        let recipients_json = serde_json::to_vec(&DraftRecipientsBundle {
            to: draft.to.clone(),
            cc: draft.cc.clone(),
            bcc: draft.bcc.clone(),
        })?;
        let recipients_enc = seal_column_cached(
            &self.crypto,
            "drafts",
            &draft.id,
            "recipients_enc",
            &recipients_json,
        )?;
        let body_plain_enc = seal_string_cached(
            &self.crypto,
            "drafts",
            &draft.id,
            "body_plain_enc",
            &draft.body_plain,
        )?;
        let body_html_enc = match &draft.body_html {
            Some(html) => Some(seal_string_cached(
                &self.crypto,
                "drafts",
                &draft.id,
                "body_html_enc",
                html,
            )?),
            None => None,
        };
        let attachments_enc = seal_column_cached(
            &self.crypto,
            "drafts",
            &draft.id,
            "attachments_enc",
            &serde_json::to_vec(&draft.attachment_refs)?,
        )?;
        tx.execute(
            "INSERT INTO drafts
                (id, account_id, thread_id, subject_enc, recipients_enc, body_plain_enc,
                 body_html_enc, attachments_enc, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                thread_id = excluded.thread_id,
                subject_enc = excluded.subject_enc,
                recipients_enc = excluded.recipients_enc,
                body_plain_enc = excluded.body_plain_enc,
                body_html_enc = excluded.body_html_enc,
                attachments_enc = excluded.attachments_enc,
                updated_at_ms = excluded.updated_at_ms",
            params![
                &draft.id,
                draft.account_id.as_str(),
                draft.thread_id.as_ref().map(ThreadId::as_str),
                subject_enc,
                recipients_enc,
                body_plain_enc,
                body_html_enc,
                attachments_enc,
                draft.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Loads and decrypts a saved draft by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_draft(&self, draft_id: &str) -> Result<Option<DraftRecord>, StoreError> {
        self.with_reader(|conn| {
            let row = conn
                .prepare(
                    "SELECT id, account_id, thread_id, subject_enc, recipients_enc,
                            body_plain_enc, body_html_enc, attachments_enc, updated_at_ms
                     FROM drafts WHERE id = ?1",
                )?
                .query_row(params![draft_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Option<Vec<u8>>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })
                .optional()?;
            match row {
                Some(r) => Ok(Some(decode_draft_row(&self.crypto, r)?)),
                None => Ok(None),
            }
        })
    }

    /// Lists all decrypted drafts for `account_id` ordered by `updated_at_ms` descending.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_drafts(&self, account_id: &AccountId) -> Result<Vec<DraftRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, thread_id, subject_enc, recipients_enc,
                        body_plain_enc, body_html_enc, attachments_enc, updated_at_ms
                 FROM drafts
                 WHERE account_id = ?1
                 ORDER BY updated_at_ms DESC, id ASC",
            )?;
            let mapped = stmt.query_map(params![account_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(decode_draft_row(&self.crypto, item?)?);
            }
            Ok(out)
        })
    }

    /// Deletes a saved draft from `drafts`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_draft(&self, draft_id: &str) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = tx.execute("DELETE FROM drafts WHERE id = ?1", params![draft_id])?;
        tx.commit()?;
        Ok(count > 0)
    }

    /// Persists an AEAD-encrypted local automation [`Rule`] in `rules`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database, serialization, or encryption failure.
    pub fn upsert_rule(
        &self,
        account_id: &AccountId,
        rule: &Rule,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let name_enc = seal_string_cached(
            &self.crypto,
            "rules",
            rule.id.as_str(),
            "name_enc",
            &rule.name,
        )?;
        let rule_json_enc = seal_column_cached(
            &self.crypto,
            "rules",
            rule.id.as_str(),
            "rule_json_enc",
            &serde_json::to_vec(rule)?,
        )?;
        tx.execute(
            "INSERT INTO rules
                (id, account_id, name, name_enc, enabled, priority, rule_json_enc, updated_at_ms)
             VALUES (?1, ?2, '', ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = '',
                name_enc = excluded.name_enc,
                enabled = excluded.enabled,
                priority = excluded.priority,
                rule_json_enc = excluded.rule_json_enc,
                updated_at_ms = excluded.updated_at_ms",
            params![
                rule.id.as_str(),
                account_id.as_str(),
                name_enc,
                i64::from(rule.enabled),
                i64::from(rule.priority),
                rule_json_enc,
                now_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all decrypted automation rules for `account_id` in priority order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_rules(&self, account_id: &AccountId) -> Result<Vec<Rule>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rule_json_enc FROM rules
                 WHERE account_id = ?1
                 ORDER BY priority ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![account_id.as_str()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (id, blob) = item?;
                let json = open_column_cached(&self.crypto, "rules", &id, "rule_json_enc", &blob)?;
                out.push(serde_json::from_slice(&json)?);
            }
            Ok(out)
        })
    }

    /// Deletes a local automation rule by [`RuleId`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_rule(&self, rule_id: &RuleId) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = tx.execute("DELETE FROM rules WHERE id = ?1", params![rule_id.as_str()])?;
        tx.commit()?;
        Ok(count > 0)
    }

    /// Persists an AEAD-encrypted reusable snippet in `snippets`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn upsert_snippet(&self, snippet: &SnippetRecord) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let title_enc = seal_string_cached(
            &self.crypto,
            "snippets",
            &snippet.id,
            "title_enc",
            &snippet.title,
        )?;
        let body_enc = seal_string_cached(
            &self.crypto,
            "snippets",
            &snippet.id,
            "body_enc",
            &snippet.body,
        )?;
        tx.execute(
            "INSERT INTO snippets (id, trigger_key, title_enc, body_enc, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                trigger_key = excluded.trigger_key,
                title_enc = excluded.title_enc,
                body_enc = excluded.body_enc,
                updated_at_ms = excluded.updated_at_ms",
            params![
                &snippet.id,
                &snippet.trigger_key,
                title_enc,
                body_enc,
                snippet.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists all decrypted text snippets ordered by `trigger_key`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_snippets(&self) -> Result<Vec<SnippetRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, trigger_key, title_enc, body_enc, updated_at_ms
                 FROM snippets
                 ORDER BY trigger_key ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (id, trigger_key, title_enc, body_enc, updated_at_ms) = item?;
                let title =
                    open_string_cached(&self.crypto, "snippets", &id, "title_enc", &title_enc)?;
                let body =
                    open_string_cached(&self.crypto, "snippets", &id, "body_enc", &body_enc)?;
                out.push(SnippetRecord {
                    id,
                    trigger_key,
                    title,
                    body,
                    updated_at_ms,
                });
            }
            Ok(out)
        })
    }

    /// Deletes a snippet by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_snippet(&self, snippet_id: &str) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = tx.execute("DELETE FROM snippets WHERE id = ?1", params![snippet_id])?;
        tx.commit()?;
        Ok(count > 0)
    }

    /// Persists an AEAD-encrypted calendar event in `calendar_events`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn upsert_calendar_event(&self, event: &CalendarEventRecord) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let ics_enc = seal_string_cached(
            &self.crypto,
            "calendar_events",
            event.id.as_str(),
            "ics_enc",
            &event.ics_payload,
        )?;
        tx.execute(
            "INSERT INTO calendar_events
                (id, account_id, calendar_href, uid, start_ms, end_ms, etag, ics_enc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                calendar_href = excluded.calendar_href,
                uid = excluded.uid,
                start_ms = excluded.start_ms,
                end_ms = excluded.end_ms,
                etag = excluded.etag,
                ics_enc = excluded.ics_enc",
            params![
                event.id.as_str(),
                event.account_id.as_str(),
                &event.calendar_href,
                &event.uid,
                event.start_ms,
                event.end_ms,
                event.etag.as_deref(),
                ics_enc,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists decrypted calendar events for `account_id` sorted by `start_ms` ascending.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_calendar_events(
        &self,
        account_id: &AccountId,
    ) -> Result<Vec<CalendarEventRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, calendar_href, uid, start_ms, end_ms, etag, ics_enc
                 FROM calendar_events
                 WHERE account_id = ?1
                 ORDER BY start_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![account_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Vec<u8>>(7)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (id, acct, calendar_href, uid, start_ms, end_ms, etag, ics_enc) = item?;
                let ics_payload =
                    open_string_cached(&self.crypto, "calendar_events", &id, "ics_enc", &ics_enc)?;
                out.push(CalendarEventRecord {
                    id: EventId::new(id),
                    account_id: AccountId::new(acct),
                    calendar_href,
                    uid,
                    start_ms,
                    end_ms,
                    etag,
                    ics_payload,
                });
            }
            Ok(out)
        })
    }

    /// Deletes a calendar event by [`EventId`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_calendar_event(&self, event_id: &EventId) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = tx.execute(
            "DELETE FROM calendar_events WHERE id = ?1",
            params![event_id.as_str()],
        )?;
        tx.commit()?;
        Ok(count > 0)
    }

    /// Persists an AEAD-encrypted contact in `contacts`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let email_hash = keyed_lookup_token_cached(
            &self.crypto,
            &format!("contacts:{}", contact.account_id.as_str()),
            &contact.email,
        )?;
        let display_name_enc = seal_string_cached(
            &self.crypto,
            "contacts",
            contact.id.as_str(),
            "display_name_enc",
            &contact.display_name,
        )?;
        let email_enc = seal_string_cached(
            &self.crypto,
            "contacts",
            contact.id.as_str(),
            "email_enc",
            &contact.email,
        )?;
        let vcard_enc = seal_string_cached(
            &self.crypto,
            "contacts",
            contact.id.as_str(),
            "vcard_enc",
            &contact.vcard_payload,
        )?;
        tx.execute(
            "INSERT INTO contacts
                (id, account_id, email_hash, display_name_enc, email_enc, etag, vcard_enc,
                 updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                email_hash = excluded.email_hash,
                display_name_enc = excluded.display_name_enc,
                email_enc = excluded.email_enc,
                etag = excluded.etag,
                vcard_enc = excluded.vcard_enc,
                updated_at_ms = excluded.updated_at_ms",
            params![
                contact.id.as_str(),
                contact.account_id.as_str(),
                email_hash,
                display_name_enc,
                email_enc,
                contact.etag.as_deref(),
                vcard_enc,
                contact.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists decrypted contacts for `account_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_contacts(&self, account_id: &AccountId) -> Result<Vec<ContactRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, display_name_enc, email_enc, etag, vcard_enc, updated_at_ms
                 FROM contacts
                 WHERE account_id = ?1
                 ORDER BY updated_at_ms DESC, id ASC",
            )?;
            let rows = stmt.query_map(params![account_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (id, acct, dn_enc, em_enc, etag, vc_enc, updated_at_ms) = item?;
                let display_name =
                    open_string_cached(&self.crypto, "contacts", &id, "display_name_enc", &dn_enc)?;
                let email =
                    open_string_cached(&self.crypto, "contacts", &id, "email_enc", &em_enc)?;
                let vcard_payload =
                    open_string_cached(&self.crypto, "contacts", &id, "vcard_enc", &vc_enc)?;
                out.push(ContactRecord {
                    id: ContactId::new(id),
                    account_id: AccountId::new(acct),
                    display_name,
                    email,
                    etag,
                    vcard_payload,
                    updated_at_ms,
                });
            }
            Ok(out)
        })
    }

    /// Deletes a contact by [`ContactId`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn delete_contact(&self, contact_id: &ContactId) -> Result<bool, StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let count = tx.execute(
            "DELETE FROM contacts WHERE id = ?1",
            params![contact_id.as_str()],
        )?;
        tx.commit()?;
        Ok(count > 0)
    }

    /// Encrypts and persists a setting value in `settings_kv`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn set_setting(&self, key: &str, value: &[u8], now_ms: i64) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let value_enc = seal_column_cached(&self.crypto, "settings_kv", key, "value_enc", value)?;
        tx.prepare(
            "INSERT INTO settings_kv (key, value_enc, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value_enc = excluded.value_enc,
                updated_at_ms = excluded.updated_at_ms",
        )?
        .execute(params![key, value_enc, now_ms])?;
        tx.commit()?;
        Ok(())
    }

    /// Reads and decrypts a setting value from `settings_kv`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn get_setting(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = conn
                .prepare("SELECT value_enc FROM settings_kv WHERE key = ?1")?
                .query_row(params![key], |r| r.get(0))
                .optional()?;
            match raw {
                Some(blob) => Ok(Some(open_column_cached(
                    &self.crypto,
                    "settings_kv",
                    key,
                    "value_enc",
                    &blob,
                )?)),
                None => Ok(None),
            }
        })
    }

    /// Stores an encrypted internal team note on `thread_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or encryption failure.
    pub fn add_team_note(
        &self,
        note_id: &str,
        thread_id: &ThreadId,
        author: &str,
        body: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let _preempt = self.gate.enter_ui();
        let mut conn = self
            .ui_writer
            .lock()
            .map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let author_enc =
            seal_string_cached(&self.crypto, "team_notes", note_id, "author_enc", author)?;
        let body_enc = seal_string_cached(&self.crypto, "team_notes", note_id, "body_enc", body)?;
        tx.prepare(
            "INSERT INTO team_notes (id, thread_id, author_enc, body_enc, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(id) DO UPDATE SET
                body_enc = excluded.body_enc,
                updated_at_ms = excluded.updated_at_ms",
        )?
        .execute(params![note_id, thread_id.as_str(), author_enc, body_enc, now_ms])?;
        tx.commit()?;
        Ok(())
    }

    /// Lists decrypted team notes attached to `thread_id` chronologically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decryption failure.
    pub fn list_team_notes(&self, thread_id: &ThreadId) -> Result<Vec<TeamNoteRecord>, StoreError> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, thread_id, author_enc, body_enc, created_at_ms, updated_at_ms
                 FROM team_notes
                 WHERE thread_id = ?1
                 ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![thread_id.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in rows {
                let (id, tid, author_enc, body_enc, created_at_ms, updated_at_ms) = item?;
                let author =
                    open_string_cached(&self.crypto, "team_notes", &id, "author_enc", &author_enc)?;
                let body =
                    open_string_cached(&self.crypto, "team_notes", &id, "body_enc", &body_enc)?;
                out.push(TeamNoteRecord {
                    id,
                    thread_id: ThreadId::new(tid),
                    author,
                    body,
                    created_at_ms,
                    updated_at_ms,
                });
            }
            Ok(out)
        })
    }

    fn with_reader<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        F: FnOnce(&Connection) -> Result<T, StoreError>,
    {
        let conn = {
            let mut pool = self.readers.lock().map_err(|_| StoreError::LockPoisoned)?;
            pool.pop()
        };

        let conn = match conn {
            Some(c) => c,
            None => {
                let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let c = Connection::open_with_flags(&self.db_path, ro_flags)?;
                apply_connection_pragmas(&c, &self.vault_key)?;
                c
            }
        };

        let res = op(&conn);

        if let Ok(mut pool) = self.readers.lock()
            && pool.len() < READER_POOL_SIZE
        {
            pool.push(conn);
        }

        res
    }
}

struct RawThreadRow {
    id: String,
    account_id: String,
    subject_enc: Vec<u8>,
    snippet_enc: Vec<u8>,
    participants_enc: Vec<u8>,
    message_count: i64,
    unread_count: i64,
    has_attachments: i64,
    is_flagged: i64,
    is_muted: i64,
    stream_category: String,
    latest_timestamp_ms: i64,
    latest_message_id: String,
}

fn extract_raw_thread_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawThreadRow> {
    Ok(RawThreadRow {
        id: row.get(0)?,
        account_id: row.get(1)?,
        subject_enc: row.get(2)?,
        snippet_enc: row.get(3)?,
        participants_enc: row.get(4)?,
        message_count: row.get(5)?,
        unread_count: row.get(6)?,
        has_attachments: row.get(7)?,
        is_flagged: row.get(8)?,
        is_muted: row.get(9)?,
        stream_category: row.get(10)?,
        latest_timestamp_ms: row.get(11)?,
        latest_message_id: row.get(12)?,
    })
}

fn push_placeholders(sql: &mut String, count: usize) {
    for idx in 0..count {
        if idx > 0 {
            sql.push(',');
        }
        sql.push('?');
    }
}

fn load_mailbox_ids_for_threads(
    conn: &Connection,
    thread_ids: &[&str],
) -> Result<HashMap<String, Vec<MailboxId>>, StoreError> {
    let mut by_thread: HashMap<String, Vec<MailboxId>> = HashMap::with_capacity(thread_ids.len());
    if thread_ids.is_empty() {
        return Ok(by_thread);
    }

    for chunk in thread_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
        let mut sql = String::with_capacity(180 + chunk.len() * 2);
        sql.push_str(
            "SELECT DISTINCT m.thread_id, mm.mailbox_id
             FROM message_mailboxes mm
             INNER JOIN messages m ON m.id = mm.message_id
             WHERE m.thread_id IN (",
        );
        push_placeholders(&mut sql, chunk.len());
        sql.push_str(") ORDER BY m.thread_id ASC, mm.mailbox_id ASC");

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(chunk.iter().copied()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for item in rows {
            let (tid, mb_id) = item?;
            by_thread
                .entry(tid)
                .or_default()
                .push(MailboxId::new(mb_id));
        }
    }

    Ok(by_thread)
}

fn decode_thread_summaries(
    conn: &Connection,
    crypto: &CachedDbCrypto,
    rows_raw: Vec<RawThreadRow>,
) -> Result<Vec<ThreadSummary>, StoreError> {
    if rows_raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut mailboxes_by_thread = {
        let thread_id_refs: Vec<&str> = rows_raw.iter().map(|r| r.id.as_str()).collect();
        load_mailbox_ids_for_threads(conn, &thread_id_refs)?
    };

    let mut summaries = Vec::with_capacity(rows_raw.len());
    for row in rows_raw {
        let subject =
            open_string_cached(crypto, "threads", &row.id, "subject_enc", &row.subject_enc)?;
        let snippet =
            open_string_cached(crypto, "threads", &row.id, "snippet_enc", &row.snippet_enc)?;
        let part_json = open_column_cached(
            crypto,
            "threads",
            &row.id,
            "participants_enc",
            &row.participants_enc,
        )?;
        let participants: Vec<EmailAddress> = serde_json::from_slice(&part_json)?;
        let stream_category = StreamCategory::from_str(&row.stream_category)
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        let mailbox_ids = mailboxes_by_thread.remove(&row.id).unwrap_or_default();

        summaries.push(ThreadSummary {
            thread_id: ThreadId::new(row.id),
            account_id: AccountId::new(row.account_id),
            subject,
            snippet,
            participants,
            message_count: u32::try_from(row.message_count).unwrap_or(0),
            unread_count: u32::try_from(row.unread_count).unwrap_or(0),
            has_attachments: row.has_attachments != 0,
            is_flagged: row.is_flagged != 0,
            is_muted: row.is_muted != 0,
            stream_category,
            latest_timestamp_ms: row.latest_timestamp_ms,
            latest_message_id: MessageId::new(row.latest_message_id),
            mailbox_ids,
        });
    }

    Ok(summaries)
}

fn upsert_message_tx(
    tx: &Transaction<'_>,
    crypto: &CachedDbCrypto,
    msg: &MessageRecord,
    links: &[MailboxLink],
) -> Result<MessageId, StoreError> {
    // Ensure parent thread placeholder exists before inserting into `messages` (FK enforced).
    // Skip sealing 3 AEAD placeholder columns when the thread row already exists.
    let thread_exists = tx
        .prepare("SELECT 1 FROM threads WHERE id = ?1")?
        .query_row(params![msg.thread_id.as_str()], |_| Ok(()))
        .optional()?
        .is_some();

    if !thread_exists {
        let placeholder_subj = seal_string_cached(
            crypto,
            "threads",
            msg.thread_id.as_str(),
            "subject_enc",
            &msg.subject,
        )?;
        let placeholder_snip = seal_string_cached(
            crypto,
            "threads",
            msg.thread_id.as_str(),
            "snippet_enc",
            &msg.snippet,
        )?;
        let placeholder_parts = seal_column_cached(
            crypto,
            "threads",
            msg.thread_id.as_str(),
            "participants_enc",
            b"[]",
        )?;

        tx.prepare(
            "INSERT OR IGNORE INTO threads
                (id, account_id, subject_enc, snippet_enc, participants_enc, stream_category,
                 latest_timestamp_ms, latest_message_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?
        .execute(params![
            msg.thread_id.as_str(),
            msg.account_id.as_str(),
            placeholder_subj,
            placeholder_snip,
            placeholder_parts,
            msg.stream_category.as_str(),
            msg.date_ms,
            msg.id.as_str(),
        ])?;
    }

    // Deduplicate by (account_id, canonical_msg_id) ONLY when content matches (for example a
    // multi-label Gmail/JMAP message appearing in Inbox and All Mail). If a different message
    // arrives claiming the same sender-supplied Message-ID with a distinct raw blob hash, NEVER
    // overwrite the original message: store it under a hash-disambiguated canonical key instead.
    let existing_row: Option<(String, Option<String>)> = tx
        .prepare(
            "SELECT id, raw_blob_hash FROM messages WHERE account_id = ?1 AND canonical_msg_id = ?2",
        )?
        .query_row(
            params![msg.account_id.as_str(), msg.canonical_msg_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let (effective_id, effective_canonical_msg_id) =
        match (existing_row, msg.raw_blob_hash.as_ref()) {
            (Some((existing_id, Some(existing_hash))), Some(new_hash))
                if existing_hash != new_hash.as_str() =>
            {
                let suffix = &new_hash.as_str()[..new_hash.as_str().len().min(16)];
                let disambiguated = format!("{}#sha256:{suffix}", msg.canonical_msg_id.as_str());
                let disamb_existing: Option<String> = tx
                    .prepare(
                        "SELECT id FROM messages WHERE account_id = ?1 AND canonical_msg_id = ?2",
                    )?
                    .query_row(params![msg.account_id.as_str(), &disambiguated], |r| {
                        r.get(0)
                    })
                    .optional()?;
                let id = disamb_existing.unwrap_or_else(|| {
                    if msg.id.as_str() == existing_id {
                        format!("{}-{}", msg.id.as_str(), suffix)
                    } else {
                        msg.id.as_str().to_owned()
                    }
                });
                (id, disambiguated)
            }
            (Some((existing_id, _)), _) => (existing_id, msg.canonical_msg_id.as_str().to_owned()),
            (None, _) => (
                msg.id.as_str().to_owned(),
                msg.canonical_msg_id.as_str().to_owned(),
            ),
        };

    let subject_enc = seal_string_cached(
        crypto,
        "messages",
        &effective_id,
        "subject_enc",
        &msg.subject,
    )?;
    let from_enc = seal_column_cached(
        crypto,
        "messages",
        &effective_id,
        "from_enc",
        &serde_json::to_vec(&msg.from)?,
    )?;
    let to_enc = seal_column_cached(
        crypto,
        "messages",
        &effective_id,
        "to_enc",
        &serde_json::to_vec(&msg.to)?,
    )?;
    let cc_enc = seal_column_cached(
        crypto,
        "messages",
        &effective_id,
        "cc_enc",
        &serde_json::to_vec(&msg.cc)?,
    )?;
    let bcc_enc = seal_column_cached(
        crypto,
        "messages",
        &effective_id,
        "bcc_enc",
        &serde_json::to_vec(&msg.bcc)?,
    )?;
    let reply_to_enc = seal_column_cached(
        crypto,
        "messages",
        &effective_id,
        "reply_to_enc",
        &serde_json::to_vec(&msg.reply_to)?,
    )?;
    let snippet_enc = seal_string_cached(
        crypto,
        "messages",
        &effective_id,
        "snippet_enc",
        &msg.snippet,
    )?;
    let body_plain_enc = match &msg.body_plain {
        Some(text) => Some(seal_string_cached(
            crypto,
            "messages",
            &effective_id,
            "body_plain_enc",
            text,
        )?),
        None => None,
    };
    let body_html_enc = match &msg.body_html {
        Some(html) => Some(seal_string_cached(
            crypto,
            "messages",
            &effective_id,
            "body_html_enc",
            html,
        )?),
        None => None,
    };
    let references_json = serde_json::to_string(&msg.references)?;

    tx.prepare(
        "INSERT INTO messages
            (id, account_id, thread_id, canonical_msg_id, subject_enc, from_enc, to_enc,
             cc_enc, bcc_enc, reply_to_enc, in_reply_to, references_json, date_ms, received_ms,
             snippet_enc, body_plain_enc, body_html_enc, raw_blob_hash, size_bytes, flags,
             stream_category, sender_decision)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                 ?18, ?19, ?20, ?21, ?22)
         ON CONFLICT(account_id, canonical_msg_id) DO UPDATE SET
            body_plain_enc = COALESCE(messages.body_plain_enc, excluded.body_plain_enc),
            body_html_enc = COALESCE(messages.body_html_enc, excluded.body_html_enc),
            raw_blob_hash = COALESCE(messages.raw_blob_hash, excluded.raw_blob_hash),
            size_bytes = CASE WHEN messages.size_bytes > 0 THEN messages.size_bytes ELSE excluded.size_bytes END,
            flags = excluded.flags,
            stream_category = excluded.stream_category,
            sender_decision = excluded.sender_decision",
    )?
    .execute(params![
        &effective_id,
        msg.account_id.as_str(),
        msg.thread_id.as_str(),
        &effective_canonical_msg_id,
        subject_enc,
        from_enc,
        to_enc,
        cc_enc,
        bcc_enc,
        reply_to_enc,
        msg.in_reply_to.as_deref(),
        references_json,
        msg.date_ms,
        msg.received_ms,
        snippet_enc,
        body_plain_enc,
        body_html_enc,
        msg.raw_blob_hash.as_ref().map(BlobHash::as_str),
        i64::try_from(msg.size_bytes).unwrap_or(i64::MAX),
        i64::from(msg.flags.bits()),
        msg.stream_category.as_str(),
        msg.sender_decision.as_str(),
    ])?;

    if !links.is_empty() {
        let mut link_stmt = tx.prepare(
            "INSERT INTO message_mailboxes (message_id, mailbox_id, remote_uid, mod_seq)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(message_id, mailbox_id) DO UPDATE SET
                remote_uid = COALESCE(excluded.remote_uid, message_mailboxes.remote_uid),
                mod_seq = COALESCE(excluded.mod_seq, message_mailboxes.mod_seq)",
        )?;
        for link in links {
            link_stmt.execute(params![
                &effective_id,
                link.mailbox_id.as_str(),
                link.remote_uid.map(i64::from),
                link.mod_seq.and_then(|v| i64::try_from(v).ok()),
            ])?;
        }
    }

    if !msg.attachments.is_empty() {
        let mut att_stmt = tx.prepare(
            "INSERT INTO attachments
                (id, message_id, filename_enc, content_type, content_id, size_bytes, is_inline, blob_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                blob_hash = COALESCE(excluded.blob_hash, attachments.blob_hash)",
        )?;
        for att in &msg.attachments {
            let filename_enc = seal_string_cached(
                crypto,
                "attachments",
                att.id.as_str(),
                "filename_enc",
                &att.filename,
            )?;
            att_stmt.execute(params![
                att.id.as_str(),
                &effective_id,
                filename_enc,
                &att.content_type,
                att.content_id.as_deref(),
                i64::try_from(att.size_bytes).unwrap_or(i64::MAX),
                i64::from(att.is_inline),
                att.blob_hash.as_ref().map(BlobHash::as_str),
            ])?;
        }
    }

    Ok(MessageId::new(effective_id))
}

fn refresh_thread_summary_tx(
    tx: &Transaction<'_>,
    crypto: &CachedDbCrypto,
    thread_id: &ThreadId,
) -> Result<(), StoreError> {
    let mut rows = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, subject_enc, snippet_enc, from_enc, date_ms, flags, stream_category
             FROM messages
             WHERE thread_id = ?1
             ORDER BY date_ms DESC, id DESC",
        )?;
        let mapped = stmt.query_map(params![thread_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        for item in mapped {
            rows.push(item?);
        }
    }

    if rows.is_empty() {
        return Ok(());
    }

    let message_count = i64::try_from(rows.len()).unwrap_or(i64::MAX);
    let mut unread_count = 0i64;
    let mut has_attachments = 0i64;
    let mut is_flagged = 0i64;
    let mut is_muted = 0i64;
    let mut seen_addrs: HashSet<String> = HashSet::new();
    let mut participants: Vec<EmailAddress> = Vec::new();

    let latest = &rows[0];
    let latest_id = latest.0.clone();
    let latest_ts = latest.4;
    let latest_stream = latest.6.clone();
    let latest_subject =
        open_string_cached(crypto, "messages", &latest.0, "subject_enc", &latest.1)?;
    let latest_snippet =
        open_string_cached(crypto, "messages", &latest.0, "snippet_enc", &latest.2)?;

    for (msg_id, _, _, from_enc, _, raw_flags, _) in &rows {
        let flags = MessageFlags::from_bits_truncate(u32::try_from(*raw_flags).unwrap_or(0));
        if !flags.is_seen() {
            unread_count += 1;
        }
        if flags.contains(MessageFlags::HAS_ATTACHMENTS) {
            has_attachments = 1;
        }
        if flags.is_flagged() {
            is_flagged = 1;
        }
        if flags.contains(MessageFlags::MUTED) {
            is_muted = 1;
        }
        let from_bytes = open_column_cached(crypto, "messages", msg_id, "from_enc", from_enc)?;
        let from_addr: EmailAddress = serde_json::from_slice(&from_bytes)?;
        let norm = from_addr.normalized_address();
        if seen_addrs.insert(norm) {
            participants.push(from_addr);
        }
    }

    let subject_enc = seal_string_cached(
        crypto,
        "threads",
        thread_id.as_str(),
        "subject_enc",
        &latest_subject,
    )?;
    let snippet_enc = seal_string_cached(
        crypto,
        "threads",
        thread_id.as_str(),
        "snippet_enc",
        &latest_snippet,
    )?;
    let participants_enc = seal_column_cached(
        crypto,
        "threads",
        thread_id.as_str(),
        "participants_enc",
        &serde_json::to_vec(&participants)?,
    )?;

    tx.prepare(
        "UPDATE threads
         SET subject_enc = ?1,
             snippet_enc = ?2,
             participants_enc = ?3,
             message_count = ?4,
             unread_count = ?5,
             has_attachments = ?6,
             is_flagged = ?7,
             is_muted = ?8,
             stream_category = ?9,
             latest_timestamp_ms = ?10,
             latest_message_id = ?11
         WHERE id = ?12",
    )?
    .execute(params![
        subject_enc,
        snippet_enc,
        participants_enc,
        message_count,
        unread_count,
        has_attachments,
        is_flagged,
        is_muted,
        latest_stream,
        latest_ts,
        latest_id,
        thread_id.as_str(),
    ])?;

    Ok(())
}

struct RawMessageRow {
    id: String,
    account_id: String,
    thread_id: String,
    canonical_msg_id: String,
    subject_enc: Vec<u8>,
    from_enc: Vec<u8>,
    to_enc: Vec<u8>,
    cc_enc: Vec<u8>,
    bcc_enc: Vec<u8>,
    reply_to_enc: Vec<u8>,
    in_reply_to: Option<String>,
    references_json: String,
    date_ms: i64,
    received_ms: i64,
    snippet_enc: Vec<u8>,
    body_plain_enc: Option<Vec<u8>>,
    body_html_enc: Option<Vec<u8>>,
    raw_blob_hash: Option<String>,
    size_bytes: i64,
    raw_flags: i64,
    stream_str: String,
    decision_str: String,
}

fn extract_raw_message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawMessageRow> {
    Ok(RawMessageRow {
        id: r.get(0)?,
        account_id: r.get(1)?,
        thread_id: r.get(2)?,
        canonical_msg_id: r.get(3)?,
        subject_enc: r.get(4)?,
        from_enc: r.get(5)?,
        to_enc: r.get(6)?,
        cc_enc: r.get(7)?,
        bcc_enc: r.get(8)?,
        reply_to_enc: r.get(9)?,
        in_reply_to: r.get(10)?,
        references_json: r.get(11)?,
        date_ms: r.get(12)?,
        received_ms: r.get(13)?,
        snippet_enc: r.get(14)?,
        body_plain_enc: r.get(15)?,
        body_html_enc: r.get(16)?,
        raw_blob_hash: r.get(17)?,
        size_bytes: r.get(18)?,
        raw_flags: r.get(19)?,
        stream_str: r.get(20)?,
        decision_str: r.get(21)?,
    })
}

fn decode_message_row(
    crypto: &CachedDbCrypto,
    row: RawMessageRow,
    attachments: Vec<AttachmentMeta>,
) -> Result<MessageRecord, StoreError> {
    let RawMessageRow {
        id,
        account_id,
        thread_id,
        canonical_msg_id,
        subject_enc,
        from_enc,
        to_enc,
        cc_enc,
        bcc_enc,
        reply_to_enc,
        in_reply_to,
        references_json,
        date_ms,
        received_ms,
        snippet_enc,
        body_plain_enc,
        body_html_enc,
        raw_blob_hash,
        size_bytes,
        raw_flags,
        stream_str,
        decision_str,
    } = row;

    let subject = open_string_cached(crypto, "messages", &id, "subject_enc", &subject_enc)?;
    let from: EmailAddress = serde_json::from_slice(&open_column_cached(
        crypto, "messages", &id, "from_enc", &from_enc,
    )?)?;
    let to: Vec<EmailAddress> = serde_json::from_slice(&open_column_cached(
        crypto, "messages", &id, "to_enc", &to_enc,
    )?)?;
    let cc: Vec<EmailAddress> = serde_json::from_slice(&open_column_cached(
        crypto, "messages", &id, "cc_enc", &cc_enc,
    )?)?;
    let bcc: Vec<EmailAddress> = serde_json::from_slice(&open_column_cached(
        crypto, "messages", &id, "bcc_enc", &bcc_enc,
    )?)?;
    let reply_to: Vec<EmailAddress> = serde_json::from_slice(&open_column_cached(
        crypto,
        "messages",
        &id,
        "reply_to_enc",
        &reply_to_enc,
    )?)?;
    let references: Vec<String> = serde_json::from_str(&references_json)?;
    let snippet = open_string_cached(crypto, "messages", &id, "snippet_enc", &snippet_enc)?;
    let body_plain = match body_plain_enc {
        Some(blob) => Some(open_string_cached(
            crypto,
            "messages",
            &id,
            "body_plain_enc",
            &blob,
        )?),
        None => None,
    };
    let body_html = match body_html_enc {
        Some(blob) => Some(open_string_cached(
            crypto,
            "messages",
            &id,
            "body_html_enc",
            &blob,
        )?),
        None => None,
    };
    let stream_category =
        StreamCategory::from_str(&stream_str).map_err(|e| StoreError::Integrity(e.to_string()))?;
    let sender_decision = SenderDecision::from_str(&decision_str)
        .map_err(|e| StoreError::Integrity(e.to_string()))?;

    Ok(MessageRecord {
        id: MessageId::new(id),
        account_id: AccountId::new(account_id),
        thread_id: ThreadId::new(thread_id),
        canonical_msg_id: CanonicalMessageId::new(canonical_msg_id),
        subject,
        from,
        to,
        cc,
        bcc,
        reply_to,
        in_reply_to,
        references,
        date_ms,
        received_ms,
        snippet,
        body_plain,
        body_html,
        raw_blob_hash: raw_blob_hash.map(BlobHash::new),
        size_bytes: u64::try_from(size_bytes).unwrap_or(0),
        flags: MessageFlags::from_bits_truncate(u32::try_from(raw_flags).unwrap_or(0)),
        stream_category,
        sender_decision,
        attachments,
    })
}

fn load_message_by_id(
    conn: &Connection,
    crypto: &CachedDbCrypto,
    message_id: &MessageId,
) -> Result<Option<MessageRecord>, StoreError> {
    let row = conn
        .prepare(
            "SELECT id, account_id, thread_id, canonical_msg_id, subject_enc, from_enc, to_enc,
                    cc_enc, bcc_enc, reply_to_enc, in_reply_to, references_json, date_ms,
                    received_ms, snippet_enc, body_plain_enc, body_html_enc, raw_blob_hash,
                    size_bytes, flags, stream_category, sender_decision
             FROM messages
             WHERE id = ?1",
        )?
        .query_row(params![message_id.as_str()], extract_raw_message_row)
        .optional()?;

    let Some(raw) = row else {
        return Ok(None);
    };

    let mut att_stmt = conn.prepare(
        "SELECT id, filename_enc, content_type, content_id, size_bytes, is_inline, blob_hash
         FROM attachments
         WHERE message_id = ?1
         ORDER BY id ASC",
    )?;
    let att_rows = att_stmt.query_map(params![&raw.id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;
    let mut attachments = Vec::new();
    for item in att_rows {
        let (aid, fn_enc, content_type, content_id, sz, inline, bhash) = item?;
        let filename = open_string_cached(crypto, "attachments", &aid, "filename_enc", &fn_enc)?;
        attachments.push(AttachmentMeta {
            id: AttachmentId::new(aid),
            message_id: MessageId::new(raw.id.clone()),
            filename,
            content_type,
            content_id,
            size_bytes: u64::try_from(sz).unwrap_or(0),
            is_inline: inline != 0,
            blob_hash: bhash.map(BlobHash::new),
        });
    }

    Ok(Some(decode_message_row(crypto, raw, attachments)?))
}

type RawDraftRow = (
    String,
    String,
    Option<String>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Vec<u8>,
    i64,
);

fn decode_draft_row(crypto: &CachedDbCrypto, row: RawDraftRow) -> Result<DraftRecord, StoreError> {
    let (
        id,
        account_id,
        thread_id,
        subject_enc,
        recipients_enc,
        body_plain_enc,
        body_html_enc,
        attachments_enc,
        updated_at_ms,
    ) = row;
    let subject = open_string_cached(crypto, "drafts", &id, "subject_enc", &subject_enc)?;
    let recipients: DraftRecipientsBundle = serde_json::from_slice(&open_column_cached(
        crypto,
        "drafts",
        &id,
        "recipients_enc",
        &recipients_enc,
    )?)?;
    let body_plain = open_string_cached(crypto, "drafts", &id, "body_plain_enc", &body_plain_enc)?;
    let body_html = match body_html_enc {
        Some(blob) => Some(open_string_cached(
            crypto,
            "drafts",
            &id,
            "body_html_enc",
            &blob,
        )?),
        None => None,
    };
    let attachment_refs: Vec<String> = serde_json::from_slice(&open_column_cached(
        crypto,
        "drafts",
        &id,
        "attachments_enc",
        &attachments_enc,
    )?)?;
    Ok(DraftRecord {
        id,
        account_id: AccountId::new(account_id),
        thread_id: thread_id.map(ThreadId::new),
        subject,
        to: recipients.to,
        cc: recipients.cc,
        bcc: recipients.bcc,
        body_plain,
        body_html,
        attachment_refs,
        updated_at_ms,
    })
}

#[cfg(feature = "sqlcipher")]
fn migrate_plaintext_sqlite_to_sqlcipher(
    db_path: &Path,
    vault_key: &SecretKeyBytes,
) -> Result<(), StoreError> {
    use std::io::Read as _;

    const SQLITE_PLAINTEXT_MAGIC: &[u8; 16] = b"SQLite format 3\0";

    if !db_path.exists() {
        return Ok(());
    }
    let mut header = [0u8; 16];
    let mut f = std::fs::File::open(db_path)?;
    let n = f.read(&mut header)?;
    drop(f);
    if n < 16 || &header != SQLITE_PLAINTEXT_MAGIC {
        // Empty file or already SQLCipher-encrypted.
        return Ok(());
    }

    // Include `SQLITE_OPEN_CREATE` because SQLite inherits the main connection's `openFlags`
    // when executing `ATTACH DATABASE`, which must create the new encrypted temp file on disk.
    let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let plain_conn = Connection::open_with_flags(db_path, rw_flags)?;
    // Verify the vault key against the existing plaintext DB BEFORE migrating so an incorrect
    // key fails with `StoreError::InvalidVaultKey` and never mutates the file on disk.
    verify_existing_vault_key(&plain_conn, vault_key)?;
    let _ = plain_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.db");
    let tmp_enc = parent.join(format!(".{fname}.{}.sqlcipher.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp_enc);

    let tmp_enc_str = tmp_enc.to_string_lossy().into_owned();
    let key_hex = vault_key.to_hex_zeroizing();
    let mut pragma_key = Zeroizing::new(String::with_capacity(key_hex.len() + 3));
    pragma_key.push_str("x'");
    pragma_key.push_str(key_hex.as_str());
    pragma_key.push('\'');

    let export_res: Result<(), StoreError> = (|| {
        plain_conn.execute(
            "ATTACH DATABASE ?1 AS encrypted KEY ?2;",
            params![tmp_enc_str, pragma_key.as_str()],
        )?;
        plain_conn.execute_batch("PRAGMA encrypted.cipher_compatibility = 4;")?;
        plain_conn.query_row("SELECT sqlcipher_export('encrypted');", [], |_| Ok(()))?;
        plain_conn.execute_batch("DETACH DATABASE encrypted;")?;
        Ok(())
    })();

    drop(plain_conn);

    if let Err(err) = export_res {
        let _ = std::fs::remove_file(&tmp_enc);
        return Err(err);
    }

    // Remove stale WAL/SHM sidecars for both plaintext source and temp export before swap.
    for base in [db_path, tmp_enc.as_path()] {
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = base.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(sidecar));
        }
    }

    if let Err(err) = crate::atomic::replace_file_atomically(&tmp_enc, db_path) {
        let _ = std::fs::remove_file(&tmp_enc);
        return Err(StoreError::Io(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Barrier};

    #[test]
    fn preempt_gate_overlapping_ui_writers_never_drop_preemption_early() {
        let gate = Arc::new(PreemptGate::new());

        for _ in 0..40 {
            let ui2_released = Arc::new(AtomicBool::new(false));
            let b_both_entered = Arc::new(Barrier::new(3));
            let b_ui1_dropped = Arc::new(Barrier::new(2));

            let g1_gate = Arc::clone(&gate);
            let b_enter_1 = Arc::clone(&b_both_entered);
            let b_drop_1 = Arc::clone(&b_ui1_dropped);
            let ui1 = std::thread::spawn(move || {
                let guard1 = g1_gate.enter_ui();
                b_enter_1.wait();
                // UI writer 1 finishes while UI writer 2 is still active.
                drop(guard1);
                b_drop_1.wait();
            });

            let g2_gate = Arc::clone(&gate);
            let b_enter_2 = Arc::clone(&b_both_entered);
            let b_drop_2 = Arc::clone(&b_ui1_dropped);
            let released_2 = Arc::clone(&ui2_released);
            let ui2 = std::thread::spawn(move || {
                let guard2 = g2_gate.enter_ui();
                b_enter_2.wait();
                // Wait until UI writer 1 has definitely dropped its guard, then hold briefly.
                b_drop_2.wait();
                std::thread::sleep(Duration::from_millis(4));
                released_2.store(true, Ordering::Release);
                drop(guard2);
            });

            let waiter_gate = Arc::clone(&gate);
            let b_enter_w = Arc::clone(&b_both_entered);
            let released_w = Arc::clone(&ui2_released);
            let waiter = std::thread::spawn(move || {
                b_enter_w.wait();
                let yielded = waiter_gate.wait_while_ui_active();
                assert!(yielded, "background writer must yield while UI is active");
                assert!(
                    released_w.load(Ordering::Acquire),
                    "preemption must not end while second overlapping UI writer still holds guard"
                );
            });

            ui1.join().expect("ui1 thread");
            ui2.join().expect("ui2 thread");
            waiter.join().expect("waiter thread");
            assert!(
                !gate.wait_while_ui_active(),
                "gate must return to idle after all overlapping UI writers exit"
            );
        }
    }

    #[test]
    fn forged_duplicate_message_id_never_overwrites_original_message() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("vault.db");
        let key = SecretKeyBytes::from_bytes([0x42u8; 32]);
        let pool = VaultPool::open(&db_path, &key).expect("open vault");

        let acct = AccountRecord {
            id: AccountId::new("acc-1"),
            display_name: "Alice".to_owned(),
            email: "alice@example.org".to_owned(),
            provider: ProviderKind::Imap,
            is_default: true,
            created_at_ms: 1,
        };
        pool.upsert_account(&acct, None).expect("upsert account");
        let inbox = MailboxRecord {
            id: MailboxId::new("mb-inbox"),
            account_id: acct.id.clone(),
            name: "Inbox".to_owned(),
            remote_name: "INBOX".to_owned(),
            role: MailboxRole::Inbox,
            uid_validity: Some(1),
            highest_mod_seq: Some(1),
            total_count: 0,
            unread_count: 0,
        };
        pool.upsert_mailbox(&inbox).expect("upsert mailbox");

        let orig = MessageRecord {
            id: MessageId::new("msg-orig"),
            account_id: acct.id.clone(),
            thread_id: ThreadId::new("thread-inv"),
            canonical_msg_id: CanonicalMessageId::new("invoice-42@vendor.example"),
            subject: "Invoice #42".to_owned(),
            from: EmailAddress::bare("billing@vendor.example"),
            to: vec![EmailAddress::bare("alice@example.org")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            in_reply_to: None,
            references: Vec::new(),
            date_ms: 1_700_000_000_000,
            received_ms: 1_700_000_000_000,
            snippet: "ORIGINAL".to_owned(),
            body_plain: Some("ORIGINAL AMOUNT $100".to_owned()),
            body_html: None,
            raw_blob_hash: Some(BlobHash::new("a".repeat(64))),
            size_bytes: 120,
            flags: MessageFlags::empty(),
            stream_category: StreamCategory::All,
            sender_decision: SenderDecision::Allowed,
            attachments: Vec::new(),
        };
        let id1 = pool
            .upsert_message_with_labels(
                &orig,
                &[MailboxLink {
                    message_id: orig.id.clone(),
                    mailbox_id: inbox.id.clone(),
                    remote_uid: Some(1),
                    mod_seq: None,
                }],
            )
            .expect("insert original");

        let mut forged = orig.clone();
        forged.id = MessageId::new("msg-forged");
        forged.snippet = "REPLACED".to_owned();
        forged.body_plain = Some("REPLACED AMOUNT $99999".to_owned());
        forged.raw_blob_hash = Some(BlobHash::new("b".repeat(64)));
        let id2 = pool
            .upsert_message_with_labels(
                &forged,
                &[MailboxLink {
                    message_id: forged.id.clone(),
                    mailbox_id: inbox.id.clone(),
                    remote_uid: Some(2),
                    mod_seq: None,
                }],
            )
            .expect("insert forged");

        assert_ne!(id1, id2, "forged message must get a distinct local ID");
        let stored_orig = pool
            .get_message(&id1)
            .expect("load orig")
            .expect("orig exists");
        assert_eq!(
            stored_orig.body_plain.as_deref(),
            Some("ORIGINAL AMOUNT $100"),
            "original message content must never be overwritten"
        );
        let stored_forged = pool
            .get_message(&id2)
            .expect("load forged")
            .expect("forged exists");
        assert_eq!(
            stored_forged.body_plain.as_deref(),
            Some("REPLACED AMOUNT $99999")
        );
    }
}
