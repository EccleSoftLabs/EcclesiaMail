//! Normalized SQLite/SQLCipher schema, WAL/memory/secure-delete pragmas, versioned schema
//! migrations, key verification, and HKDF-separated AEAD column sealing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use ecclesiamail_crypto::{SecretKeyBytes, derive_subkey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
#[cfg(feature = "sqlcipher")]
use zeroize::Zeroizing;

/// Current relational vault schema version.
pub const SCHEMA_VERSION: u32 = 2;

const VAULT_META_SALT_KEY: &str = "vault_salt";
const VAULT_META_VERIFIER_V1_KEY: &str = "vault_key_verifier";
const VAULT_META_VERIFIER_V2_KEY: &str = "vault_key_verifier_v2";
const VAULT_META_VERSION_KEY: &str = "schema_version";

const FIELD_ENVELOPE_MAGIC_V1: &[u8; 4] = b"EMF1";
const FIELD_ENVELOPE_MAGIC_V2: &[u8; 4] = b"EMF2";

const DB_HKDF_SALT: &[u8] = b"ecclesiamail:db-subkeys:v2";
const DB_HKDF_INFO_COLUMN_AEAD: &[u8] = b"ecclesiamail:db:column-xchacha20poly1305:v2";
const DB_HKDF_INFO_KEY_VERIFIER: &[u8] = b"ecclesiamail:db:key-verifier-hmac:v2";
const DB_HKDF_INFO_LOOKUP_HMAC: &[u8] = b"ecclesiamail:db:lookup-hmac:v2";

type HmacSha256 = Hmac<Sha256>;

/// Summary returned by [`migrate_vault_schema`] describing applied version steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Schema version found before running migrations.
    pub from_version: u32,
    /// Schema version active after running migrations.
    pub to_version: u32,
    /// Ordered list of target schema versions applied during this run.
    pub applied_steps: Vec<u32>,
}

/// Errors returned by EcclesiaMail storage, blob, and encrypted search subsystems.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// Provided vault key failed cryptographic verification against the existing database or manifest.
    #[error("invalid vault encryption key")]
    InvalidVaultKey,
    /// Database schema version is newer than supported by this build.
    #[error("unsupported vault schema version {found} (max supported: {max_supported})")]
    UnsupportedSchemaVersion {
        /// Version recorded inside `vault_meta`.
        found: u32,
        /// Maximum schema version supported by this binary.
        max_supported: u32,
    },
    /// Underlying SQLite / SQLCipher error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem I/O failure.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Authenticated encryption or decryption failure indicating corruption or key mismatch.
    #[error("vault cryptographic authentication failed: {0}")]
    Crypto(String),
    /// Content integrity check failed (for example SHA-256 mismatch on blob read).
    #[error("storage integrity check failed: {0}")]
    Integrity(String),
    /// Full-text search index error.
    #[error("search index error: {0}")]
    Search(#[from] tantivy::TantivyError),
    /// Requested record was not found.
    #[error("record not found: {0}")]
    NotFound(String),
    /// Internal synchronization lock was poisoned.
    #[error("internal store lock poisoned")]
    LockPoisoned,
}

/// Complete normalized relational DDL (v2) for EcclesiaMail's sovereign local vault.
pub(crate) const SCHEMA_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY NOT NULL,
    applied_at_ms INTEGER NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    display_name_enc BLOB,
    email_enc BLOB,
    provider TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    credentials_enc BLOB,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mailboxes (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    remote_name TEXT NOT NULL,
    role TEXT NOT NULL,
    uid_validity INTEGER,
    highest_mod_seq INTEGER,
    total_count INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE(account_id, remote_name)
);

CREATE INDEX IF NOT EXISTS idx_mailboxes_account ON mailboxes(account_id, role);

CREATE TABLE IF NOT EXISTS threads (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    subject_enc BLOB NOT NULL,
    snippet_enc BLOB NOT NULL,
    participants_enc BLOB NOT NULL,
    message_count INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    has_attachments INTEGER NOT NULL DEFAULT 0,
    is_flagged INTEGER NOT NULL DEFAULT 0,
    is_muted INTEGER NOT NULL DEFAULT 0,
    stream_category TEXT NOT NULL DEFAULT 'all',
    latest_timestamp_ms INTEGER NOT NULL DEFAULT 0,
    latest_message_id TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_threads_stream_time
    ON threads(account_id, stream_category, latest_timestamp_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_threads_time
    ON threads(account_id, latest_timestamp_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_threads_unread
    ON threads(account_id, id) WHERE unread_count > 0;

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    canonical_msg_id TEXT NOT NULL,
    subject_enc BLOB NOT NULL,
    from_enc BLOB NOT NULL,
    to_enc BLOB NOT NULL,
    cc_enc BLOB NOT NULL,
    bcc_enc BLOB NOT NULL,
    reply_to_enc BLOB NOT NULL,
    in_reply_to TEXT,
    references_json TEXT NOT NULL,
    date_ms INTEGER NOT NULL,
    received_ms INTEGER NOT NULL,
    snippet_enc BLOB NOT NULL,
    body_plain_enc BLOB,
    body_html_enc BLOB,
    raw_blob_hash TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    flags INTEGER NOT NULL DEFAULT 0,
    stream_category TEXT NOT NULL DEFAULT 'all',
    sender_decision TEXT NOT NULL DEFAULT 'pending',
    UNIQUE(account_id, canonical_msg_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_thread_date ON messages(thread_id, date_ms ASC);
CREATE INDEX IF NOT EXISTS idx_messages_account_date ON messages(account_id, date_ms DESC);

CREATE TABLE IF NOT EXISTS message_mailboxes (
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    remote_uid INTEGER,
    mod_seq INTEGER,
    PRIMARY KEY (message_id, mailbox_id)
);

CREATE INDEX IF NOT EXISTS idx_mm_mailbox_uid ON message_mailboxes(mailbox_id, remote_uid);
CREATE INDEX IF NOT EXISTS idx_mm_mailbox_msg ON message_mailboxes(mailbox_id, message_id);

CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY NOT NULL,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    filename_enc BLOB NOT NULL,
    content_type TEXT NOT NULL,
    content_id TEXT,
    size_bytes INTEGER NOT NULL,
    is_inline INTEGER NOT NULL DEFAULT 0,
    blob_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_attachments_msg ON attachments(message_id);

CREATE TABLE IF NOT EXISTS drafts (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    thread_id TEXT,
    subject_enc BLOB NOT NULL,
    recipients_enc BLOB NOT NULL,
    body_plain_enc BLOB NOT NULL,
    body_html_enc BLOB,
    attachments_enc BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drafts_account_updated
    ON drafts(account_id, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS mutation_queue (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    canonical_msg_id TEXT NOT NULL,
    mailbox_id TEXT,
    remote_uid INTEGER,
    op_kind TEXT NOT NULL,
    payload_enc BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    leased_until_ms INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_mutation_due
    ON mutation_queue(account_id, leased_until_ms ASC, created_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_mutation_canonical
    ON mutation_queue(account_id, canonical_msg_id);

CREATE TABLE IF NOT EXISTS local_tombstones (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    canonical_msg_id TEXT NOT NULL,
    tombstone_kind TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, canonical_msg_id, tombstone_kind)
);

CREATE INDEX IF NOT EXISTS idx_tombstones_expiry ON local_tombstones(expires_at_ms ASC);

CREATE TABLE IF NOT EXISTS blob_entries (
    blob_hash TEXT PRIMARY KEY NOT NULL,
    size_bytes INTEGER NOT NULL,
    last_accessed_ms INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blob_lru ON blob_entries(pinned ASC, last_accessed_ms ASC);

CREATE TABLE IF NOT EXISTS sender_gate (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    sender_addr_hash TEXT NOT NULL,
    sender_addr_enc BLOB NOT NULL,
    decision TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (account_id, sender_addr_hash)
);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    name_enc BLOB,
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 0,
    rule_json_enc BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rules_priority ON rules(account_id, priority ASC, id ASC);

CREATE TABLE IF NOT EXISTS snippets (
    id TEXT PRIMARY KEY NOT NULL,
    trigger_key TEXT NOT NULL UNIQUE,
    title_enc BLOB NOT NULL,
    body_enc BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS team_notes (
    id TEXT PRIMARY KEY NOT NULL,
    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    author_enc BLOB NOT NULL,
    body_enc BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_notes_thread ON team_notes(thread_id, created_at_ms ASC);

CREATE TABLE IF NOT EXISTS calendar_events (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    calendar_href TEXT NOT NULL,
    uid TEXT NOT NULL,
    start_ms INTEGER NOT NULL,
    end_ms INTEGER NOT NULL,
    etag TEXT,
    ics_enc BLOB NOT NULL,
    UNIQUE(account_id, calendar_href, uid)
);

CREATE INDEX IF NOT EXISTS idx_calendar_window ON calendar_events(account_id, start_ms ASC, end_ms ASC);

CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email_hash TEXT NOT NULL,
    display_name_enc BLOB NOT NULL,
    email_enc BLOB NOT NULL,
    etag TEXT,
    vcard_enc BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contacts_email ON contacts(account_id, email_hash);

CREATE TABLE IF NOT EXISTS settings_kv (
    key TEXT PRIMARY KEY NOT NULL,
    value_enc BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
"#;

/// Applies SQLCipher key pragma (when built with `--features sqlcipher`) and enforces
/// WAL, `temp_store = MEMORY`, and `secure_delete = ON` unconditionally on every connection.
///
/// # Errors
///
/// Returns [`StoreError::InvalidVaultKey`] if SQLCipher rejects the key on an existing encrypted
/// database, or [`StoreError::Sqlite`] for other database errors.
pub fn apply_connection_pragmas(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<(), StoreError> {
    #[cfg(feature = "sqlcipher")]
    {
        let key_hex = vault_key.to_hex_zeroizing();
        let mut pragma_key = Zeroizing::new(String::with_capacity(key_hex.len() + 3));
        pragma_key.push_str("x'");
        pragma_key.push_str(key_hex.as_str());
        pragma_key.push('\'');
        conn.pragma_update(None, "key", pragma_key.as_str())
            .map_err(|_| StoreError::InvalidVaultKey)?;
        conn.pragma_update(None, "cipher_compatibility", 4)
            .map_err(|_| StoreError::InvalidVaultKey)?;
        // Force page 1 read to detect an invalid SQLCipher key immediately.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|_| StoreError::InvalidVaultKey)?;
    }
    #[cfg(not(feature = "sqlcipher"))]
    let _ = vault_key;

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA temp_store = MEMORY;
         PRAGMA secure_delete = ON;
         PRAGMA cache_size = -16384;
         PRAGMA wal_autocheckpoint = 2000;
         PRAGMA journal_size_limit = 67108864;",
    )?;
    Ok(())
}

/// Initializes all normalized vault tables, verifies or creates the cryptographic vault key tag,
/// and runs [`migrate_vault_schema`] for existing databases from older schema versions.
///
/// # Errors
///
/// Returns [`StoreError::InvalidVaultKey`] if the database was created with a different key, or
/// [`StoreError::UnsupportedSchemaVersion`] if the vault was created by a newer schema version.
pub fn initialize_vault_schema(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<(), StoreError> {
    apply_connection_pragmas(conn, vault_key)?;

    let has_vault_meta: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();

    let is_existing = if has_vault_meta {
        conn.query_row(
            "SELECT 1 FROM vault_meta WHERE key = ?1",
            params![VAULT_META_SALT_KEY],
            |_| Ok(()),
        )
        .optional()?
        .is_some()
    } else {
        false
    };

    if is_existing {
        verify_existing_vault_key(conn, vault_key)?;
        let _ = migrate_vault_schema(conn, vault_key)?;
        return Ok(());
    }

    conn.execute_batch(SCHEMA_DDL)?;
    initialize_new_vault_meta(conn, vault_key)?;
    Ok(())
}

/// Runs transactional versioned schema migrations from the recorded `schema_version` up to
/// [`SCHEMA_VERSION`] without losing existing user data.
///
/// # Errors
///
/// Returns [`StoreError::InvalidVaultKey`] if key verification fails,
/// [`StoreError::UnsupportedSchemaVersion`] if the on-disk schema version exceeds
/// [`SCHEMA_VERSION`], or [`StoreError::Sqlite`] / [`StoreError::Crypto`] on migration failure.
pub fn migrate_vault_schema(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<MigrationReport, StoreError> {
    verify_existing_vault_key(conn, vault_key)?;
    let from_version = read_schema_version(conn)?;

    if from_version > SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: from_version,
            max_supported: SCHEMA_VERSION,
        });
    }

    if from_version == SCHEMA_VERSION {
        // Ensure migration audit table and unread partial index exist on current databases.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at_ms INTEGER NOT NULL,
                description TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_threads_unread
                ON threads(account_id, id) WHERE unread_count > 0;",
        )?;
        return Ok(MigrationReport {
            from_version,
            to_version: from_version,
            applied_steps: Vec::new(),
        });
    }

    let mut current = from_version;
    let mut applied_steps = Vec::new();

    while current < SCHEMA_VERSION {
        let next = current + 1;
        conn.execute_batch("SAVEPOINT vault_schema_migrate;")?;
        let step_res = match next {
            2 => migrate_v1_to_v2(conn, vault_key),
            _ => Err(StoreError::UnsupportedSchemaVersion {
                found: next,
                max_supported: SCHEMA_VERSION,
            }),
        };
        match step_res {
            Ok(description) => {
                let now_ms = Utc::now().timestamp_millis();
                conn.execute(
                    "INSERT OR REPLACE INTO schema_migrations (version, applied_at_ms, description)
                     VALUES (?1, ?2, ?3)",
                    params![i64::from(next), now_ms, description],
                )?;
                conn.execute(
                    "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
                    params![VAULT_META_VERSION_KEY, next.to_le_bytes().as_slice()],
                )?;
                conn.execute_batch("RELEASE SAVEPOINT vault_schema_migrate;")?;
                current = next;
                applied_steps.push(next);
            }
            Err(err) => {
                let _ = conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT vault_schema_migrate;
                     RELEASE SAVEPOINT vault_schema_migrate;",
                );
                return Err(err);
            }
        }
    }

    Ok(MigrationReport {
        from_version,
        to_version: current,
        applied_steps,
    })
}

/// Reads the recorded schema version from `vault_meta`.
pub(crate) fn read_schema_version(conn: &Connection) -> Result<u32, StoreError> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![VAULT_META_VERSION_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let Some(bytes) = raw else {
        return Ok(1);
    };
    if bytes.len() == 4 {
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else if let Ok(text) = std::str::from_utf8(&bytes)
        && let Ok(ver) = text.trim().parse::<u32>()
    {
        Ok(ver)
    } else {
        Err(StoreError::Integrity(
            "corrupted schema_version in vault_meta".to_owned(),
        ))
    }
}

fn migrate_v1_to_v2(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<&'static str, StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY NOT NULL,
            applied_at_ms INTEGER NOT NULL,
            description TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS drafts (
            id TEXT PRIMARY KEY NOT NULL,
            account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
            thread_id TEXT,
            subject_enc BLOB NOT NULL,
            recipients_enc BLOB NOT NULL,
            body_plain_enc BLOB NOT NULL,
            body_html_enc BLOB,
            attachments_enc BLOB NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drafts_account_updated
            ON drafts(account_id, updated_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_threads_unread
            ON threads(account_id, id) WHERE unread_count > 0;",
    )?;

    if !table_has_column(conn, "accounts", "display_name_enc")? {
        conn.execute_batch("ALTER TABLE accounts ADD COLUMN display_name_enc BLOB;")?;
    }
    if !table_has_column(conn, "accounts", "email_enc")? {
        conn.execute_batch("ALTER TABLE accounts ADD COLUMN email_enc BLOB;")?;
    }
    if !table_has_column(conn, "rules", "name_enc")? {
        conn.execute_batch("ALTER TABLE rules ADD COLUMN name_enc BLOB;")?;
    }

    // Encrypt any legacy v1 plaintext account display_name / email columns in place without data loss.
    let legacy_accounts: Vec<(String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT id, display_name, email FROM accounts
             WHERE display_name_enc IS NULL OR email_enc IS NULL",
        )?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for item in mapped {
            out.push(item?);
        }
        out
    };
    for (id, display_name, email) in legacy_accounts {
        let display_name_enc = seal_string(
            vault_key,
            "accounts",
            &id,
            "display_name_enc",
            &display_name,
        )?;
        let email_enc = seal_string(vault_key, "accounts", &id, "email_enc", &email)?;
        let email_token = keyed_lookup_token(vault_key, "accounts-email", &email)?;
        conn.execute(
            "UPDATE accounts
             SET display_name = '',
                 email = ?1,
                 display_name_enc = ?2,
                 email_enc = ?3
             WHERE id = ?4",
            params![email_token, display_name_enc, email_enc, id],
        )?;
    }

    // Encrypt any legacy v1 plaintext rule names without data loss.
    let legacy_rules: Vec<(String, String)> = {
        let mut stmt = conn.prepare("SELECT id, name FROM rules WHERE name_enc IS NULL")?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = Vec::new();
        for item in mapped {
            out.push(item?);
        }
        out
    };
    for (id, name) in legacy_rules {
        let name_enc = seal_string(vault_key, "rules", &id, "name_enc", &name)?;
        conn.execute(
            "UPDATE rules SET name = '', name_enc = ?1 WHERE id = ?2",
            params![name_enc, id],
        )?;
    }

    // Write dedicated HKDF v2 verifier alongside existing salt.
    let salt: Vec<u8> = conn.query_row(
        "SELECT value FROM vault_meta WHERE key = ?1",
        params![VAULT_META_SALT_KEY],
        |r| r.get(0),
    )?;
    let verifier_v2 = compute_vault_key_verifier_v2(vault_key, &salt)?;
    conn.execute(
        "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![VAULT_META_VERIFIER_V2_KEY, verifier_v2.as_slice()],
    )?;

    Ok("v2: encrypted drafts table, encrypted account/rule metadata, and HKDF verifier")
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, StoreError> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma)?;
    let names: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names.iter().any(|n| n == column))
}

/// Verifies an existing database's cryptographic key tag against `vault_key`.
///
/// Prefers the HKDF-separated v2 verifier when present, falling back to the v1 verifier for
/// pre-migration databases.
///
/// # Errors
///
/// Returns [`StoreError::InvalidVaultKey`] if the key does not match the database's HMAC verifier.
pub(crate) fn verify_existing_vault_key(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<(), StoreError> {
    let salt: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![VAULT_META_SALT_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let Some(salt) = salt else {
        return Err(StoreError::InvalidVaultKey);
    };

    let stored_v2: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![VAULT_META_VERIFIER_V2_KEY],
            |r| r.get(0),
        )
        .optional()?;

    if let Some(mac_v2) = stored_v2 {
        let expected = compute_vault_key_verifier_v2(vault_key, &salt)?;
        if !bool::from(expected.as_slice().ct_eq(mac_v2.as_slice())) {
            return Err(StoreError::InvalidVaultKey);
        }
        return Ok(());
    }

    let stored_v1: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM vault_meta WHERE key = ?1",
            params![VAULT_META_VERIFIER_V1_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let Some(mac_v1) = stored_v1 else {
        return Err(StoreError::InvalidVaultKey);
    };
    let expected = compute_vault_key_verifier_v1(vault_key, &salt)?;
    if !bool::from(expected.as_slice().ct_eq(mac_v1.as_slice())) {
        return Err(StoreError::InvalidVaultKey);
    }
    Ok(())
}

fn initialize_new_vault_meta(
    conn: &Connection,
    vault_key: &SecretKeyBytes,
) -> Result<(), StoreError> {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let verifier_v2 = compute_vault_key_verifier_v2(vault_key, &salt)?;
    let now_ms = Utc::now().timestamp_millis();

    conn.execute(
        "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![VAULT_META_SALT_KEY, salt.as_slice()],
    )?;
    conn.execute(
        "INSERT INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![VAULT_META_VERIFIER_V2_KEY, verifier_v2.as_slice()],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
        params![
            VAULT_META_VERSION_KEY,
            SCHEMA_VERSION.to_le_bytes().as_slice()
        ],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO schema_migrations (version, applied_at_ms, description)
         VALUES (?1, ?2, ?3)",
        params![
            i64::from(SCHEMA_VERSION),
            now_ms,
            "initial v2 encrypted vault schema"
        ],
    )?;

    Ok(())
}

fn derive_db_column_aead_key(vault_key: &SecretKeyBytes) -> Result<SecretKeyBytes, StoreError> {
    derive_subkey(vault_key.as_bytes(), DB_HKDF_SALT, DB_HKDF_INFO_COLUMN_AEAD)
        .map_err(|e| StoreError::Crypto(e.to_string()))
}

fn derive_db_verifier_key(vault_key: &SecretKeyBytes) -> Result<SecretKeyBytes, StoreError> {
    derive_subkey(
        vault_key.as_bytes(),
        DB_HKDF_SALT,
        DB_HKDF_INFO_KEY_VERIFIER,
    )
    .map_err(|e| StoreError::Crypto(e.to_string()))
}

fn derive_db_lookup_hmac_key(vault_key: &SecretKeyBytes) -> Result<SecretKeyBytes, StoreError> {
    derive_subkey(vault_key.as_bytes(), DB_HKDF_SALT, DB_HKDF_INFO_LOOKUP_HMAC)
        .map_err(|e| StoreError::Crypto(e.to_string()))
}

fn compute_vault_key_verifier_v1(
    vault_key: &SecretKeyBytes,
    salt: &[u8],
) -> Result<[u8; 32], StoreError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(vault_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:vault-key-verifier:v1\0");
    mac.update(salt);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn compute_vault_key_verifier_v2_with_key(
    verifier_key: &SecretKeyBytes,
    salt: &[u8],
) -> Result<[u8; 32], StoreError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(verifier_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:vault-key-verifier:v2\0");
    mac.update(salt);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn compute_vault_key_verifier_v2(
    vault_key: &SecretKeyBytes,
    salt: &[u8],
) -> Result<[u8; 32], StoreError> {
    let subkey = derive_db_verifier_key(vault_key)?;
    compute_vault_key_verifier_v2_with_key(&subkey, salt)
}

/// Pre-derived database cryptographic primitives cached once per database pool.
///
/// Pre-computes the HKDF-SHA256 column AEAD cipher (plus legacy v1 fallback cipher),
/// lookup HMAC subkey, and key-verifier subkey so hot column reads and writes avoid
/// per-column HKDF derivation and key-schedule setup.
pub struct CachedDbCrypto {
    column_cipher: XChaCha20Poly1305,
    legacy_column_cipher: XChaCha20Poly1305,
    lookup_hmac_key: SecretKeyBytes,
    verifier_key: SecretKeyBytes,
}

impl std::fmt::Debug for CachedDbCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedDbCrypto").finish_non_exhaustive()
    }
}

impl CachedDbCrypto {
    /// Derives and caches database AEAD ciphers and HMAC subkeys once from `vault_key`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if HKDF subkey derivation or cipher setup fails.
    pub fn new(vault_key: &SecretKeyBytes) -> Result<Self, StoreError> {
        let col_key = derive_db_column_aead_key(vault_key)?;
        let column_cipher = XChaCha20Poly1305::new_from_slice(col_key.as_bytes())
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let legacy_column_cipher = XChaCha20Poly1305::new_from_slice(vault_key.as_bytes())
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let lookup_hmac_key = derive_db_lookup_hmac_key(vault_key)?;
        let verifier_key = derive_db_verifier_key(vault_key)?;
        Ok(Self {
            column_cipher,
            legacy_column_cipher,
            lookup_hmac_key,
            verifier_key,
        })
    }

    /// Computes the HKDF-separated v2 vault key verifier tag for `salt`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if HMAC setup fails.
    pub fn compute_key_verifier_v2(&self, salt: &[u8]) -> Result<[u8; 32], StoreError> {
        compute_vault_key_verifier_v2_with_key(&self.verifier_key, salt)
    }

    /// Computes a keyed HMAC-SHA256 lookup token using the cached lookup subkey.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if HMAC setup fails.
    pub fn keyed_lookup_token(&self, domain: &str, value: &str) -> Result<String, StoreError> {
        keyed_lookup_token_with_key(&self.lookup_hmac_key, domain, value)
    }

    /// Encrypts a column payload with the cached v2 `XChaCha20-Poly1305` cipher.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if authenticated encryption fails.
    pub fn seal_column(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        seal_column_with_cipher(&self.column_cipher, table, row_id, column, plaintext)
    }

    /// Decrypts a column payload sealed as `EMF2` or legacy `EMF1` using cached ciphers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] for malformed envelopes or [`StoreError::InvalidVaultKey`]
    /// if AEAD authentication fails.
    pub fn open_column(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        blob: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        if blob.len() < 4 + 24 + 16 {
            return Err(StoreError::Crypto(format!(
                "corrupted encrypted field envelope in {table}.{column}"
            )));
        }
        let cipher = if &blob[..4] == FIELD_ENVELOPE_MAGIC_V2 {
            &self.column_cipher
        } else if &blob[..4] == FIELD_ENVELOPE_MAGIC_V1 {
            &self.legacy_column_cipher
        } else {
            return Err(StoreError::Crypto(format!(
                "corrupted encrypted field envelope in {table}.{column}"
            )));
        };
        open_column_with_cipher(cipher, table, row_id, column, blob)
    }

    /// Encrypts a UTF-8 string column using the cached v2 cipher.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`] if authenticated encryption fails.
    pub fn seal_string(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        value: &str,
    ) -> Result<Vec<u8>, StoreError> {
        self.seal_column(table, row_id, column, value.as_bytes())
    }

    /// Decrypts a UTF-8 string column using cached ciphers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Crypto`], [`StoreError::InvalidVaultKey`], or
    /// [`StoreError::Integrity`] if decryption or UTF-8 validation fails.
    pub fn open_string(
        &self,
        table: &str,
        row_id: &str,
        column: &str,
        blob: &[u8],
    ) -> Result<String, StoreError> {
        let bytes = self.open_column(table, row_id, column, blob)?;
        String::from_utf8(bytes)
            .map_err(|e| StoreError::Integrity(format!("invalid UTF-8 in {table}.{column}: {e}")))
    }
}

#[inline]
fn with_column_aad<R>(table: &str, row_id: &str, column: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    const STACK_CAP: usize = 256;
    let total_len = table
        .len()
        .saturating_add(row_id.len())
        .saturating_add(column.len())
        .saturating_add(2);
    if total_len <= STACK_CAP {
        let mut buf = [0u8; STACK_CAP];
        let mut pos = 0;
        buf[pos..pos + table.len()].copy_from_slice(table.as_bytes());
        pos += table.len();
        buf[pos] = b':';
        pos += 1;
        buf[pos..pos + row_id.len()].copy_from_slice(row_id.as_bytes());
        pos += row_id.len();
        buf[pos] = b':';
        pos += 1;
        buf[pos..pos + column.len()].copy_from_slice(column.as_bytes());
        pos += column.len();
        f(&buf[..pos])
    } else {
        let mut buf = Vec::with_capacity(total_len);
        buf.extend_from_slice(table.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(row_id.as_bytes());
        buf.push(b':');
        buf.extend_from_slice(column.as_bytes());
        f(&buf)
    }
}

fn keyed_lookup_token_with_key(
    key: &SecretKeyBytes,
    domain: &str,
    value: &str,
) -> Result<String, StoreError> {
    let trimmed = value.trim().as_bytes();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:db-lookup:v2\0");
    mac.update(domain.as_bytes());
    mac.update(b"\0");
    let mut lower_buf = [0u8; 128];
    for chunk in trimmed.chunks(lower_buf.len()) {
        for (dst, &src) in lower_buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        mac.update(&lower_buf[..chunk.len()]);
    }
    let digest = mac.finalize().into_bytes();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest.as_slice() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn seal_column_with_cipher(
    cipher: &XChaCha20Poly1305,
    table: &str,
    row_id: &str,
    column: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = with_column_aad(table, row_id, column, |aad| {
        cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| StoreError::Crypto(e.to_string()))
    })?;

    let mut out = Vec::with_capacity(4 + 24 + ct.len());
    out.extend_from_slice(FIELD_ENVELOPE_MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_column_with_cipher(
    cipher: &XChaCha20Poly1305,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let nonce = XNonce::from_slice(&blob[4..28]);
    with_column_aad(table, row_id, column, |aad| {
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &blob[28..],
                    aad,
                },
            )
            .map_err(|_| StoreError::InvalidVaultKey)
    })
}

/// Computes a keyed HMAC-SHA256 deterministic lookup token so indexed unique/lookup columns
/// never expose plaintext email addresses on disk.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if subkey derivation or HMAC setup fails.
pub fn keyed_lookup_token(
    vault_key: &SecretKeyBytes,
    domain: &str,
    value: &str,
) -> Result<String, StoreError> {
    let key = derive_db_lookup_hmac_key(vault_key)?;
    keyed_lookup_token_with_key(&key, domain, value)
}

/// Computes a keyed HMAC-SHA256 deterministic lookup token using a pre-derived [`CachedDbCrypto`].
///
/// Produces byte-for-byte identical output to [`keyed_lookup_token`] without repeating HKDF.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if HMAC setup fails.
pub fn keyed_lookup_token_cached(
    crypto: &CachedDbCrypto,
    domain: &str,
    value: &str,
) -> Result<String, StoreError> {
    crypto.keyed_lookup_token(domain, value)
}

/// Encrypts a sensitive column payload with XChaCha20-Poly1305 under the dedicated HKDF DB
/// column subkey, bound via AAD to `(table, row_id, column)`.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if subkey derivation or encryption fails.
pub fn seal_column(
    vault_key: &SecretKeyBytes,
    table: &str,
    row_id: &str,
    column: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let col_key = derive_db_column_aead_key(vault_key)?;
    let cipher = XChaCha20Poly1305::new_from_slice(col_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    seal_column_with_cipher(&cipher, table, row_id, column, plaintext)
}

/// Encrypts a sensitive column payload using a pre-derived [`CachedDbCrypto`] cipher.
///
/// Produces the exact same `EMF2` envelope format as [`seal_column`] without repeating HKDF
/// derivation or heap AAD formatting.
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if authenticated encryption fails.
pub fn seal_column_cached(
    crypto: &CachedDbCrypto,
    table: &str,
    row_id: &str,
    column: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    crypto.seal_column(table, row_id, column, plaintext)
}

/// Decrypts a sensitive column payload sealed by [`seal_column`] (supports both `EMF2` HKDF
/// subkey envelopes and legacy `EMF1` v1 envelopes for seamless schema upgrades).
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] for malformed envelopes or [`StoreError::InvalidVaultKey`]
/// if AEAD authentication fails.
pub fn open_column(
    vault_key: &SecretKeyBytes,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    if blob.len() < 4 + 24 + 16 {
        return Err(StoreError::Crypto(format!(
            "corrupted encrypted field envelope in {table}.{column}"
        )));
    }
    let key = if &blob[..4] == FIELD_ENVELOPE_MAGIC_V2 {
        derive_db_column_aead_key(vault_key)?
    } else if &blob[..4] == FIELD_ENVELOPE_MAGIC_V1 {
        vault_key.clone()
    } else {
        return Err(StoreError::Crypto(format!(
            "corrupted encrypted field envelope in {table}.{column}"
        )));
    };

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    open_column_with_cipher(&cipher, table, row_id, column, blob)
}

/// Decrypts a sensitive column payload sealed by [`seal_column`] or [`seal_column_cached`]
/// using pre-derived [`CachedDbCrypto`] ciphers (supporting both `EMF2` and legacy `EMF1`).
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] for malformed envelopes or [`StoreError::InvalidVaultKey`]
/// if AEAD authentication fails.
pub fn open_column_cached(
    crypto: &CachedDbCrypto,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    crypto.open_column(table, row_id, column, blob)
}

/// Encrypts a UTF-8 string column with [`seal_column`].
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if encryption fails.
pub fn seal_string(
    vault_key: &SecretKeyBytes,
    table: &str,
    row_id: &str,
    column: &str,
    value: &str,
) -> Result<Vec<u8>, StoreError> {
    seal_column(vault_key, table, row_id, column, value.as_bytes())
}

/// Encrypts a UTF-8 string column with [`seal_column_cached`].
///
/// # Errors
///
/// Returns [`StoreError::Crypto`] if encryption fails.
pub fn seal_string_cached(
    crypto: &CachedDbCrypto,
    table: &str,
    row_id: &str,
    column: &str,
    value: &str,
) -> Result<Vec<u8>, StoreError> {
    crypto.seal_string(table, row_id, column, value)
}

/// Decrypts a UTF-8 string column with [`open_column`].
///
/// # Errors
///
/// Returns [`StoreError::Crypto`], [`StoreError::InvalidVaultKey`], or
/// [`StoreError::Integrity`] if decryption or UTF-8 validation fails.
pub fn open_string(
    vault_key: &SecretKeyBytes,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> Result<String, StoreError> {
    let bytes = open_column(vault_key, table, row_id, column, blob)?;
    String::from_utf8(bytes)
        .map_err(|e| StoreError::Integrity(format!("invalid UTF-8 in {table}.{column}: {e}")))
}

/// Decrypts a UTF-8 string column with [`open_column_cached`].
///
/// # Errors
///
/// Returns [`StoreError::Crypto`], [`StoreError::InvalidVaultKey`], or
/// [`StoreError::Integrity`] if decryption or UTF-8 validation fails.
pub fn open_string_cached(
    crypto: &CachedDbCrypto,
    table: &str,
    row_id: &str,
    column: &str,
    blob: &[u8],
) -> Result<String, StoreError> {
    crypto.open_string(table, row_id, column, blob)
}
