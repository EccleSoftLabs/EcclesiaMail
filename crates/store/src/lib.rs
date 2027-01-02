//! Sovereign encrypted local storage and full-text search for EcclesiaMail.
//!
//! Provides:
//! - [`schema`]: Normalized relational mail schema with many-to-many `message_mailboxes`,
//!   30-day `local_tombstones`, single-flight `mutation_queue`, WAL/memory/secure-delete pragmas,
//!   versioned schema migrations, optional SQLCipher page encryption, and HKDF-separated
//!   XChaCha20-Poly1305 column sealing.
//! - [`pool`]: Dual-writer WAL [`VaultPool`] with atomic UI-pending preemption ensuring
//!   `UI_MUTATION_WRITER` commits preempt `<= 50`-row / `20 ms` `INGESTION_WRITER` chunks.
//! - [`blobs`]: XChaCha20-Poly1305 encrypted [`BlobStore`] with HMAC-SHA256 keyed filenames,
//!   zero-`fsync` read-path LRU recency tracking, deterministic disk-cap eviction, and
//!   [`.noindex`][EphemeralFileGuard] zero-overwriting ephemeral attachment guards.
//! - [`vault_dir`]: Real [`tantivy::Directory`] implementation ([`EncryptedVaultDirectory`])
//!   encrypting every index file on disk in 16 KB per-block `XChaCha20-Poly1305` AEAD frames
//!   under independent HKDF subkeys with keyed disk filenames, an authenticated manifest,
//!   crash-safe atomic persistence, and a RAM LRU block cache.
//! - [`search`]: [`DualTierSearch`] pairing a `< 1 ms` live `RamDirectory` with debounced
//!   flushes into [`EncryptedVaultDirectory`], lazy writer allocation, and structured mail filters.
//!
//! # Examples
//!
//! ```
//! use ecclesiamail_store::ParsedSearchQuery;
//!
//! let parsed: ParsedSearchQuery = "from:alice@example.org has:attachment invoice".parse()?;
//! assert_eq!(parsed.from_terms, vec!["alice@example.org"]);
//! assert_eq!(parsed.has_attachment, Some(true));
//! assert_eq!(parsed.free_terms, vec!["invoice"]);
//! # Ok::<(), std::convert::Infallible>(())
//! ```

mod atomic;
pub mod blobs;
pub mod pool;
pub mod schema;
pub mod search;
pub mod vault_dir;

pub use blobs::{BlobRetention, BlobStore, EphemeralFileGuard, EvictionStats};
pub use pool::{
    CalendarEventRecord, ContactRecord, DEFAULT_TOMBSTONE_TTL_MS, DraftRecord,
    INGESTION_CHUNK_MAX_MS, INGESTION_CHUNK_MAX_ROWS, IngestStats, LocalRetentionPruneReport,
    QueuedMutation, SnippetRecord, TeamNoteRecord, ThreadListQuery, TombstoneKind, VaultPool,
};
pub use schema::{
    MigrationReport, SCHEMA_VERSION, StoreError, apply_connection_pragmas, initialize_vault_schema,
    migrate_vault_schema,
};
pub use search::{DualTierSearch, IndexedEmailDoc, ParsedSearchQuery, SearchHit};
pub use vault_dir::{
    DEFAULT_CACHE_BLOCKS, EncryptedVaultDirectory, VAULT_BLOCK_SIZE, VaultDirectoryStats,
};

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<VaultPool>();
    assert_send_sync::<BlobStore>();
    assert_send_sync::<EncryptedVaultDirectory>();
    assert_send_sync::<DualTierSearch>();
};
