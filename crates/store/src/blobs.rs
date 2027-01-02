//! XChaCha20-Poly1305 encrypted content-addressed [`BlobStore`] with keyed HMAC-SHA256 disk
//! filenames, deterministic LRU eviction without read-path `fsync`, crash-safe atomic writes,
//! and [`.noindex`][EphemeralFileGuard] zero-overwriting ephemeral attachment guards.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ecclesiamail_core::BlobHash;
use ecclesiamail_crypto::{SecretKeyBytes, derive_subkey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::atomic::atomic_write_file;
use crate::schema::StoreError;

const BLOB_MAGIC_V1: &[u8; 4] = b"EMB1";
const BLOB_MAGIC_V2: &[u8; 4] = b"EMB2";
const LEDGER_MAGIC_V1: &[u8; 4] = b"EML1";
const LEDGER_MAGIC_V2: &[u8; 4] = b"EML2";
const LEDGER_FILENAME: &str = "blob_ledger.enc";
const EPHEMERAL_SUBDIR: &str = "ephemeral.noindex";

const BLOB_HKDF_SALT: &[u8] = b"ecclesiamail:blobs:v2";
const BLOB_HKDF_INFO_AEAD: &[u8] = b"blob-xchacha20poly1305";
const BLOB_HKDF_INFO_LEDGER: &[u8] = b"ledger-xchacha20poly1305";
const BLOB_HKDF_INFO_FILENAME: &[u8] = b"filename-hmac-sha256";

type HmacSha256 = Hmac<Sha256>;

/// Retention policy for a blob stored inside [`BlobStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobRetention {
    /// Eligible for automatic LRU eviction when disk usage exceeds the configured cap.
    Cacheable,
    /// Pinned against automatic LRU eviction (for example unsent outbox attachments).
    Pinned,
}

/// Statistics returned by [`BlobStore::evict_to_cap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EvictionStats {
    /// Number of blobs evicted and securely scrubbed.
    pub blobs_evicted: usize,
    /// Total ciphertext bytes reclaimed from disk.
    pub bytes_reclaimed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobLedgerEntry {
    size_bytes: u64,
    access_seq: u64,
    retention: BlobRetention,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BlobLedger {
    next_seq: u64,
    entries: HashMap<String, BlobLedgerEntry>,
}

#[derive(Debug, Default)]
struct LedgerState {
    ledger: BlobLedger,
    dirty: bool,
    created_shards: HashSet<[u8; 2]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LedgerFlush {
    Immediate,
    Deferred,
}

struct BlobSubkeys {
    legacy_key: SecretKeyBytes,
    blob_aead_key: SecretKeyBytes,
    ledger_aead_key: SecretKeyBytes,
    filename_hmac_key: SecretKeyBytes,
}

impl BlobSubkeys {
    fn derive(master: &SecretKeyBytes) -> Result<Self, StoreError> {
        let blob_aead_key = derive_subkey(master.as_bytes(), BLOB_HKDF_SALT, BLOB_HKDF_INFO_AEAD)
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let ledger_aead_key =
            derive_subkey(master.as_bytes(), BLOB_HKDF_SALT, BLOB_HKDF_INFO_LEDGER)
                .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let filename_hmac_key =
            derive_subkey(master.as_bytes(), BLOB_HKDF_SALT, BLOB_HKDF_INFO_FILENAME)
                .map_err(|e| StoreError::Crypto(e.to_string()))?;
        Ok(Self {
            legacy_key: master.clone(),
            blob_aead_key,
            ledger_aead_key,
            filename_hmac_key,
        })
    }
}

/// Content-addressed XChaCha20-Poly1305 encrypted blob cache with keyed on-disk filenames,
/// in-memory LRU touch tracking (zero `fsync` on read), and deterministic eviction.
pub struct BlobStore {
    root_dir: PathBuf,
    keys: BlobSubkeys,
    max_bytes: u64,
    state: Mutex<LedgerState>,
}

impl std::fmt::Debug for BlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobStore")
            .field("root_dir", &self.root_dir)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl Drop for BlobStore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock()
            && guard.dirty
        {
            let _ = save_ledger(
                &self.root_dir.join(LEDGER_FILENAME),
                &self.keys.ledger_aead_key,
                &guard.ledger,
            );
            guard.dirty = false;
        }
    }
}

impl BlobStore {
    /// Opens or initializes an encrypted [`BlobStore`] at `root_dir` capped at `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidVaultKey`] if an existing encrypted ledger fails decryption,
    /// or [`StoreError::Io`] on directory creation failure.
    pub fn open(
        root_dir: impl AsRef<Path>,
        key: &SecretKeyBytes,
        max_bytes: u64,
    ) -> Result<Self, StoreError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir)?;
        let keys = BlobSubkeys::derive(key)?;

        let ledger_path = root_dir.join(LEDGER_FILENAME);
        let ledger = if ledger_path.exists() {
            load_ledger(&ledger_path, &keys)?
        } else {
            BlobLedger::default()
        };

        Ok(Self {
            root_dir,
            keys,
            max_bytes,
            state: Mutex::new(LedgerState {
                ledger,
                dirty: false,
                created_shards: HashSet::new(),
            }),
        })
    }

    /// Returns the configured maximum disk cap in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the root directory storing encrypted blobs.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Encrypts `plaintext` with XChaCha20-Poly1305 under the dedicated HKDF blob subkey,
    /// persists it under an HMAC-SHA256-keyed opaque filename via crash-safe atomic replace,
    /// and triggers deterministic LRU eviction if total size exceeds [`BlobStore::max_bytes`].
    ///
    /// If an identical blob is already tracked and present on disk, updates its LRU recency
    /// (and upgrades retention when [`BlobRetention::Pinned`] is requested) in memory without
    /// rewriting or fsyncing any file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encryption or filesystem failure.
    pub fn put(&self, plaintext: &[u8], retention: BlobRetention) -> Result<BlobHash, StoreError> {
        self.put_inner(plaintext, retention, LedgerFlush::Immediate)
    }

    /// Stores a blob like [`BlobStore::put`], deduplicating in memory before disk I/O and
    /// deferring `blob_ledger.enc` persistence so bulk callers can call [`BlobStore::flush_ledger`]
    /// once at the end of a batch.
    ///
    /// Any remaining dirty ledger state is also flushed automatically on [`Drop`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encryption or filesystem failure.
    pub fn put_deferred(
        &self,
        plaintext: &[u8],
        retention: BlobRetention,
    ) -> Result<BlobHash, StoreError> {
        self.put_inner(plaintext, retention, LedgerFlush::Deferred)
    }

    fn put_inner(
        &self,
        plaintext: &[u8],
        retention: BlobRetention,
        flush: LedgerFlush,
    ) -> Result<BlobHash, StoreError> {
        let hash = sha256_hex(plaintext);
        let (blob_path, shard) = self.keyed_blob_path_and_shard(&hash)?;

        // Fast-path deduplication: avoid encryption, file writes, and fsyncs for existing blobs.
        {
            let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
            if guard.ledger.entries.contains_key(&hash) && blob_path.exists() {
                guard.ledger.next_seq = guard.ledger.next_seq.saturating_add(1);
                let seq = guard.ledger.next_seq;
                if let Some(existing) = guard.ledger.entries.get_mut(&hash) {
                    existing.access_seq = seq;
                    if retention == BlobRetention::Pinned {
                        existing.retention = BlobRetention::Pinned;
                    }
                }
                guard.dirty = true;
                return Ok(BlobHash::new(hash));
            }
        }

        if let Some(parent) = blob_path.parent() {
            self.ensure_shard_dir(parent, shard)?;
        }

        let cipher = XChaCha20Poly1305::new_from_slice(self.keys.blob_aead_key.as_bytes())
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);

        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: hash.as_bytes(),
                },
            )
            .map_err(|e| StoreError::Crypto(e.to_string()))?;

        let mut envelope = Vec::with_capacity(4 + 24 + ct.len());
        envelope.extend_from_slice(BLOB_MAGIC_V2);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ct);

        atomic_write_file(&blob_path, &envelope)?;

        let stored_len = u64::try_from(envelope.len()).unwrap_or(u64::MAX);

        {
            let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
            guard.ledger.next_seq = guard.ledger.next_seq.saturating_add(1);
            let seq = guard.ledger.next_seq;
            let effective_retention = match guard.ledger.entries.get(&hash) {
                Some(existing) if existing.retention == BlobRetention::Pinned => {
                    BlobRetention::Pinned
                }
                _ => retention,
            };
            guard.ledger.entries.insert(
                hash.clone(),
                BlobLedgerEntry {
                    size_bytes: stored_len,
                    access_seq: seq,
                    retention: effective_retention,
                },
            );
            evict_ledger_locked(
                &self.root_dir,
                &self.keys,
                &mut guard.ledger,
                self.max_bytes,
            )?;
            match flush {
                LedgerFlush::Immediate => {
                    save_ledger(
                        &self.root_dir.join(LEDGER_FILENAME),
                        &self.keys.ledger_aead_key,
                        &guard.ledger,
                    )?;
                    guard.dirty = false;
                }
                LedgerFlush::Deferred => {
                    guard.dirty = true;
                }
            }
        }

        Ok(BlobHash::new(hash))
    }

    fn ensure_shard_dir(&self, parent: &Path, shard: [u8; 2]) -> Result<(), StoreError> {
        {
            let guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
            if guard.created_shards.contains(&shard) {
                return Ok(());
            }
        }
        fs::create_dir_all(parent)?;
        let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
        guard.created_shards.insert(shard);
        Ok(())
    }

    /// Reads, authenticates, decrypts, and SHA-256-verifies a blob, updating its LRU recency in
    /// memory without triggering any disk write or `fsync`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidVaultKey`] or [`StoreError::Integrity`] on tampering or wrong key.
    pub fn get(&self, hash: &BlobHash) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let Some(blob_path) = self.resolve_existing_blob_path(hash.as_str())? else {
            return Ok(None);
        };

        let raw = fs::read(&blob_path)?;
        if raw.len() < 4 + 24 + 16 {
            return Err(StoreError::Integrity(
                "invalid encrypted blob header".to_owned(),
            ));
        }

        let decrypt_key = if &raw[..4] == BLOB_MAGIC_V2 {
            &self.keys.blob_aead_key
        } else if &raw[..4] == BLOB_MAGIC_V1 {
            &self.keys.legacy_key
        } else {
            return Err(StoreError::Integrity(
                "invalid encrypted blob header".to_owned(),
            ));
        };

        let cipher = XChaCha20Poly1305::new_from_slice(decrypt_key.as_bytes())
            .map_err(|e| StoreError::Crypto(e.to_string()))?;
        let nonce = XNonce::from_slice(&raw[4..28]);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[28..],
                    aad: hash.as_str().as_bytes(),
                },
            )
            .map_err(|_| StoreError::InvalidVaultKey)?;

        let actual_hash = sha256_hex(&plaintext);
        if actual_hash != hash.as_str() {
            return Err(StoreError::Integrity(
                "decrypted blob content hash mismatch".to_owned(),
            ));
        }

        // Update LRU recency purely in memory; zero fsync or ledger rewrite on read-only path.
        {
            let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
            guard.ledger.next_seq = guard.ledger.next_seq.saturating_add(1);
            let seq = guard.ledger.next_seq;
            if let Some(entry) = guard.ledger.entries.get_mut(hash.as_str()) {
                entry.access_seq = seq;
                guard.dirty = true;
            }
        }

        Ok(Some(Zeroizing::new(plaintext)))
    }

    /// Flushes any buffered in-memory LRU recency updates to `blob_ledger.enc` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on encryption or filesystem failure.
    pub fn flush_ledger(&self) -> Result<(), StoreError> {
        let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
        if !guard.dirty {
            return Ok(());
        }
        save_ledger(
            &self.root_dir.join(LEDGER_FILENAME),
            &self.keys.ledger_aead_key,
            &guard.ledger,
        )?;
        guard.dirty = false;
        Ok(())
    }

    /// Returns `true` if `hash` is currently present on disk.
    #[must_use]
    pub fn contains(&self, hash: &BlobHash) -> bool {
        self.resolve_existing_blob_path(hash.as_str())
            .ok()
            .flatten()
            .is_some()
    }

    /// Returns total ciphertext bytes currently tracked by this [`BlobStore`].
    ///
    /// # Panics
    ///
    /// Panics if the internal blob ledger mutex has been poisoned by a prior panic.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        let guard = self.state.lock().expect("blob ledger lock poisoned");
        guard.ledger.entries.values().map(|e| e.size_bytes).sum()
    }

    /// Deterministically evicts least-recently-used [`BlobRetention::Cacheable`] blobs until
    /// total usage is `<= max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on filesystem or ledger persistence failure.
    pub fn evict_to_cap(&self) -> Result<EvictionStats, StoreError> {
        let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
        let stats = evict_ledger_locked(
            &self.root_dir,
            &self.keys,
            &mut guard.ledger,
            self.max_bytes,
        )?;
        if stats.blobs_evicted > 0 || guard.dirty {
            save_ledger(
                &self.root_dir.join(LEDGER_FILENAME),
                &self.keys.ledger_aead_key,
                &guard.ledger,
            )?;
            guard.dirty = false;
        }
        Ok(stats)
    }

    /// Securely scrubs and deletes a single blob by hash.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on filesystem or ledger persistence failure.
    pub fn delete(&self, hash: &BlobHash) -> Result<bool, StoreError> {
        let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
        let existed = guard.ledger.entries.remove(hash.as_str()).is_some();
        let keyed_path = self.keyed_blob_path(hash.as_str())?;
        if keyed_path.exists() {
            zero_and_remove_file(&keyed_path)?;
        }
        let legacy_path = legacy_blob_path_for(&self.root_dir, hash.as_str());
        if legacy_path.exists() {
            zero_and_remove_file(&legacy_path)?;
        }
        save_ledger(
            &self.root_dir.join(LEDGER_FILENAME),
            &self.keys.ledger_aead_key,
            &guard.ledger,
        )?;
        guard.dirty = false;
        Ok(existed)
    }

    /// Securely scrubs and deletes multiple blobs in a single ledger transaction so retention
    /// cleanup reclaims disk space with only one atomic `blob_ledger.enc` rewrite.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on filesystem or ledger persistence failure.
    pub fn delete_batch(&self, hashes: &[BlobHash]) -> Result<EvictionStats, StoreError> {
        if hashes.is_empty() {
            return Ok(EvictionStats::default());
        }
        let mut guard = self.state.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mut stats = EvictionStats::default();
        let mut seen = HashSet::with_capacity(hashes.len());
        let mut touched_any = false;

        for hash in hashes {
            if !seen.insert(hash.as_str()) {
                continue;
            }
            if let Some(entry) = guard.ledger.entries.remove(hash.as_str()) {
                stats.blobs_evicted += 1;
                stats.bytes_reclaimed = stats.bytes_reclaimed.saturating_add(entry.size_bytes);
                touched_any = true;
            }
            let keyed_path = self.keyed_blob_path(hash.as_str())?;
            if keyed_path.exists() {
                zero_and_remove_file(&keyed_path)?;
                touched_any = true;
            }
            let legacy_path = legacy_blob_path_for(&self.root_dir, hash.as_str());
            if legacy_path.exists() {
                zero_and_remove_file(&legacy_path)?;
                touched_any = true;
            }
        }

        if touched_any || guard.dirty {
            save_ledger(
                &self.root_dir.join(LEDGER_FILENAME),
                &self.keys.ledger_aead_key,
                &guard.ledger,
            )?;
            guard.dirty = false;
        }
        Ok(stats)
    }

    fn keyed_blob_path(&self, hash: &str) -> Result<PathBuf, StoreError> {
        Ok(self.keyed_blob_path_and_shard(hash)?.0)
    }

    fn keyed_blob_path_and_shard(&self, hash: &str) -> Result<(PathBuf, [u8; 2]), StoreError> {
        keyed_blob_path_and_shard_for(&self.root_dir, &self.keys.filename_hmac_key, hash)
    }

    fn resolve_existing_blob_path(&self, hash: &str) -> Result<Option<PathBuf>, StoreError> {
        let keyed = self.keyed_blob_path(hash)?;
        if keyed.exists() {
            return Ok(Some(keyed));
        }
        let legacy = legacy_blob_path_for(&self.root_dir, hash);
        if legacy.exists() {
            return Ok(Some(legacy));
        }
        Ok(None)
    }
}

/// RAII guard managing a temporary decrypted attachment inside an indexer-excluded `.noindex`
/// directory that overwrites the file with zeroes and deletes it on [`Drop`].
#[derive(Debug)]
pub struct EphemeralFileGuard {
    path: PathBuf,
    scrubbed: bool,
}

impl EphemeralFileGuard {
    /// Materializes `plaintext` inside `<base_dir>/ephemeral.noindex/` and returns a zeroizing guard.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if directory or file creation fails.
    pub fn create_in(
        base_dir: impl AsRef<Path>,
        filename_hint: &str,
        plaintext: &[u8],
    ) -> Result<Self, StoreError> {
        let noindex_dir = base_dir.as_ref().join(EPHEMERAL_SUBDIR);
        fs::create_dir_all(&noindex_dir)?;

        // Write `.metadata_never_index` marker for OS desktop indexers.
        let marker = noindex_dir.join(".metadata_never_index");
        if !marker.exists() {
            let _ = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&marker);
        }

        let mut token = [0u8; 8];
        OsRng.fill_bytes(&mut token);
        let safe_hint = sanitize_hint(filename_hint);
        let filename = format!("{}_{}", hex_lower(&token), safe_hint);
        let path = noindex_dir.join(filename);

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            file.write_all(plaintext)?;
            file.sync_all()?;
        }

        Ok(Self {
            path,
            scrubbed: false,
        })
    }

    /// Returns the filesystem path of the temporary file inside `ephemeral.noindex/`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Overwrites all file bytes in place with zeroes without unlinking yet (useful for explicit
    /// zeroization prior to drop or verification).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if overwriting fails.
    pub fn scrub_in_place(&mut self) -> Result<(), StoreError> {
        if self.path.exists() {
            overwrite_file_with_zeros(&self.path)?;
            self.scrubbed = true;
        }
        Ok(())
    }

    /// Overwrites all file bytes with zeroes and removes the file from disk immediately.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if scrubbing or removal fails.
    pub fn scrub_and_remove(mut self) -> Result<(), StoreError> {
        if self.path.exists() {
            if !self.scrubbed {
                overwrite_file_with_zeros(&self.path)?;
                self.scrubbed = true;
            }
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

impl Drop for EphemeralFileGuard {
    fn drop(&mut self) {
        if self.path.exists() {
            if !self.scrubbed {
                let _ = overwrite_file_with_zeros(&self.path);
                self.scrubbed = true;
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn evict_ledger_locked(
    root_dir: &Path,
    keys: &BlobSubkeys,
    ledger: &mut BlobLedger,
    max_bytes: u64,
) -> Result<EvictionStats, StoreError> {
    let mut total: u64 = ledger.entries.values().map(|e| e.size_bytes).sum();
    let mut stats = EvictionStats::default();
    if total <= max_bytes {
        return Ok(stats);
    }

    let mut candidates: Vec<(u64, String, u64)> = ledger
        .entries
        .iter()
        .filter(|(_, e)| e.retention == BlobRetention::Cacheable)
        .map(|(hash, e)| (e.access_seq, hash.clone(), e.size_bytes))
        .collect();

    // Deterministic LRU order: oldest access_seq first, tie-broken by hash.
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    for (_, hash, size) in candidates {
        if total <= max_bytes {
            break;
        }
        let keyed_path = keyed_blob_path_for(root_dir, &keys.filename_hmac_key, &hash)?;
        if keyed_path.exists() {
            zero_and_remove_file(&keyed_path)?;
        }
        let legacy_path = legacy_blob_path_for(root_dir, &hash);
        if legacy_path.exists() {
            zero_and_remove_file(&legacy_path)?;
        }
        ledger.entries.remove(&hash);
        total = total.saturating_sub(size);
        stats.blobs_evicted += 1;
        stats.bytes_reclaimed = stats.bytes_reclaimed.saturating_add(size);
    }

    Ok(stats)
}

fn save_ledger(
    path: &Path,
    ledger_key: &SecretKeyBytes,
    ledger: &BlobLedger,
) -> Result<(), StoreError> {
    let json = serde_json::to_vec(ledger)?;
    let cipher = XChaCha20Poly1305::new_from_slice(ledger_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &json,
                aad: LEDGER_FILENAME.as_bytes(),
            },
        )
        .map_err(|e| StoreError::Crypto(e.to_string()))?;

    let mut out = Vec::with_capacity(4 + 24 + ct.len());
    out.extend_from_slice(LEDGER_MAGIC_V2);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);

    atomic_write_file(path, &out)?;
    Ok(())
}

fn load_ledger(path: &Path, keys: &BlobSubkeys) -> Result<BlobLedger, StoreError> {
    let raw = fs::read(path)?;
    if raw.len() < 4 + 24 + 16 {
        return Err(StoreError::InvalidVaultKey);
    }
    let decrypt_key = if &raw[..4] == LEDGER_MAGIC_V2 {
        &keys.ledger_aead_key
    } else if &raw[..4] == LEDGER_MAGIC_V1 {
        &keys.legacy_key
    } else {
        return Err(StoreError::InvalidVaultKey);
    };
    let cipher = XChaCha20Poly1305::new_from_slice(decrypt_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&raw[4..28]),
            Payload {
                msg: &raw[28..],
                aad: LEDGER_FILENAME.as_bytes(),
            },
        )
        .map_err(|_| StoreError::InvalidVaultKey)?;
    let ledger: BlobLedger = serde_json::from_slice(&pt)?;
    Ok(ledger)
}

fn keyed_blob_path_for(
    root_dir: &Path,
    filename_hmac_key: &SecretKeyBytes,
    plaintext_hash: &str,
) -> Result<PathBuf, StoreError> {
    Ok(keyed_blob_path_and_shard_for(root_dir, filename_hmac_key, plaintext_hash)?.0)
}

fn keyed_blob_path_and_shard_for(
    root_dir: &Path,
    filename_hmac_key: &SecretKeyBytes,
    plaintext_hash: &str,
) -> Result<(PathBuf, [u8; 2]), StoreError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(filename_hmac_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:blob-path:v2\0");
    mac.update(plaintext_hash.as_bytes());
    let disk_id = hex_lower(mac.finalize().into_bytes().as_slice());
    let prefix = disk_id.get(..2).unwrap_or("00");
    let shard = match prefix.as_bytes() {
        [a, b] => [*a, *b],
        _ => [b'0', b'0'],
    };
    Ok((
        root_dir.join(prefix).join(format!("{disk_id}.eblob")),
        shard,
    ))
}

fn legacy_blob_path_for(root_dir: &Path, hash: &str) -> PathBuf {
    let prefix = hash.get(..2).unwrap_or("00");
    root_dir.join(prefix).join(format!("{hash}.eblob"))
}

fn overwrite_file_with_zeros(path: &Path) -> Result<(), StoreError> {
    let len = usize::try_from(fs::metadata(path)?.len()).unwrap_or(0);
    if len == 0 {
        return Ok(());
    }
    let mut file = OpenOptions::new().write(true).open(path)?;
    let chunk = [0u8; 8192];
    let mut remaining = len;
    while remaining > 0 {
        let to_write = remaining.min(chunk.len());
        file.write_all(&chunk[..to_write])?;
        remaining -= to_write;
    }
    file.sync_all()?;
    Ok(())
}

fn zero_and_remove_file(path: &Path) -> Result<(), StoreError> {
    let _ = overwrite_file_with_zeros(path);
    fs::remove_file(path)?;
    Ok(())
}

fn sanitize_hint(hint: &str) -> String {
    let clean: String = hint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(48)
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "attachment.bin".to_owned()
    } else {
        clean
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(digest.as_slice())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
