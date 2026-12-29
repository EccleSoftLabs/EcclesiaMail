//! Per-block AEAD-authenticated encrypted [`tantivy::Directory`] (`EncryptedVaultDirectory`).
//!
//! Every Tantivy segment file and `meta.json` persisted to disk is:
//! 1. Protected by five independent HKDF-SHA256 subkeys derived from `(enc_key || mac_key)`:
//!    `manifest_enc_key`, `manifest_mac_key`, `block_aead_key`, `block_mac_key`, and
//!    `filename_hmac_key` (zero key reuse across primitives),
//! 2. Mapped to a keyed HMAC-SHA256 opaque disk filename (`<hex>.vseg`) so logical names never
//!    leak and cannot be correlated across vaults,
//! 3. Encrypted in random-access 16 KB (`16_384`-byte) `XChaCha20-Poly1305` blocks, each with a
//!    fresh 192-bit CSPRNG nonce and AAD binding `(file_id, block_index, generation)` so every
//!    random-access block read detects single-bit tampering and rewrites never reuse a keystream,
//! 4. Persisted via crash-safe temp-file + `sync_all()` + OS atomic replace, and
//! 5. Accelerated with a bounded RAM LRU decrypted-block cache.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ecclesiamail_crypto::{SecretKeyBytes, derive_subkey};
use hmac::{Hmac, Mac};
use lru::LruCache;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tantivy::HasLen;
use tantivy::directory::error::{DeleteError, OpenReadError, OpenWriteError};
use tantivy::directory::{
    AntiCallToken, Directory, FileHandle, OwnedBytes, TerminatingWrite, WatchCallback,
    WatchCallbackList, WatchHandle, WritePtr,
};
use zeroize::Zeroizing;

use crate::atomic::atomic_write_file;
use crate::schema::StoreError;

/// Plaintext block size in bytes for per-block AEAD random-access decryption (16 KB).
pub const VAULT_BLOCK_SIZE: usize = 16 * 1024;

/// Default capacity of the in-memory decrypted block LRU cache (1024 blocks = 16 MiB).
pub const DEFAULT_CACHE_BLOCKS: usize = 1024;

const BLOCK_NONCE_LEN: usize = 24;
const BLOCK_TAG_LEN: usize = 16;
const BLOCK_FRAME_OVERHEAD: usize = BLOCK_NONCE_LEN + BLOCK_TAG_LEN;
const ENCRYPTED_BLOCK_STRIDE: usize = VAULT_BLOCK_SIZE + BLOCK_FRAME_OVERHEAD;

const SEGMENT_MAGIC: &[u8; 4] = b"EMV2";
const SEGMENT_VERSION: u32 = 2;
const SEGMENT_HEADER_LEN: usize = 48;
const MANIFEST_MAGIC: &[u8; 4] = b"EMM2";
const MANIFEST_FILENAME: &str = "manifest.enc";
const META_FILENAME: &str = "meta.json";

const VDIR_HKDF_SALT: &[u8] = b"ecclesiamail:vdir-subkeys:v2";
const VDIR_INFO_MANIFEST_ENC: &[u8] = b"manifest-xchacha20poly1305";
const VDIR_INFO_MANIFEST_MAC: &[u8] = b"manifest-hmac-sha256";
const VDIR_INFO_BLOCK_AEAD: &[u8] = b"block-xchacha20poly1305";
const VDIR_INFO_BLOCK_MAC: &[u8] = b"segment-hmac-sha256";
const VDIR_INFO_FILENAME_MAC: &[u8] = b"filename-hmac-sha256";

type HmacSha256 = Hmac<Sha256>;
type BlockCacheKey = (String, u64, u64);
type BlockCache = Mutex<LruCache<BlockCacheKey, Arc<[u8]>>>;

/// Runtime cache and storage counters for [`EncryptedVaultDirectory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VaultDirectoryStats {
    /// Number of 16 KB block reads served from the RAM LRU cache.
    pub cache_hits: u64,
    /// Number of 16 KB block reads decrypted and authenticated from disk.
    pub cache_misses: u64,
    /// Number of logical encrypted files tracked in the manifest.
    pub file_count: usize,
}

struct VaultDirSubkeys {
    manifest_enc_key: SecretKeyBytes,
    manifest_mac_key: SecretKeyBytes,
    block_aead_key: SecretKeyBytes,
    block_mac_key: SecretKeyBytes,
    filename_hmac_key: SecretKeyBytes,
}

impl VaultDirSubkeys {
    fn derive(enc_key: &SecretKeyBytes, mac_key: &SecretKeyBytes) -> Result<Self, StoreError> {
        let mut combined_ikm = Zeroizing::new([0u8; 64]);
        combined_ikm[..32].copy_from_slice(enc_key.as_bytes());
        combined_ikm[32..].copy_from_slice(mac_key.as_bytes());

        let expand = |info: &[u8]| -> Result<SecretKeyBytes, StoreError> {
            derive_subkey(combined_ikm.as_ref(), VDIR_HKDF_SALT, info)
                .map_err(|e| StoreError::Crypto(e.to_string()))
        };

        Ok(Self {
            manifest_enc_key: expand(VDIR_INFO_MANIFEST_ENC)?,
            manifest_mac_key: expand(VDIR_INFO_MANIFEST_MAC)?,
            block_aead_key: expand(VDIR_INFO_BLOCK_AEAD)?,
            block_mac_key: expand(VDIR_INFO_BLOCK_MAC)?,
            filename_hmac_key: expand(VDIR_INFO_FILENAME_MAC)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestEntry {
    disk_name: String,
    plaintext_len: u64,
    file_id: [u8; 16],
    generation: u64,
    content_hmac: [u8; 32],
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultManifest {
    version: u32,
    entries: HashMap<String, ManifestEntry>,
}

struct VaultInner {
    root_dir: PathBuf,
    keys: VaultDirSubkeys,
    manifest: RwLock<VaultManifest>,
    active_writers: Mutex<HashSet<String>>,
    block_cache: BlockCache,
    watch_router: WatchCallbackList,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

/// Encrypted random-access [`tantivy::Directory`] backed by 16 KB per-block `XChaCha20-Poly1305`
/// segment frames, independent HKDF subkeys, keyed disk filenames, an authenticated manifest,
/// and a RAM LRU block cache.
#[derive(Clone)]
pub struct EncryptedVaultDirectory {
    inner: Arc<VaultInner>,
}

impl fmt::Debug for EncryptedVaultDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVaultDirectory")
            .field("root_dir", &self.inner.root_dir)
            .finish_non_exhaustive()
    }
}

impl EncryptedVaultDirectory {
    /// Opens or creates an [`EncryptedVaultDirectory`] rooted at `root_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidVaultKey`] if an existing encrypted manifest fails HMAC or
    /// AEAD authentication, or [`StoreError::Io`] on directory creation failure.
    pub fn open(
        root_dir: impl AsRef<Path>,
        enc_key: &SecretKeyBytes,
        mac_key: &SecretKeyBytes,
        cache_blocks: usize,
    ) -> Result<Self, StoreError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir)?;

        let keys = VaultDirSubkeys::derive(enc_key, mac_key)?;
        let manifest_path = root_dir.join(MANIFEST_FILENAME);
        let manifest = if manifest_path.exists() {
            load_manifest(&manifest_path, &keys)?
        } else {
            let fresh = VaultManifest {
                version: SEGMENT_VERSION,
                entries: HashMap::new(),
            };
            save_manifest(&manifest_path, &keys, &fresh)?;
            fresh
        };

        let cap = NonZeroUsize::new(cache_blocks.max(1)).unwrap_or(NonZeroUsize::MIN);

        Ok(Self {
            inner: Arc::new(VaultInner {
                root_dir,
                keys,
                manifest: RwLock::new(manifest),
                active_writers: Mutex::new(HashSet::new()),
                block_cache: Mutex::new(LruCache::new(cap)),
                watch_router: WatchCallbackList::default(),
                cache_hits: AtomicU64::new(0),
                cache_misses: AtomicU64::new(0),
            }),
        })
    }

    /// Returns the filesystem directory holding encrypted `.vseg` segment files and `manifest.enc`.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.inner.root_dir
    }

    /// Returns current RAM LRU block cache hit/miss and file-count statistics.
    #[must_use]
    pub fn stats(&self) -> VaultDirectoryStats {
        let file_count = self
            .inner
            .manifest
            .read()
            .map(|m| m.entries.len())
            .unwrap_or(0);
        VaultDirectoryStats {
            cache_hits: self.inner.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.inner.cache_misses.load(Ordering::Relaxed),
            file_count,
        }
    }

    /// Verifies both the HMAC-SHA256 segment tag and every 16 KB block's AEAD authentication tag
    /// for all encrypted files referenced by the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Integrity`] if any encrypted segment file is missing or tampered with.
    pub fn verify_all_segments(&self) -> Result<(), StoreError> {
        let entries: Vec<(String, ManifestEntry)> = {
            let guard = self
                .inner
                .manifest
                .read()
                .map_err(|_| StoreError::LockPoisoned)?;
            guard
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        for (logical_path, entry) in entries {
            let full_path = self.inner.root_dir.join(&entry.disk_name);
            let raw = fs::read(&full_path).map_err(|e| {
                StoreError::Integrity(format!("missing segment {logical_path}: {e}"))
            })?;
            let actual = compute_segment_hmac(&self.inner.keys.block_mac_key, &logical_path, &raw)
                .map_err(|e| StoreError::Crypto(e.to_string()))?;
            if !bool::from(actual.ct_eq(&entry.content_hmac)) {
                return Err(StoreError::Integrity(format!(
                    "HMAC verification failed for encrypted segment {logical_path}"
                )));
            }
            let _ = decrypt_full_segment(&self.inner.keys.block_aead_key, &entry, &raw)
                .map_err(|e| StoreError::Integrity(format!("{logical_path}: {e}")))?;
        }
        Ok(())
    }

    fn write_encrypted_file(&self, logical_path: &str, plaintext: &[u8]) -> io::Result<()> {
        let disk_name = disk_filename_for(&self.inner.keys.filename_hmac_key, logical_path)?;
        let full_path = self.inner.root_dir.join(&disk_name);

        let next_generation = {
            let guard = self
                .inner
                .manifest
                .read()
                .map_err(|_| io::Error::other("manifest lock poisoned"))?;
            guard
                .entries
                .get(logical_path)
                .map_or(1, |prev| prev.generation.saturating_add(1))
        };

        let mut file_id = [0u8; 16];
        OsRng.fill_bytes(&mut file_id);

        let plaintext_len = u64::try_from(plaintext.len())
            .map_err(|_| io::Error::other("plaintext length overflow"))?;

        let header = encode_segment_header(plaintext_len, &file_id, next_generation);
        let block_count = plaintext.len().div_ceil(VAULT_BLOCK_SIZE);
        let mut raw_segment = Vec::with_capacity(
            SEGMENT_HEADER_LEN + plaintext.len() + block_count * BLOCK_FRAME_OVERHEAD,
        );
        raw_segment.extend_from_slice(&header);

        let cipher = XChaCha20Poly1305::new_from_slice(self.inner.keys.block_aead_key.as_bytes())
            .map_err(|e| io::Error::other(e.to_string()))?;

        for (idx, chunk) in plaintext.chunks(VAULT_BLOCK_SIZE).enumerate() {
            let block_idx =
                u64::try_from(idx).map_err(|_| io::Error::other("block index overflow"))?;
            let mut nonce = [0u8; BLOCK_NONCE_LEN];
            OsRng.fill_bytes(&mut nonce);
            let aad = build_block_aad(&file_id, block_idx, next_generation);
            let ct = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: chunk,
                        aad: &aad,
                    },
                )
                .map_err(|e| io::Error::other(e.to_string()))?;
            raw_segment.extend_from_slice(&nonce);
            raw_segment.extend_from_slice(&ct);
        }

        let content_hmac =
            compute_segment_hmac(&self.inner.keys.block_mac_key, logical_path, &raw_segment)?;

        atomic_write_file(&full_path, &raw_segment)?;

        purge_cache_for_disk(&self.inner.block_cache, &disk_name);

        let entry = ManifestEntry {
            disk_name,
            plaintext_len,
            file_id,
            generation: next_generation,
            content_hmac,
        };

        let mut manifest = self
            .inner
            .manifest
            .write()
            .map_err(|_| io::Error::other("manifest lock poisoned"))?;
        manifest.entries.insert(logical_path.to_owned(), entry);
        save_manifest(
            &self.inner.root_dir.join(MANIFEST_FILENAME),
            &self.inner.keys,
            &manifest,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        Ok(())
    }
}

struct EncryptedFileHandle {
    inner: Arc<VaultInner>,
    disk_name: String,
    full_path: PathBuf,
    plaintext_len: usize,
    file_id: [u8; 16],
    generation: u64,
}

impl fmt::Debug for EncryptedFileHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileHandle")
            .field("disk_name", &self.disk_name)
            .field("plaintext_len", &self.plaintext_len)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl HasLen for EncryptedFileHandle {
    fn len(&self) -> usize {
        self.plaintext_len
    }
}

impl FileHandle for EncryptedFileHandle {
    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        if range.start > range.end || range.end > self.plaintext_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read range {}..{} out of bounds for len {}",
                    range.start, range.end, self.plaintext_len
                ),
            ));
        }
        if range.is_empty() {
            return Ok(OwnedBytes::empty());
        }

        let first_block = range.start / VAULT_BLOCK_SIZE;
        let last_block = (range.end - 1) / VAULT_BLOCK_SIZE;
        let mut out = Vec::with_capacity(range.end - range.start);

        for block_idx_usize in first_block..=last_block {
            let block_idx = u64::try_from(block_idx_usize)
                .map_err(|_| io::Error::other("block index overflow"))?;
            let block_bytes = self.load_decrypted_block(block_idx)?;

            let block_global_start = block_idx_usize * VAULT_BLOCK_SIZE;
            let slice_start = range.start.saturating_sub(block_global_start);
            let slice_end = (range.end - block_global_start).min(block_bytes.len());
            out.extend_from_slice(&block_bytes[slice_start..slice_end]);
        }

        Ok(OwnedBytes::new(out))
    }
}

impl EncryptedFileHandle {
    fn load_decrypted_block(&self, block_idx: u64) -> io::Result<Arc<[u8]>> {
        let cache_key = (self.disk_name.clone(), self.generation, block_idx);
        {
            let mut cache = self
                .inner
                .block_cache
                .lock()
                .map_err(|_| io::Error::other("block cache lock poisoned"))?;
            if let Some(hit) = cache.get(&cache_key) {
                self.inner.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(hit));
            }
        }

        self.inner.cache_misses.fetch_add(1, Ordering::Relaxed);

        let block_idx_usize =
            usize::try_from(block_idx).map_err(|_| io::Error::other("block index overflow"))?;
        let plain_offset = block_idx_usize
            .checked_mul(VAULT_BLOCK_SIZE)
            .ok_or_else(|| io::Error::other("block offset overflow"))?;
        let expected_plain_len = self
            .plaintext_len
            .saturating_sub(plain_offset)
            .min(VAULT_BLOCK_SIZE);
        let frame_len = expected_plain_len + BLOCK_FRAME_OVERHEAD;

        let stride_u64 = u64::try_from(ENCRYPTED_BLOCK_STRIDE)
            .map_err(|_| io::Error::other("block stride overflow"))?;
        let header_u64 = u64::try_from(SEGMENT_HEADER_LEN)
            .map_err(|_| io::Error::other("header length overflow"))?;
        let file_pos = block_idx
            .checked_mul(stride_u64)
            .and_then(|off| header_u64.checked_add(off))
            .ok_or_else(|| io::Error::other("file seek overflow"))?;

        let mut file = File::open(&self.full_path)?;
        file.seek(SeekFrom::Start(file_pos))?;
        let mut frame = vec![0u8; frame_len];
        file.read_exact(&mut frame)?;

        let plaintext = decrypt_block_frame(
            &self.inner.keys.block_aead_key,
            &self.file_id,
            block_idx,
            self.generation,
            &frame,
        )?;
        if plaintext.len() != expected_plain_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted vault block length mismatch",
            ));
        }

        let arc: Arc<[u8]> = Arc::from(plaintext);

        {
            let mut cache = self
                .inner
                .block_cache
                .lock()
                .map_err(|_| io::Error::other("block cache lock poisoned"))?;
            cache.put(cache_key, Arc::clone(&arc));
        }

        Ok(arc)
    }
}

struct EncryptedFileWriter {
    logical_path: String,
    directory: EncryptedVaultDirectory,
    buffer: Vec<u8>,
    terminated: bool,
}

impl Drop for EncryptedFileWriter {
    fn drop(&mut self) {
        if let Ok(mut writers) = self.directory.inner.active_writers.lock() {
            writers.remove(&self.logical_path);
        }
    }
}

impl Write for EncryptedFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TerminatingWrite for EncryptedFileWriter {
    fn terminate_ref(&mut self, _: AntiCallToken) -> io::Result<()> {
        if self.terminated {
            return Ok(());
        }
        let data = std::mem::take(&mut self.buffer);
        let res = self
            .directory
            .write_encrypted_file(&self.logical_path, &data);
        if let Ok(mut writers) = self.directory.inner.active_writers.lock() {
            writers.remove(&self.logical_path);
        }
        self.terminated = true;
        res
    }
}

impl Directory for EncryptedVaultDirectory {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        let logical = normalize_logical_path(path);
        let entry = {
            let guard = self
                .inner
                .manifest
                .read()
                .map_err(|_| OpenReadError::IoError {
                    io_error: Arc::new(io::Error::other("manifest lock poisoned")),
                    filepath: path.to_path_buf(),
                })?;
            guard.entries.get(&logical).cloned()
        };

        let Some(entry) = entry else {
            return Err(OpenReadError::FileDoesNotExist(path.to_path_buf()));
        };

        let full_path = self.inner.root_dir.join(&entry.disk_name);
        if !full_path.exists() {
            return Err(OpenReadError::FileDoesNotExist(path.to_path_buf()));
        }

        let plaintext_len =
            usize::try_from(entry.plaintext_len).map_err(|_| OpenReadError::IoError {
                io_error: Arc::new(io::Error::other("segment size exceeds usize")),
                filepath: path.to_path_buf(),
            })?;

        Ok(Arc::new(EncryptedFileHandle {
            inner: Arc::clone(&self.inner),
            disk_name: entry.disk_name,
            full_path,
            plaintext_len,
            file_id: entry.file_id,
            generation: entry.generation,
        }))
    }

    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        let logical = normalize_logical_path(path);
        let removed = {
            let mut guard = self
                .inner
                .manifest
                .write()
                .map_err(|_| DeleteError::IoError {
                    io_error: Arc::new(io::Error::other("manifest lock poisoned")),
                    filepath: path.to_path_buf(),
                })?;
            let removed = guard.entries.remove(&logical);
            if removed.is_some() {
                save_manifest(
                    &self.inner.root_dir.join(MANIFEST_FILENAME),
                    &self.inner.keys,
                    &guard,
                )
                .map_err(|e| DeleteError::IoError {
                    io_error: Arc::new(io::Error::other(e.to_string())),
                    filepath: path.to_path_buf(),
                })?;
            }
            removed
        };

        let Some(entry) = removed else {
            return Err(DeleteError::FileDoesNotExist(path.to_path_buf()));
        };

        purge_cache_for_disk(&self.inner.block_cache, &entry.disk_name);

        let full_path = self.inner.root_dir.join(&entry.disk_name);
        if full_path.exists() {
            fs::remove_file(&full_path).map_err(|io_error| DeleteError::IoError {
                io_error: Arc::new(io_error),
                filepath: path.to_path_buf(),
            })?;
        }
        Ok(())
    }

    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        let logical = normalize_logical_path(path);
        let in_manifest = self
            .inner
            .manifest
            .read()
            .map_err(|_| OpenReadError::IoError {
                io_error: Arc::new(io::Error::other("manifest lock poisoned")),
                filepath: path.to_path_buf(),
            })?
            .entries
            .contains_key(&logical);
        if in_manifest {
            return Ok(true);
        }
        let in_writers = self
            .inner
            .active_writers
            .lock()
            .map_err(|_| OpenReadError::IoError {
                io_error: Arc::new(io::Error::other("active writers lock poisoned")),
                filepath: path.to_path_buf(),
            })?
            .contains(&logical);
        Ok(in_writers)
    }

    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        let logical = normalize_logical_path(path);
        let already_in_manifest = self
            .inner
            .manifest
            .read()
            .map_err(|_| OpenWriteError::IoError {
                io_error: Arc::new(io::Error::other("manifest lock poisoned")),
                filepath: path.to_path_buf(),
            })?
            .entries
            .contains_key(&logical);
        if already_in_manifest {
            return Err(OpenWriteError::FileAlreadyExists(path.to_path_buf()));
        }

        {
            let mut writers =
                self.inner
                    .active_writers
                    .lock()
                    .map_err(|_| OpenWriteError::IoError {
                        io_error: Arc::new(io::Error::other("active writers lock poisoned")),
                        filepath: path.to_path_buf(),
                    })?;
            if !writers.insert(logical.clone()) {
                return Err(OpenWriteError::FileAlreadyExists(path.to_path_buf()));
            }
        }

        let writer = EncryptedFileWriter {
            logical_path: logical,
            directory: self.clone(),
            buffer: Vec::new(),
            terminated: false,
        };
        Ok(BufWriter::new(Box::new(writer)))
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        let logical = normalize_logical_path(path);
        let entry = {
            let guard = self
                .inner
                .manifest
                .read()
                .map_err(|_| OpenReadError::IoError {
                    io_error: Arc::new(io::Error::other("manifest lock poisoned")),
                    filepath: path.to_path_buf(),
                })?;
            guard.entries.get(&logical).cloned()
        };

        let Some(entry) = entry else {
            return Err(OpenReadError::FileDoesNotExist(path.to_path_buf()));
        };

        let full_path = self.inner.root_dir.join(&entry.disk_name);
        let raw = fs::read(&full_path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                OpenReadError::FileDoesNotExist(path.to_path_buf())
            } else {
                OpenReadError::IoError {
                    io_error: Arc::new(e),
                    filepath: path.to_path_buf(),
                }
            }
        })?;

        let actual_hmac = compute_segment_hmac(&self.inner.keys.block_mac_key, &logical, &raw)
            .map_err(|e| OpenReadError::IoError {
                io_error: Arc::new(e),
                filepath: path.to_path_buf(),
            })?;
        if !bool::from(actual_hmac.ct_eq(&entry.content_hmac)) {
            return Err(OpenReadError::IoError {
                io_error: Arc::new(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted vault segment HMAC mismatch",
                )),
                filepath: path.to_path_buf(),
            });
        }

        decrypt_full_segment(&self.inner.keys.block_aead_key, &entry, &raw).map_err(|e| {
            OpenReadError::IoError {
                io_error: Arc::new(e),
                filepath: path.to_path_buf(),
            }
        })
    }

    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let logical = normalize_logical_path(path);
        self.write_encrypted_file(&logical, data)?;
        if logical == META_FILENAME {
            drop(self.inner.watch_router.broadcast());
        }
        Ok(())
    }

    fn sync_directory(&self) -> io::Result<()> {
        Ok(())
    }

    fn watch(&self, watch_callback: WatchCallback) -> tantivy::Result<WatchHandle> {
        Ok(self.inner.watch_router.subscribe(watch_callback))
    }
}

fn normalize_logical_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned()
}

fn disk_filename_for(filename_hmac_key: &SecretKeyBytes, logical_path: &str) -> io::Result<String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(filename_hmac_key.as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))?;
    mac.update(b"ecclesiamail:vdir-path:v2\0");
    mac.update(logical_path.as_bytes());
    let digest = mac.finalize().into_bytes();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(69);
    for &b in digest.as_slice() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out.push_str(".vseg");
    Ok(out)
}

fn encode_segment_header(
    plaintext_len: u64,
    file_id: &[u8; 16],
    generation: u64,
) -> [u8; SEGMENT_HEADER_LEN] {
    let mut header = [0u8; SEGMENT_HEADER_LEN];
    header[0..4].copy_from_slice(SEGMENT_MAGIC);
    header[4..8].copy_from_slice(&SEGMENT_VERSION.to_le_bytes());
    header[8..16].copy_from_slice(&plaintext_len.to_le_bytes());
    header[16..32].copy_from_slice(file_id);
    header[32..40].copy_from_slice(&generation.to_le_bytes());
    let bs = u32::try_from(VAULT_BLOCK_SIZE).unwrap_or(16_384);
    header[40..44].copy_from_slice(&bs.to_le_bytes());
    header[44..48].copy_from_slice(&0u32.to_le_bytes());
    header
}

fn build_block_aad(file_id: &[u8; 16], block_idx: u64, generation: u64) -> [u8; 59] {
    let mut aad = [0u8; 59];
    aad[..27].copy_from_slice(b"ecclesiamail:vdir-block:v2\0");
    aad[27..43].copy_from_slice(file_id);
    aad[43..51].copy_from_slice(&block_idx.to_le_bytes());
    aad[51..59].copy_from_slice(&generation.to_le_bytes());
    aad
}

fn decrypt_block_frame(
    block_aead_key: &SecretKeyBytes,
    file_id: &[u8; 16],
    block_idx: u64,
    generation: u64,
    frame: &[u8],
) -> io::Result<Vec<u8>> {
    if frame.len() < BLOCK_FRAME_OVERHEAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated encrypted vault block frame",
        ));
    }
    let cipher = XChaCha20Poly1305::new_from_slice(block_aead_key.as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))?;
    let nonce = XNonce::from_slice(&frame[..BLOCK_NONCE_LEN]);
    let aad = build_block_aad(file_id, block_idx, generation);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &frame[BLOCK_NONCE_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "encrypted vault block AEAD authentication failed",
            )
        })
}

fn decrypt_full_segment(
    block_aead_key: &SecretKeyBytes,
    entry: &ManifestEntry,
    raw: &[u8],
) -> io::Result<Vec<u8>> {
    if raw.len() < SEGMENT_HEADER_LEN || &raw[..4] != SEGMENT_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted encrypted vault segment header",
        ));
    }
    let header_len = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let header_gen = u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ]);
    if header_len != entry.plaintext_len
        || &raw[16..32] != entry.file_id.as_slice()
        || header_gen != entry.generation
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted vault segment header does not match manifest",
        ));
    }

    let plaintext_len = usize::try_from(entry.plaintext_len)
        .map_err(|_| io::Error::other("plaintext length overflow"))?;
    let mut plaintext = Vec::with_capacity(plaintext_len);
    let mut pos = SEGMENT_HEADER_LEN;
    let mut block_idx = 0u64;

    while plaintext.len() < plaintext_len {
        let remaining = plaintext_len - plaintext.len();
        let expected_plain = remaining.min(VAULT_BLOCK_SIZE);
        let frame_len = expected_plain + BLOCK_FRAME_OVERHEAD;
        let end = pos.checked_add(frame_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "segment block offset overflow")
        })?;
        if end > raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated encrypted vault segment body",
            ));
        }
        let block = decrypt_block_frame(
            block_aead_key,
            &entry.file_id,
            block_idx,
            entry.generation,
            &raw[pos..end],
        )?;
        plaintext.extend_from_slice(&block);
        pos = end;
        block_idx += 1;
    }

    if pos != raw.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected trailing bytes in encrypted vault segment",
        ));
    }

    Ok(plaintext)
}

fn compute_segment_hmac(
    block_mac_key: &SecretKeyBytes,
    logical_path: &str,
    raw_segment: &[u8],
) -> io::Result<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(block_mac_key.as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))?;
    mac.update(b"ecclesiamail:vdir-seg-mac:v2\0");
    mac.update(logical_path.as_bytes());
    mac.update(b"\0");
    mac.update(raw_segment);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn save_manifest(
    path: &Path,
    keys: &VaultDirSubkeys,
    manifest: &VaultManifest,
) -> Result<(), StoreError> {
    let json = serde_json::to_vec(manifest)?;
    let cipher = XChaCha20Poly1305::new_from_slice(keys.manifest_enc_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &json,
                aad: MANIFEST_FILENAME.as_bytes(),
            },
        )
        .map_err(|e| StoreError::Crypto(e.to_string()))?;

    let mut body = Vec::with_capacity(4 + 24 + ct.len() + 32);
    body.extend_from_slice(MANIFEST_MAGIC);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ct);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(keys.manifest_mac_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:vdir-manifest-mac:v2\0");
    mac.update(&body);
    let tag = mac.finalize().into_bytes();
    body.extend_from_slice(&tag);

    atomic_write_file(path, &body)?;
    Ok(())
}

fn load_manifest(path: &Path, keys: &VaultDirSubkeys) -> Result<VaultManifest, StoreError> {
    let raw = fs::read(path)?;
    if raw.len() < 4 + 24 + 16 + 32 || &raw[..4] != MANIFEST_MAGIC {
        return Err(StoreError::InvalidVaultKey);
    }

    let split = raw.len() - 32;
    let body = &raw[..split];
    let stored_tag = &raw[split..];

    let mut mac = <HmacSha256 as Mac>::new_from_slice(keys.manifest_mac_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    mac.update(b"ecclesiamail:vdir-manifest-mac:v2\0");
    mac.update(body);
    let expected_tag = mac.finalize().into_bytes();
    if !bool::from(expected_tag.as_slice().ct_eq(stored_tag)) {
        return Err(StoreError::InvalidVaultKey);
    }

    let cipher = XChaCha20Poly1305::new_from_slice(keys.manifest_enc_key.as_bytes())
        .map_err(|e| StoreError::Crypto(e.to_string()))?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&body[4..28]),
            Payload {
                msg: &body[28..],
                aad: MANIFEST_FILENAME.as_bytes(),
            },
        )
        .map_err(|_| StoreError::InvalidVaultKey)?;

    let manifest: VaultManifest = serde_json::from_slice(&pt)?;
    Ok(manifest)
}

fn purge_cache_for_disk(cache: &BlockCache, disk_name: &str) {
    if let Ok(mut guard) = cache.lock() {
        let keys: Vec<BlockCacheKey> = guard
            .iter()
            .filter(|((name, _, _), _)| name == disk_name)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            let _ = guard.pop(&key);
        }
    }
}
