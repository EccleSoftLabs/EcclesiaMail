//! Hardware-enclave-sealed key storage, crash-safe atomic persistence, and Vault Recovery Keys.
//!
//! - On Windows, secrets are protected through the OS Data Protection API
//!   (`CryptProtectData` / `CryptUnprotectData`) bound to the current user's DPAPI master key
//!   and per-key domain-separated entropy, with Win32 memory scrubbed before `LocalFree`.
//! - On macOS, an OS-protected wrapping key is stored in the user's Keychain via the system
//!   `security` utility (`find-generic-password` / `add-generic-password` / `delete-generic-password`).
//! - On Linux, an OS-protected wrapping key is stored in the Freedesktop Secret Service keyring
//!   via `secret-tool` (`lookup` / `store` / `clear`), passing secret material strictly on stdin.
//! - If the OS keyring daemon is unavailable on macOS/Linux, operations return
//!   [`EnclaveError::Unavailable`] rather than silently degrading to a guessable hash.
//! - Sealed key envelopes on disk are persisted via temp-file + `sync_all()` + atomic replace
//!   (`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows; atomic
//!   `rename` + parent-directory `sync_all()` on Unix).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
#[cfg(any(target_os = "macos", target_os = "linux", test))]
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::kdf::{Argon2Params, derive_db_key_argon2id};

/// Length in bytes of every symmetric master or derived vault key (256 bits).
pub const MASTER_KEY_LEN: usize = 32;

const RECOVERY_ENTROPY_LEN: usize = 20;
const RECOVERY_DATA_CHARS: usize = 32;
const RECOVERY_CHECK_CHARS: usize = 4;
const RECOVERY_TOTAL_CHARS: usize = RECOVERY_DATA_CHARS + RECOVERY_CHECK_CHARS;
const RECOVERY_PREFIX: &str = "EMRK";
const RECOVERY_BLOB_MAGIC: &[u8; 4] = b"EMR1";
const RECOVERY_HEADER_LEN: usize = 4 + 4 + 4 + 4 + 32 + 24;
const RECOVERY_MIN_MEMORY_KIB: u32 = 1_024;
const RECOVERY_MAX_MEMORY_KIB: u32 = 1_048_576;
const RECOVERY_MAX_ITERATIONS: u32 = 64;
const RECOVERY_MAX_PARALLELISM: u32 = 16;

#[cfg(any(target_os = "macos", target_os = "linux", test))]
const OS_ENVELOPE_MAGIC_V2: &[u8; 4] = b"EMK2";
#[cfg(any(target_os = "macos", target_os = "linux"))]
const ENCLAVE_KEYRING_SERVICE: &str = "com.ecclesiamail.enclave";

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Errors returned by [`KeyStore`], [`SecretKeyBytes`], and [`VaultRecoveryKey`] operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EnclaveError {
    /// Provided key slice does not have length [`MASTER_KEY_LEN`].
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length provided.
        actual: usize,
    },
    /// Key name is empty or contains unsafe path traversal characters.
    #[error("invalid key identifier: {0}")]
    InvalidKeyName(String),
    /// Requested key does not exist in the key store.
    #[error("key not found: {0}")]
    KeyNotFound(String),
    /// Native OS keyring / hardware enclave service is absent, locked, or unreachable.
    #[error("os enclave unavailable: {0}")]
    Unavailable(String),
    /// OS enclave failed while protecting plaintext key material.
    #[error("enclave seal failed: {0}")]
    ProtectionFailed(String),
    /// OS enclave failed while unsealing protected key material.
    #[error("enclave unseal failed: {0}")]
    UnprotectionFailed(String),
    /// Vault Recovery Key string is malformed or failed check-digit verification.
    #[error("invalid vault recovery key: {0}")]
    InvalidRecoveryKey(String),
    /// Filesystem I/O failure while reading or writing sealed key envelopes.
    #[error("key store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Active OS enclave backend backing a [`KeyStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnclaveBackend {
    /// Windows Data Protection API (`CryptProtectData` / `CryptUnprotectData`).
    WindowsDpapi,
    /// macOS / iOS Keychain Services via system `security`.
    MacOsKeychain,
    /// Linux Freedesktop Secret Service via `secret-tool`.
    LinuxSecretService,
}

/// Zeroizing 256-bit secret key container with redacted `Debug` output and constant-time equality.
#[derive(Clone)]
pub struct SecretKeyBytes(Zeroizing<[u8; MASTER_KEY_LEN]>);

impl SecretKeyBytes {
    /// Wraps a raw 32-byte key array inside zeroizing storage.
    #[must_use]
    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a fresh 256-bit key using the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = [0u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut raw);
        Self(Zeroizing::new(raw))
    }

    /// Attempts to construct a [`SecretKeyBytes`] from a byte slice of length 32.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::InvalidKeyLength`] if `slice.len() != MASTER_KEY_LEN`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, EnclaveError> {
        let arr: [u8; MASTER_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| EnclaveError::InvalidKeyLength {
                    expected: MASTER_KEY_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self::from_bytes(arr))
    }

    /// Borrows the raw 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }

    /// Formats the key as lowercase hexadecimal inside a zeroizing string (for SQLCipher `PRAGMA key`).
    #[must_use]
    pub fn to_hex_zeroizing(&self) -> Zeroizing<String> {
        hex_encode_zeroizing(self.0.as_ref())
    }
}

impl fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyBytes([REDACTED])")
    }
}

impl PartialEq for SecretKeyBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for SecretKeyBytes {}

impl TryFrom<&[u8]> for SecretKeyBytes {
    type Error = EnclaveError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Self::try_from_slice(slice)
    }
}

/// Human-transcribable 160-bit Vault Recovery Key formatted in Crockford Base32 groups
/// with 4 SHA-256 check digits (`EMRK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-CCCC`).
///
/// The raw entropy and formatted representation are zeroized on drop, redacted in `Debug`,
/// and compared in constant time.
#[derive(Clone)]
pub struct VaultRecoveryKey {
    entropy: Zeroizing<[u8; RECOVERY_ENTROPY_LEN]>,
    formatted: Zeroizing<String>,
}

impl VaultRecoveryKey {
    /// Parses, normalizes, and check-digit verifies a Crockford Base32 recovery key string.
    ///
    /// Accepts optional leading `EMRK-` prefix, case-insensitive characters, arbitrary hyphens
    /// or whitespace, and Crockford confusable substitutions (`I`/`L` -> `1`, `O` -> `0`).
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::InvalidRecoveryKey`] if the character count, alphabet, or
    /// 20-bit check-digit group fails validation.
    pub fn parse(input: &str) -> Result<Self, EnclaveError> {
        let trimmed = input.trim();
        let without_prefix = if trimmed
            .get(..RECOVERY_PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(RECOVERY_PREFIX))
        {
            trimmed
                .get(RECOVERY_PREFIX.len()..)
                .unwrap_or("")
                .trim_start_matches(['-', ' ', '\t'])
        } else {
            trimmed
        };

        let mut cleaned = Zeroizing::new(Vec::with_capacity(RECOVERY_TOTAL_CHARS));
        for ch in without_prefix.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            let normalized = match ch.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                other => other,
            };
            let Some(val) = crockford_decode_char(normalized) else {
                return Err(EnclaveError::InvalidRecoveryKey(format!(
                    "illegal Crockford Base32 character: {ch:?}"
                )));
            };
            cleaned.push(val);
        }

        if cleaned.len() != RECOVERY_TOTAL_CHARS {
            return Err(EnclaveError::InvalidRecoveryKey(format!(
                "expected {RECOVERY_TOTAL_CHARS} Crockford Base32 symbols, got {}",
                cleaned.len()
            )));
        }

        let entropy_bytes = crockford_unpack_160(&cleaned[..RECOVERY_DATA_CHARS])?;
        let expected_check = compute_recovery_check_symbols(&entropy_bytes);
        let actual_check = &cleaned[RECOVERY_DATA_CHARS..];

        if !bool::from(expected_check.as_slice().ct_eq(actual_check)) {
            return Err(EnclaveError::InvalidRecoveryKey(
                "check digits failed verification".to_owned(),
            ));
        }

        let formatted = format_recovery_symbols(&entropy_bytes, &expected_check);
        Ok(Self {
            entropy: Zeroizing::new(entropy_bytes),
            formatted,
        })
    }

    /// Returns `true` if `input` is syntactically valid and passes check-digit verification.
    #[must_use]
    pub fn verify_check_digits(input: &str) -> bool {
        Self::parse(input).is_ok()
    }

    /// Returns the canonical grouped Crockford Base32 recovery key string for user backup display.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.formatted.as_str()
    }

    /// Borrows the underlying 20-byte (160-bit) raw entropy.
    #[must_use]
    pub fn entropy_bytes(&self) -> &[u8; RECOVERY_ENTROPY_LEN] {
        &self.entropy
    }
}

impl fmt::Debug for VaultRecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultRecoveryKey([REDACTED])")
    }
}

impl PartialEq for VaultRecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.entropy.as_slice().ct_eq(other.entropy.as_slice()))
    }
}

impl Eq for VaultRecoveryKey {}

impl std::str::FromStr for VaultRecoveryKey {
    type Err = EnclaveError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Generates a fresh 160-bit CSPRNG [`VaultRecoveryKey`] with Crockford Base32 check digits.
#[must_use]
pub fn generate_recovery_key() -> VaultRecoveryKey {
    let mut raw = Zeroizing::new([0u8; RECOVERY_ENTROPY_LEN]);
    OsRng.fill_bytes(raw.as_mut());
    let check = compute_recovery_check_symbols(&raw);
    let formatted = format_recovery_symbols(&raw, &check);
    VaultRecoveryKey {
        entropy: raw,
        formatted,
    }
}

/// Wraps a vault master key under a [`VaultRecoveryKey`] using Argon2id + XChaCha20-Poly1305.
///
/// The returned self-describing binary envelope embeds the Argon2id parameters, random 32-byte
/// salt, and random 24-byte nonce authenticated as AEAD associated data so any tampering with
/// header fields or ciphertext is rejected on unwrap.
///
/// # Errors
///
/// Returns [`EnclaveError::ProtectionFailed`] if Argon2id key derivation or AEAD sealing fails.
pub fn wrap_master_key_with_recovery(
    master_key: &SecretKeyBytes,
    recovery_key: &VaultRecoveryKey,
    params: Argon2Params,
) -> Result<Vec<u8>, EnclaveError> {
    validate_recovery_argon2_params(params)
        .map_err(|msg| EnclaveError::ProtectionFailed(msg.to_owned()))?;

    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let kek = derive_db_key_argon2id(recovery_key.entropy_bytes(), &salt, params)
        .map_err(|e| EnclaveError::ProtectionFailed(e.to_string()))?;

    let mut header = Vec::with_capacity(RECOVERY_HEADER_LEN);
    header.extend_from_slice(RECOVERY_BLOB_MAGIC);
    header.extend_from_slice(&params.memory_kib.to_le_bytes());
    header.extend_from_slice(&params.iterations.to_le_bytes());
    header.extend_from_slice(&params.parallelism.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_bytes())
        .map_err(|e| EnclaveError::ProtectionFailed(e.to_string()))?;
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: master_key.as_bytes(),
                aad: &header,
            },
        )
        .map_err(|e| EnclaveError::ProtectionFailed(e.to_string()))?;

    let mut out = Vec::with_capacity(header.len() + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwraps a recovery-wrapped vault master key created by [`wrap_master_key_with_recovery`].
///
/// # Errors
///
/// Returns [`EnclaveError::UnprotectionFailed`] if the envelope is malformed, contains
/// out-of-bounds Argon2id parameters, was tampered with, or was wrapped with a different key.
pub fn unwrap_master_key_with_recovery(
    wrapped_blob: &[u8],
    recovery_key: &VaultRecoveryKey,
) -> Result<SecretKeyBytes, EnclaveError> {
    let expected_len = RECOVERY_HEADER_LEN + MASTER_KEY_LEN + 16;
    if wrapped_blob.len() != expected_len || &wrapped_blob[..4] != RECOVERY_BLOB_MAGIC {
        return Err(EnclaveError::UnprotectionFailed(
            "invalid recovery key envelope header or length".to_owned(),
        ));
    }

    let memory_kib = u32::from_le_bytes([
        wrapped_blob[4],
        wrapped_blob[5],
        wrapped_blob[6],
        wrapped_blob[7],
    ]);
    let iterations = u32::from_le_bytes([
        wrapped_blob[8],
        wrapped_blob[9],
        wrapped_blob[10],
        wrapped_blob[11],
    ]);
    let parallelism = u32::from_le_bytes([
        wrapped_blob[12],
        wrapped_blob[13],
        wrapped_blob[14],
        wrapped_blob[15],
    ]);
    let params = Argon2Params {
        memory_kib,
        iterations,
        parallelism,
    };
    validate_recovery_argon2_params(params)
        .map_err(|msg| EnclaveError::UnprotectionFailed(msg.to_owned()))?;

    let salt = &wrapped_blob[16..48];
    let nonce = &wrapped_blob[48..72];
    let header = &wrapped_blob[..RECOVERY_HEADER_LEN];
    let ciphertext = &wrapped_blob[RECOVERY_HEADER_LEN..];

    let kek = derive_db_key_argon2id(recovery_key.entropy_bytes(), salt, params)
        .map_err(|e| EnclaveError::UnprotectionFailed(e.to_string()))?;

    let cipher = XChaCha20Poly1305::new_from_slice(kek.as_bytes())
        .map_err(|e| EnclaveError::UnprotectionFailed(e.to_string()))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| {
                EnclaveError::UnprotectionFailed(
                    "recovery key authentication failed or envelope corrupted".to_owned(),
                )
            })?,
    );

    SecretKeyBytes::try_from_slice(&pt)
}

fn validate_recovery_argon2_params(params: Argon2Params) -> Result<(), &'static str> {
    if params.memory_kib < RECOVERY_MIN_MEMORY_KIB || params.memory_kib > RECOVERY_MAX_MEMORY_KIB {
        return Err("recovery envelope Argon2id memory_kib out of safe bounds");
    }
    if params.iterations == 0 || params.iterations > RECOVERY_MAX_ITERATIONS {
        return Err("recovery envelope Argon2id iterations out of safe bounds");
    }
    if params.parallelism == 0 || params.parallelism > RECOVERY_MAX_PARALLELISM {
        return Err("recovery envelope Argon2id parallelism out of safe bounds");
    }
    Ok(())
}

/// Persistent OS-enclave-sealed key store rooted at a vault directory.
#[derive(Debug, Clone)]
pub struct KeyStore {
    root_dir: PathBuf,
    backend: EnclaveBackend,
    #[cfg(test)]
    ephemeral_key: Option<SecretKeyBytes>,
}

impl KeyStore {
    /// Opens or creates a [`KeyStore`] backed by `root_dir` using the native OS enclave backend.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::Io`] if `root_dir` cannot be created.
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, EnclaveError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        Ok(Self {
            root_dir,
            backend: detect_native_backend(),
            #[cfg(test)]
            ephemeral_key: None,
        })
    }

    /// Opens an in-memory-keyed [`KeyStore`] strictly for isolated unit testing without touching
    /// the host OS keyring.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::Io`] if `root_dir` cannot be created.
    #[cfg(test)]
    pub fn open_ephemeral_for_testing(root_dir: impl Into<PathBuf>) -> Result<Self, EnclaveError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        Ok(Self {
            root_dir,
            backend: detect_native_backend(),
            ephemeral_key: Some(SecretKeyBytes::generate()),
        })
    }

    /// Returns the OS enclave backend active on this platform.
    #[must_use]
    pub const fn backend(&self) -> EnclaveBackend {
        self.backend
    }

    /// Returns the directory where sealed key envelopes are persisted.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Seals arbitrary plaintext secret bytes with the active OS enclave, bound to `key_name`.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::InvalidKeyName`], [`EnclaveError::Unavailable`], or
    /// [`EnclaveError::ProtectionFailed`] on failure.
    pub fn seal_secret(&self, key_name: &str, secret: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        validate_key_name(key_name)?;
        let entropy = derive_entropy_binding(key_name);
        #[cfg(test)]
        if let Some(ephemeral) = &self.ephemeral_key {
            return wrap_with_os_key_v2(ephemeral, secret, &entropy);
        }
        platform_seal(&self.root_dir, secret, &entropy, key_name)
    }

    /// Unseals previously protected bytes bound to `key_name`, returning zeroizing plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::InvalidKeyName`], [`EnclaveError::Unavailable`], or
    /// [`EnclaveError::UnprotectionFailed`] if the sealed blob is tampered with, bound to another
    /// key name, or owned by another OS user.
    pub fn unseal_secret(
        &self,
        key_name: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
        validate_key_name(key_name)?;
        let entropy = derive_entropy_binding(key_name);
        #[cfg(test)]
        if let Some(ephemeral) = &self.ephemeral_key {
            return unwrap_with_os_key_v2(ephemeral, sealed, &entropy);
        }
        platform_unseal(&self.root_dir, sealed, &entropy, key_name)
    }

    /// Seals and atomically persists a 256-bit [`SecretKeyBytes`] under `key_name`.
    ///
    /// Uses crash-safe temp-file write + `sync_all()` + atomic replace (never removing the
    /// existing sealed file prior to replacement).
    ///
    /// # Errors
    ///
    /// Returns an [`EnclaveError`] if key sealing or atomic file persistence fails.
    pub fn store_master_key(
        &self,
        key_name: &str,
        key: &SecretKeyBytes,
    ) -> Result<(), EnclaveError> {
        let sealed = self.seal_secret(key_name, key.as_bytes())?;
        let target = self.key_file_path(key_name)?;
        atomic_write_file(&target, &sealed)?;
        Ok(())
    }

    /// Loads and unseals a persisted 256-bit [`SecretKeyBytes`] by `key_name`.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::KeyNotFound`] if the key does not exist, or
    /// [`EnclaveError::UnprotectionFailed`] / [`EnclaveError::InvalidKeyLength`] on corruption.
    pub fn load_master_key(&self, key_name: &str) -> Result<SecretKeyBytes, EnclaveError> {
        let target = self.key_file_path(key_name)?;
        if !target.exists() {
            return Err(EnclaveError::KeyNotFound(key_name.to_owned()));
        }
        let sealed = fs::read(&target)?;
        let unsealed = self.unseal_secret(key_name, &sealed)?;
        SecretKeyBytes::try_from_slice(&unsealed)
    }

    /// Loads an existing sealed master key or creates, seals, and persists a fresh CSPRNG key.
    ///
    /// # Errors
    ///
    /// Returns an [`EnclaveError`] if existing key unsealing fails or new key persistence fails.
    pub fn load_or_create_master_key(
        &self,
        key_name: &str,
    ) -> Result<SecretKeyBytes, EnclaveError> {
        match self.load_master_key(key_name) {
            Ok(key) => Ok(key),
            Err(EnclaveError::KeyNotFound(_)) => {
                let fresh = SecretKeyBytes::generate();
                self.store_master_key(key_name, &fresh)?;
                Ok(fresh)
            }
            Err(other) => Err(other),
        }
    }

    /// Overwrites a persisted sealed key envelope with zeroes before deleting it from disk
    /// and clearing any associated OS keyring entry.
    ///
    /// # Errors
    ///
    /// Returns [`EnclaveError::InvalidKeyName`] or [`EnclaveError::Io`] on filesystem failure.
    pub fn delete_key(&self, key_name: &str) -> Result<(), EnclaveError> {
        let target = self.key_file_path(key_name)?;
        if target.exists() {
            if let Ok(meta) = fs::metadata(&target) {
                let len = usize::try_from(meta.len()).unwrap_or(0);
                if len > 0
                    && let Ok(mut file) = OpenOptions::new().write(true).open(&target)
                {
                    let zeros = vec![0u8; len.min(64 * 1024)];
                    let mut remaining = len;
                    while remaining > 0 {
                        let chunk = remaining.min(zeros.len());
                        let _ = file.write_all(&zeros[..chunk]);
                        remaining -= chunk;
                    }
                    let _ = file.sync_all();
                }
            }
            fs::remove_file(&target)?;
        }

        #[cfg(test)]
        if self.ephemeral_key.is_some() {
            return Ok(());
        }

        platform_delete_key(&self.root_dir, key_name)?;
        Ok(())
    }

    fn key_file_path(&self, key_name: &str) -> Result<PathBuf, EnclaveError> {
        validate_key_name(key_name)?;
        Ok(self.root_dir.join(format!("{key_name}.sealed")))
    }
}

/// Persists `bytes` to `target` atomically without deleting an existing `target` beforehand.
fn atomic_write_file(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("enclave");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = replace_file_atomically(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn replace_file_atomically(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let src_wide: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 buffers alive across the
    // Win32 call. `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` atomically replaces `dst`.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn replace_file_atomically(src: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(src, dst)?;
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

const fn detect_native_backend() -> EnclaveBackend {
    #[cfg(target_os = "windows")]
    {
        EnclaveBackend::WindowsDpapi
    }
    #[cfg(target_os = "macos")]
    {
        EnclaveBackend::MacOsKeychain
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        EnclaveBackend::LinuxSecretService
    }
}

fn validate_key_name(key_name: &str) -> Result<(), EnclaveError> {
    if key_name.is_empty()
        || key_name.len() > 64
        || !key_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || key_name.contains("..")
    {
        return Err(EnclaveError::InvalidKeyName(key_name.to_owned()));
    }
    Ok(())
}

fn derive_entropy_binding(key_name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:enclave-entropy:v1\0");
    hasher.update(key_name.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derives an OS-keyring account identifier uniquely scoping a key to its vault directory.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn keyring_account_id(root_dir: &Path, key_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:keyring-scope:v2\0");
    hasher.update(root_dir.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let scope = hex_encode_lower(&digest[..8]);
    format!("vault-{scope}-{key_name}")
}

/// Wraps plaintext with an OS-keyring-held 256-bit wrapping key via HKDF-SHA256 + XChaCha20-Poly1305.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn wrap_with_os_key_v2(
    os_wrapping_key: &SecretKeyBytes,
    plaintext: &[u8],
    entropy: &[u8; 32],
) -> Result<Vec<u8>, EnclaveError> {
    let subkey = derive_os_envelope_subkey(os_wrapping_key, entropy)?;
    let cipher = XChaCha20Poly1305::new_from_slice(subkey.as_ref())
        .map_err(|e| EnclaveError::ProtectionFailed(e.to_string()))?;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: entropy,
            },
        )
        .map_err(|e| EnclaveError::ProtectionFailed(e.to_string()))?;

    let mut out = Vec::with_capacity(4 + 24 + ct.len());
    out.extend_from_slice(OS_ENVELOPE_MAGIC_V2);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Unwraps an `EMK2` envelope using an OS-keyring-held 256-bit wrapping key.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn unwrap_with_os_key_v2(
    os_wrapping_key: &SecretKeyBytes,
    sealed: &[u8],
    entropy: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    if sealed.len() < 4 + 24 + 16 || &sealed[..4] != OS_ENVELOPE_MAGIC_V2 {
        return Err(EnclaveError::UnprotectionFailed(
            "invalid sealed key envelope header".to_owned(),
        ));
    }
    let subkey = derive_os_envelope_subkey(os_wrapping_key, entropy)?;
    let cipher = XChaCha20Poly1305::new_from_slice(subkey.as_ref())
        .map_err(|e| EnclaveError::UnprotectionFailed(e.to_string()))?;
    let nonce = XNonce::from_slice(&sealed[4..28]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &sealed[28..],
                aad: entropy,
            },
        )
        .map_err(|_| {
            EnclaveError::UnprotectionFailed("sealed key envelope authentication failed".to_owned())
        })?;
    Ok(Zeroizing::new(pt))
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn derive_os_envelope_subkey(
    os_wrapping_key: &SecretKeyBytes,
    entropy: &[u8; 32],
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, EnclaveError> {
    let hk = Hkdf::<Sha256>::new(Some(entropy), os_wrapping_key.as_bytes());
    let mut okm = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hk.expand(b"ecclesiamail:enclave-wrap:v2", okm.as_mut())
        .map_err(|_| EnclaveError::ProtectionFailed("hkdf subkey expansion failed".to_owned()))?;
    Ok(okm)
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn decode_keyring_hex_key(raw_hex: &str) -> Result<SecretKeyBytes, EnclaveError> {
    let trimmed = raw_hex.trim();
    if trimmed.len() != MASTER_KEY_LEN * 2 {
        return Err(EnclaveError::UnprotectionFailed(
            "os keyring returned unexpected wrapping key length".to_owned(),
        ));
    }
    let mut out = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    let bytes = trimmed.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| {
            EnclaveError::UnprotectionFailed("invalid hex nibble in keyring value".to_owned())
        })?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
            EnclaveError::UnprotectionFailed("invalid hex nibble in keyring value".to_owned())
        })?;
        *slot = (hi << 4) | lo;
    }
    Ok(SecretKeyBytes::from_bytes(*out))
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Interprets exit status + stdout/stderr from macOS `security find-generic-password`.
#[cfg(any(target_os = "macos", test))]
fn parse_macos_security_lookup(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<Option<SecretKeyBytes>, EnclaveError> {
    match exit_code {
        Some(0) => decode_keyring_hex_key(stdout).map(Some),
        // `errSecItemNotFound` is exit code 44 in macOS `security`.
        Some(44) => Ok(None),
        code => Err(EnclaveError::Unavailable(format!(
            "macOS Keychain unavailable (exit {code:?}): {}",
            stderr.trim()
        ))),
    }
}

/// Interprets exit status + stdout/stderr from Linux `secret-tool lookup`.
#[cfg(any(target_os = "linux", test))]
fn parse_linux_secret_tool_lookup(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<Option<SecretKeyBytes>, EnclaveError> {
    let trimmed_err = stderr.trim();
    if !trimmed_err.is_empty() {
        return Err(EnclaveError::Unavailable(format!(
            "Linux Secret Service unavailable: {trimmed_err}"
        )));
    }
    let trimmed_out = stdout.trim();
    if exit_code == Some(0) && !trimmed_out.is_empty() {
        return decode_keyring_hex_key(trimmed_out).map(Some);
    }
    if exit_code == Some(0) || exit_code == Some(1) {
        return Ok(None);
    }
    Err(EnclaveError::Unavailable(format!(
        "Linux Secret Service returned unexpected exit code {exit_code:?}"
    )))
}

#[cfg(target_os = "windows")]
fn platform_seal(
    _root_dir: &Path,
    plaintext: &[u8],
    entropy: &[u8; 32],
    key_name: &str,
) -> Result<Vec<u8>, EnclaveError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let data_len = u32::try_from(plaintext.len())
        .map_err(|_| EnclaveError::ProtectionFailed("plaintext exceeds u32::MAX".to_owned()))?;
    let entropy_len = u32::try_from(entropy.len())
        .map_err(|_| EnclaveError::ProtectionFailed("entropy exceeds u32::MAX".to_owned()))?;

    let mut plain_copy = Zeroizing::new(plaintext.to_vec());
    let mut entropy_copy = Zeroizing::new(*entropy);

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: plain_copy.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_len,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let descr: Vec<u16> = format!("EcclesiaMail:{key_name}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `data_in`, `entropy_blob`, and `descr` are valid for the duration of the call;
    // `data_out` is zero-initialized and populated by Crypt32 on success, and freed via LocalFree.
    let ok = unsafe {
        CryptProtectData(
            &raw const data_in,
            descr.as_ptr(),
            &raw const entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut data_out,
        )
    };

    if ok == 0 {
        return Err(EnclaveError::ProtectionFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    if data_out.pbData.is_null() {
        return Err(EnclaveError::ProtectionFailed(
            "CryptProtectData returned null buffer".to_owned(),
        ));
    }

    // SAFETY: `CryptProtectData` succeeded and returned a valid heap buffer of `cbData` bytes
    // allocated with LocalAlloc. We copy it out and immediately release it with `LocalFree`.
    let protected = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let vec = slice.to_vec();
        let _ = LocalFree(data_out.pbData.cast());
        vec
    };

    Ok(protected)
}

#[cfg(target_os = "windows")]
fn platform_unseal(
    _root_dir: &Path,
    sealed: &[u8],
    entropy: &[u8; 32],
    _key_name: &str,
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    use zeroize::Zeroize;

    let sealed_len = u32::try_from(sealed.len())
        .map_err(|_| EnclaveError::UnprotectionFailed("sealed blob exceeds u32::MAX".to_owned()))?;
    let entropy_len = u32::try_from(entropy.len())
        .map_err(|_| EnclaveError::UnprotectionFailed("entropy exceeds u32::MAX".to_owned()))?;

    let mut sealed_copy = sealed.to_vec();
    let mut entropy_copy = Zeroizing::new(*entropy);

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: sealed_len,
        pbData: sealed_copy.as_mut_ptr(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_len,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `data_in` and `entropy_blob` point to valid initialized buffers for the duration
    // of the call; `data_out` is allocated by Crypt32 on success, zeroized, and freed via LocalFree.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const data_in,
            ptr::null_mut(),
            &raw const entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut data_out,
        )
    };

    if ok == 0 {
        return Err(EnclaveError::UnprotectionFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    if data_out.pbData.is_null() {
        return Err(EnclaveError::UnprotectionFailed(
            "CryptUnprotectData returned null buffer".to_owned(),
        ));
    }

    // SAFETY: `CryptUnprotectData` succeeded and allocated `cbData` bytes via LocalAlloc.
    // We copy the decrypted secret into Zeroizing storage, scrub the Win32 buffer in place,
    // and release it with `LocalFree`.
    let result = unsafe {
        let len = data_out.cbData as usize;
        let mut_slice = std::slice::from_raw_parts_mut(data_out.pbData, len);
        let secret = Zeroizing::new(mut_slice.to_vec());
        mut_slice.zeroize();
        let _ = LocalFree(data_out.pbData.cast());
        secret
    };

    Ok(result)
}

#[cfg(target_os = "windows")]
fn platform_delete_key(_root_dir: &Path, _key_name: &str) -> Result<(), EnclaveError> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn platform_seal(
    root_dir: &Path,
    plaintext: &[u8],
    entropy: &[u8; 32],
    key_name: &str,
) -> Result<Vec<u8>, EnclaveError> {
    let account = keyring_account_id(root_dir, key_name);
    let wrapping_key = match macos_keychain_lookup(&account)? {
        Some(existing) => existing,
        None => {
            let fresh = SecretKeyBytes::generate();
            macos_keychain_store(&account, &fresh)?;
            fresh
        }
    };
    wrap_with_os_key_v2(&wrapping_key, plaintext, entropy)
}

#[cfg(target_os = "macos")]
fn platform_unseal(
    root_dir: &Path,
    sealed: &[u8],
    entropy: &[u8; 32],
    key_name: &str,
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    let account = keyring_account_id(root_dir, key_name);
    let wrapping_key = macos_keychain_lookup(&account)?.ok_or_else(|| {
        EnclaveError::UnprotectionFailed(
            "enclave key binding mismatch or missing macOS Keychain entry".to_owned(),
        )
    })?;
    unwrap_with_os_key_v2(&wrapping_key, sealed, entropy)
}

#[cfg(target_os = "macos")]
fn platform_delete_key(root_dir: &Path, key_name: &str) -> Result<(), EnclaveError> {
    use std::process::Command;

    let account = keyring_account_id(root_dir, key_name);
    let output = Command::new("security")
        .args([
            "delete-generic-password",
            "-s",
            ENCLAVE_KEYRING_SERVICE,
            "-a",
            &account,
        ])
        .output()
        .map_err(|e| EnclaveError::Unavailable(format!("failed to invoke macOS security: {e}")))?;

    if output.status.success() || output.status.code() == Some(44) {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(EnclaveError::Unavailable(format!(
            "macOS Keychain delete failed: {}",
            stderr.trim()
        )))
    }
}

#[cfg(target_os = "macos")]
fn macos_keychain_lookup(account: &str) -> Result<Option<SecretKeyBytes>, EnclaveError> {
    use std::process::Command;

    let output = Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            ENCLAVE_KEYRING_SERVICE,
            "-a",
            account,
            "-w",
        ])
        .output()
        .map_err(|e| EnclaveError::Unavailable(format!("failed to invoke macOS security: {e}")))?;

    let stdout = Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned());
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_macos_security_lookup(output.status.code(), stdout.as_str(), stderr.as_ref())
}

#[cfg(target_os = "macos")]
fn macos_keychain_store(account: &str, key: &SecretKeyBytes) -> Result<(), EnclaveError> {
    use std::process::{Command, Stdio};

    let hex = key.to_hex_zeroizing();
    // Pass the command via `security -i` stdin so the wrapping key never appears in process argv.
    let cmd_line = Zeroizing::new(format!(
        "add-generic-password -U -s {ENCLAVE_KEYRING_SERVICE} -a {account} -w {}\n",
        hex.as_str()
    ));

    let mut child = Command::new("security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| EnclaveError::Unavailable(format!("failed to invoke macOS security: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cmd_line.as_bytes())
            .map_err(|e| EnclaveError::Unavailable(format!("macOS security stdin error: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| EnclaveError::Unavailable(format!("macOS security wait error: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(EnclaveError::Unavailable(format!(
            "macOS Keychain store failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_seal(
    root_dir: &Path,
    plaintext: &[u8],
    entropy: &[u8; 32],
    key_name: &str,
) -> Result<Vec<u8>, EnclaveError> {
    let account = keyring_account_id(root_dir, key_name);
    let wrapping_key = match linux_secret_tool_lookup(&account)? {
        Some(existing) => existing,
        None => {
            let fresh = SecretKeyBytes::generate();
            linux_secret_tool_store(&account, &fresh)?;
            fresh
        }
    };
    wrap_with_os_key_v2(&wrapping_key, plaintext, entropy)
}

#[cfg(target_os = "linux")]
fn platform_unseal(
    root_dir: &Path,
    sealed: &[u8],
    entropy: &[u8; 32],
    key_name: &str,
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    let account = keyring_account_id(root_dir, key_name);
    let wrapping_key = linux_secret_tool_lookup(&account)?.ok_or_else(|| {
        EnclaveError::UnprotectionFailed(
            "enclave key binding mismatch or missing Linux Secret Service entry".to_owned(),
        )
    })?;
    unwrap_with_os_key_v2(&wrapping_key, sealed, entropy)
}

#[cfg(target_os = "linux")]
fn platform_delete_key(root_dir: &Path, key_name: &str) -> Result<(), EnclaveError> {
    use std::process::Command;

    let account = keyring_account_id(root_dir, key_name);
    let output = Command::new("secret-tool")
        .args([
            "clear",
            "service",
            ENCLAVE_KEYRING_SERVICE,
            "account",
            &account,
        ])
        .output()
        .map_err(|e| {
            EnclaveError::Unavailable(format!("Linux Secret Service secret-tool unavailable: {e}"))
        })?;

    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() || stderr.trim().is_empty() {
        Ok(())
    } else {
        Err(EnclaveError::Unavailable(format!(
            "Linux Secret Service clear failed: {}",
            stderr.trim()
        )))
    }
}

#[cfg(target_os = "linux")]
fn linux_secret_tool_lookup(account: &str) -> Result<Option<SecretKeyBytes>, EnclaveError> {
    use std::process::Command;

    let output = Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            ENCLAVE_KEYRING_SERVICE,
            "account",
            account,
        ])
        .output()
        .map_err(|e| {
            EnclaveError::Unavailable(format!("Linux Secret Service secret-tool unavailable: {e}"))
        })?;

    let stdout = Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned());
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_linux_secret_tool_lookup(output.status.code(), stdout.as_str(), stderr.as_ref())
}

#[cfg(target_os = "linux")]
fn linux_secret_tool_store(account: &str, key: &SecretKeyBytes) -> Result<(), EnclaveError> {
    use std::process::{Command, Stdio};

    let hex = key.to_hex_zeroizing();
    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=EcclesiaMail Vault Enclave",
            "service",
            ENCLAVE_KEYRING_SERVICE,
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            EnclaveError::Unavailable(format!("Linux Secret Service secret-tool unavailable: {e}"))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(hex.as_bytes()).map_err(|e| {
            EnclaveError::Unavailable(format!("Linux Secret Service stdin error: {e}"))
        })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| EnclaveError::Unavailable(format!("Linux Secret Service wait error: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(EnclaveError::Unavailable(format!(
            "Linux Secret Service store failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_seal(
    _root_dir: &Path,
    _plaintext: &[u8],
    _entropy: &[u8; 32],
    _key_name: &str,
) -> Result<Vec<u8>, EnclaveError> {
    Err(EnclaveError::Unavailable(
        "no native OS enclave backend available on this target".to_owned(),
    ))
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_unseal(
    _root_dir: &Path,
    _sealed: &[u8],
    _entropy: &[u8; 32],
    _key_name: &str,
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    Err(EnclaveError::Unavailable(
        "no native OS enclave backend available on this target".to_owned(),
    ))
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_delete_key(_root_dir: &Path, _key_name: &str) -> Result<(), EnclaveError> {
    Ok(())
}

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn crockford_decode_char(ch: char) -> Option<u8> {
    if !ch.is_ascii() {
        return None;
    }
    let byte = ch as u8;
    CROCKFORD_ALPHABET
        .iter()
        .position(|&c| c == byte)
        .and_then(|idx| u8::try_from(idx).ok())
}

fn crockford_pack_160(entropy: &[u8; RECOVERY_ENTROPY_LEN]) -> [u8; RECOVERY_DATA_CHARS] {
    let mut symbols = [0u8; RECOVERY_DATA_CHARS];
    let mut bit_buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut out_idx = 0usize;
    for &b in entropy {
        bit_buf = (bit_buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            symbols[out_idx] = ((bit_buf >> bits) & 0x1f) as u8;
            out_idx += 1;
        }
    }
    symbols
}

fn crockford_unpack_160(symbols: &[u8]) -> Result<[u8; RECOVERY_ENTROPY_LEN], EnclaveError> {
    if symbols.len() != RECOVERY_DATA_CHARS {
        return Err(EnclaveError::InvalidRecoveryKey(
            "invalid recovery key data length".to_owned(),
        ));
    }
    let mut out = [0u8; RECOVERY_ENTROPY_LEN];
    let mut bit_buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut out_idx = 0usize;
    for &sym in symbols {
        if sym >= 32 {
            return Err(EnclaveError::InvalidRecoveryKey(
                "Crockford symbol out of range".to_owned(),
            ));
        }
        bit_buf = (bit_buf << 5) | u32::from(sym);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out[out_idx] = ((bit_buf >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    Ok(out)
}

fn compute_recovery_check_symbols(
    entropy: &[u8; RECOVERY_ENTROPY_LEN],
) -> [u8; RECOVERY_CHECK_CHARS] {
    let mut hasher = Sha256::new();
    hasher.update(b"ecclesiamail:recovery-key-check:v1\0");
    hasher.update(entropy);
    let digest = hasher.finalize();
    // Extract top 20 bits (4 x 5-bit Crockford symbols).
    let bits24 = (u32::from(digest[0]) << 16) | (u32::from(digest[1]) << 8) | u32::from(digest[2]);
    [
        ((bits24 >> 19) & 0x1f) as u8,
        ((bits24 >> 14) & 0x1f) as u8,
        ((bits24 >> 9) & 0x1f) as u8,
        ((bits24 >> 4) & 0x1f) as u8,
    ]
}

fn format_recovery_symbols(
    entropy: &[u8; RECOVERY_ENTROPY_LEN],
    check: &[u8; RECOVERY_CHECK_CHARS],
) -> Zeroizing<String> {
    let data = crockford_pack_160(entropy);
    let mut all = [0u8; RECOVERY_TOTAL_CHARS];
    all[..RECOVERY_DATA_CHARS].copy_from_slice(&data);
    all[RECOVERY_DATA_CHARS..].copy_from_slice(check);

    let mut out = String::with_capacity(RECOVERY_PREFIX.len() + 1 + RECOVERY_TOTAL_CHARS + 9);
    out.push_str(RECOVERY_PREFIX);
    for chunk in all.chunks(4) {
        out.push('-');
        for &sym in chunk {
            out.push(CROCKFORD_ALPHABET[usize::from(sym)] as char);
        }
    }
    Zeroizing::new(out)
}

fn hex_encode_zeroizing(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(hex_encode_lower(bytes))
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_keystore_roundtrip_and_atomic_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = KeyStore::open_ephemeral_for_testing(dir.path()).expect("ephemeral store");

        let k1 = SecretKeyBytes::generate();
        let k2 = SecretKeyBytes::generate();
        store.store_master_key("primary", &k1).expect("store k1");
        assert_eq!(store.load_master_key("primary").expect("load k1"), k1);

        // Overwriting replaces atomically without corrupting or leaving temp files behind.
        store.store_master_key("primary", &k2).expect("store k2");
        assert_eq!(store.load_master_key("primary").expect("load k2"), k2);

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up");
    }

    #[test]
    fn os_keyring_parsers_fail_closed_with_unavailable_when_daemon_absent() {
        assert!(matches!(
            parse_linux_secret_tool_lookup(
                Some(1),
                "",
                "Cannot autolaunch D-Bus without X11 $DISPLAY"
            ),
            Err(EnclaveError::Unavailable(_))
        ));
        assert!(matches!(
            parse_linux_secret_tool_lookup(Some(1), "", ""),
            Ok(None)
        ));
        assert!(matches!(
            parse_macos_security_lookup(Some(36), "", "User interaction is not allowed."),
            Err(EnclaveError::Unavailable(_))
        ));
        assert!(matches!(
            parse_macos_security_lookup(Some(44), "", "The specified item could not be found."),
            Ok(None)
        ));

        let k = SecretKeyBytes::generate();
        let hex = k.to_hex_zeroizing();
        let parsed = parse_linux_secret_tool_lookup(Some(0), hex.as_str(), "")
            .expect("valid lookup")
            .expect("key present");
        assert_eq!(parsed, k);

        // Distinct vault directories produce distinct scoped OS-keyring account names.
        let acc_a = keyring_account_id(Path::new("/vault-alpha"), "vault-primary");
        let acc_b = keyring_account_id(Path::new("/vault-beta"), "vault-primary");
        assert_ne!(acc_a, acc_b);
        assert!(acc_a.ends_with("-vault-primary"));
    }

    #[test]
    fn recovery_key_generation_parsing_confusables_and_wrap_unwrap() {
        let rk = generate_recovery_key();
        assert_eq!(format!("{rk:?}"), "VaultRecoveryKey([REDACTED])");
        assert!(rk.as_str().starts_with("EMRK-"));
        assert!(VaultRecoveryKey::verify_check_digits(rk.as_str()));

        // Case-insensitive + confusable Crockford normalization (i/l -> 1, o -> 0).
        let mangled = rk
            .as_str()
            .to_ascii_lowercase()
            .replace('1', "l")
            .replace('0', "O")
            .replace('-', " ");
        let reparsed = VaultRecoveryKey::parse(&mangled).expect("parse mangled");
        assert_eq!(reparsed, rk);

        // Single-character typo must fail check-digit verification.
        let mut chars: Vec<char> = rk.as_str().chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(matches!(
            VaultRecoveryKey::parse(&typo),
            Err(EnclaveError::InvalidRecoveryKey(_))
        ));

        // Wrap and unwrap master key via Argon2id + XChaCha20-Poly1305.
        let master = SecretKeyBytes::generate();
        let wrapped = wrap_master_key_with_recovery(&master, &rk, Argon2Params::LOW_MEMORY)
            .expect("wrap master");
        let unwrapped = unwrap_master_key_with_recovery(&wrapped, &rk).expect("unwrap master");
        assert_eq!(unwrapped, master);

        // Wrong recovery key fails authentication.
        let other = generate_recovery_key();
        assert!(matches!(
            unwrap_master_key_with_recovery(&wrapped, &other),
            Err(EnclaveError::UnprotectionFailed(_))
        ));

        // Tampering with Argon2id header parameters breaks AAD authentication.
        let mut tampered_header = wrapped.clone();
        tampered_header[8] ^= 0x01;
        assert!(matches!(
            unwrap_master_key_with_recovery(&tampered_header, &rk),
            Err(EnclaveError::UnprotectionFailed(_))
        ));
    }
}
