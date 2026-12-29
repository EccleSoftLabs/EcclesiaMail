//! Argon2id master-key derivation and HKDF-SHA256 vault subkey expansion.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::enclave::{MASTER_KEY_LEN, SecretKeyBytes};

/// Minimum recommended salt length (128 bits) for Argon2id derivation.
pub const MIN_SALT_LEN: usize = 16;

/// Errors returned during key derivation or subkey expansion.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum KdfError {
    /// Provided salt is shorter than [`MIN_SALT_LEN`] bytes.
    #[error("salt must be at least {min} bytes, got {actual}")]
    SaltTooShort {
        /// Minimum required length.
        min: usize,
        /// Supplied salt length.
        actual: usize,
    },
    /// Invalid Argon2id parameter set or hashing failure.
    #[error("argon2id derivation failed: {0}")]
    Argon2(String),
    /// HKDF-SHA256 expansion failed.
    #[error("hkdf expansion failed")]
    HkdfExpand,
}

/// Configurable Argon2id memory, time, and parallelism parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (for example `65_536` for 64 MiB).
    pub memory_kib: u32,
    /// Number of iterations (`t_cost`).
    pub iterations: u32,
    /// Degree of parallelism (`p_cost`).
    pub parallelism: u32,
}

impl Argon2Params {
    /// Production desktop vault derivation profile (64 MiB, 3 iterations, 4 lanes).
    pub const STANDARD: Self = Self {
        memory_kib: 65_536,
        iterations: 3,
        parallelism: 4,
    };

    /// Balanced mobile / low-power derivation profile (16 MiB, 2 iterations, 2 lanes).
    pub const MOBILE: Self = Self {
        memory_kib: 16_384,
        iterations: 2,
        parallelism: 2,
    };

    /// Minimal memory profile (1 MiB, 1 iteration, 1 lane) for constrained environments.
    pub const LOW_MEMORY: Self = Self {
        memory_kib: 1_024,
        iterations: 1,
        parallelism: 1,
    };
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// Domain-separated 256-bit subkeys expanded from one vault master key via HKDF-SHA256.
#[derive(Debug, Clone)]
pub struct VaultSubkeys {
    /// Key protecting the SQLite / SQLCipher relational mail database.
    pub sqlcipher_key: SecretKeyBytes,
    /// AES-256-CTR key encrypting Tantivy full-text search index segments on disk.
    pub search_index_key: SecretKeyBytes,
    /// HMAC-SHA256 key authenticating the Tantivy encrypted vault manifest.
    pub search_manifest_mac_key: SecretKeyBytes,
    /// XChaCha20-Poly1305 key encrypting cached attachments and transcoded images.
    pub blob_store_key: SecretKeyBytes,
    /// Key reserved for auxiliary encrypted vault metadata envelopes.
    pub metadata_key: SecretKeyBytes,
}

/// Derives a 256-bit key from a user passphrase and salt using Argon2id v1.3.
///
/// # Errors
///
/// Returns [`KdfError::SaltTooShort`] if `salt.len() < MIN_SALT_LEN`, or
/// [`KdfError::Argon2`] if the Argon2id parameters are invalid.
pub fn derive_db_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<SecretKeyBytes, KdfError> {
    if salt.len() < MIN_SALT_LEN {
        return Err(KdfError::SaltTooShort {
            min: MIN_SALT_LEN,
            actual: salt.len(),
        });
    }

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(MASTER_KEY_LEN),
    )
    .map_err(|e| KdfError::Argon2(e.to_string()))?;

    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut output = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hasher
        .hash_password_into(passphrase, salt, output.as_mut())
        .map_err(|e| KdfError::Argon2(e.to_string()))?;

    Ok(SecretKeyBytes::from_bytes(*output))
}

/// Expands a single 256-bit domain-separated subkey using RFC 5869 HKDF-SHA256.
///
/// # Errors
///
/// Returns [`KdfError::HkdfExpand`] if HKDF expansion fails.
pub fn derive_subkey(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKeyBytes, KdfError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| KdfError::HkdfExpand)?;
    Ok(SecretKeyBytes::from_bytes(*okm))
}

/// Derives independent SQLCipher, Tantivy search, manifest HMAC, blob store, and metadata keys
/// from a single enclave-sealed master key and vault identifier.
///
/// # Errors
///
/// Returns [`KdfError::HkdfExpand`] if HKDF expansion fails.
pub fn derive_vault_subkeys(
    master_key: &SecretKeyBytes,
    vault_id: &str,
) -> Result<VaultSubkeys, KdfError> {
    let hk = Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), master_key.as_bytes());

    let expand = |label: &[u8]| -> Result<SecretKeyBytes, KdfError> {
        let mut okm = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        hk.expand(label, okm.as_mut())
            .map_err(|_| KdfError::HkdfExpand)?;
        Ok(SecretKeyBytes::from_bytes(*okm))
    };

    Ok(VaultSubkeys {
        sqlcipher_key: expand(b"ecclesiamail:v1:sqlcipher-db")?,
        search_index_key: expand(b"ecclesiamail:v1:tantivy-aes256ctr")?,
        search_manifest_mac_key: expand(b"ecclesiamail:v1:tantivy-manifest-hmac")?,
        blob_store_key: expand(b"ecclesiamail:v1:blob-xchacha20poly1305")?,
        metadata_key: expand(b"ecclesiamail:v1:vault-metadata")?,
    })
}
