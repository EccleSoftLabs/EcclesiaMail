//! Cryptographic primitives for EcclesiaMail's sovereign local vault and end-to-end messaging.
//!
//! Provides:
//! - [`enclave`]: OS hardware-enclave-backed [`KeyStore`] (Windows DPAPI, macOS Keychain,
//!   Linux SecretService abstractions) with zeroized 256-bit key material.
//! - [`kdf`]: Argon2id passphrase key derivation and domain-separated HKDF-SHA256 subkeys for
//!   SQLCipher, encrypted Tantivy search segments, and encrypted attachment blobs.
//! - [`pgp_smime`]: Autocrypt 1.1 header parsing and formatting, OpenPGP WKD URI & z-base-32
//!   SHA-1 local-part hashing, OpenPGP packet inspection, and S/MIME detached signature
//!   verification with certificate trust-state evaluation.
//! - [`pqc`]: Hybrid post-quantum key encapsulation combining NIST FIPS 203 `ML-KEM-1024`
//!   with `X25519`, transcript-bound `HKDF-SHA256`, and `XChaCha20-Poly1305`.
//!
//! # Examples
//!
//! ```
//! use ecclesiamail_crypto::{SecretKeyBytes, VaultRecoveryKey, derive_vault_subkeys, generate_recovery_key};
//!
//! let master = SecretKeyBytes::generate();
//! let subkeys = derive_vault_subkeys(&master, "doc-example")?;
//! assert_ne!(subkeys.sqlcipher_key.as_bytes(), subkeys.blob_store_key.as_bytes());
//! let recovery = generate_recovery_key();
//! let parsed: VaultRecoveryKey = recovery.as_str().parse()?;
//! assert_eq!(parsed, recovery);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod enclave;
pub mod kdf;
pub mod openpgp_engine;
pub mod pgp_smime;
pub mod pqc;

pub use enclave::{
    EnclaveBackend, EnclaveError, KeyStore, MASTER_KEY_LEN, SecretKeyBytes, VaultRecoveryKey,
    generate_recovery_key, unwrap_master_key_with_recovery, wrap_master_key_with_recovery,
};
pub use kdf::{
    Argon2Params, KdfError, MIN_SALT_LEN, VaultSubkeys, derive_db_key_argon2id, derive_subkey,
    derive_vault_subkeys,
};
pub use openpgp_engine::{
    DecryptedOpenPgpMessage, OpenPgpPublicKeyHandle, OpenPgpSecretKeyHandle, SplitEncryptedOpenPgp,
    decrypt_armored_message, decrypt_binary_message, encrypt_armored_message,
    encrypt_session_key_packet_b64, encrypt_split_aes256_data_packet,
    generate_curve25519_keypair_armored, parse_public_key_armored, sign_detached_armored,
    unlock_secret_key_armored, verify_clearsigned_message, verify_detached_signature_armored,
};
pub use pgp_smime::{
    AutocryptHeader, AutocryptPreferEncrypt, CertificateIdentity, CertificateTrustState,
    CmsSignedData, CmsSignerInfo, CryptoMessageError, OpenPgpPacketSummary, ParsedX509Certificate,
    SmimeAlgorithm, SmimeDetachedEnvelope, SmimeSignerInfo, SmimeVerificationResult, WkdUris,
    canonicalize_mime_crlf, compute_wkd_hash, compute_wkd_uris, decode_cms_pem_or_der,
    encode_cms_signed_data_der, format_autocrypt_header, inspect_openpgp_key_packets,
    parse_autocrypt_header, parse_cms_signed_data_der, sign_cms_detached_ed25519,
    sign_cms_detached_p256, sign_detached_ed25519, sign_detached_p256, verify_cms_detached_der,
    verify_detached_envelope,
};
pub use pqc::{
    HYBRID_CIPHERTEXT_VERSION, HybridCiphertext, HybridKemKeypair, HybridKemPublicKey,
    HybridKemSecretKey, PqcError, armor_hybrid_ciphertext, generate_message_passphrase,
    hybrid_open, hybrid_seal, open_passphrase_message, seal_passphrase_message,
    unarmor_hybrid_ciphertext,
};
