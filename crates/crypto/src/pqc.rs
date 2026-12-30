//! Hybrid Post-Quantum Key Encapsulation (`ML-KEM-1024 + X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305`).
//!
//! Combines NIST FIPS 203 Category-5 `ML-KEM-1024` with classical `X25519` Diffie-Hellman using a
//! transcript-bound `HKDF-SHA256` combiner so security holds if either primitive remains unbroken.

use std::fmt;

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_1024::{
    self, CT_LEN as MLKEM_CT_LEN, DK_LEN as MLKEM_DK_LEN, EK_LEN as MLKEM_EK_LEN,
};
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::kdf::{Argon2Params, derive_db_key_argon2id};

/// Wire-format version byte for [`HybridCiphertext`].
pub const HYBRID_CIPHERTEXT_VERSION: u8 = 1;

const X25519_KEY_LEN: usize = 32;
const XCHACHA_NONCE_LEN: usize = 24;
const PROTECTED_MSG_VERSION: u8 = 1;
const PROTECTED_MSG_SALT_LEN: usize = 16;
const PROTECTED_MSG_AAD: &[u8] = b"ecclesiamail:protected-message:v1";
const COMBINER_INFO: &[u8] = b"ecclesiamail:hybrid-kem:mlkem1024-x25519:v1";

const PQC_ARMOR_BEGIN: &str = "-----BEGIN ECCLESIAMAIL PQC MESSAGE-----";
const PQC_ARMOR_END: &str = "-----END ECCLESIAMAIL PQC MESSAGE-----";
const PROTECTED_ARMOR_BEGIN: &str = "-----BEGIN ECCLESIAMAIL PROTECTED MESSAGE-----";
const PROTECTED_ARMOR_END: &str = "-----END ECCLESIAMAIL PROTECTED MESSAGE-----";

/// Errors returned during hybrid post-quantum key generation, encapsulation, or opening.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PqcError {
    /// NIST FIPS 203 ML-KEM-1024 operation failed.
    #[error("ml-kem-1024 operation failed: {0}")]
    MlKem(String),
    /// Serialized public key, secret key, or ciphertext has an invalid length or version.
    #[error("invalid hybrid format: {0}")]
    InvalidFormat(String),
    /// HKDF combiner expansion failed.
    #[error("hybrid key derivation failed")]
    KeyDerivation,
    /// Authenticated decryption or encryption failed (tampered ciphertext, wrong key, or wrong AAD).
    #[error("authenticated encryption error")]
    AeadFailed,
}

/// Recipient public key for hybrid `ML-KEM-1024 + X25519` encryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    /// Serialized FIPS 203 `ML-KEM-1024` encapsulation key (1568 bytes).
    pub ml_kem_ek: Vec<u8>,
    /// Classical `X25519` public key (32 bytes).
    pub x25519_pk: [u8; X25519_KEY_LEN],
}

impl HybridKemPublicKey {
    /// Serializes the hybrid public key as `version(1) || x25519_pk(32) || ml_kem_ek(1568)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + X25519_KEY_LEN + self.ml_kem_ek.len());
        out.push(HYBRID_CIPHERTEXT_VERSION);
        out.extend_from_slice(&self.x25519_pk);
        out.extend_from_slice(&self.ml_kem_ek);
        out
    }

    /// Parses a serialized hybrid public key and validates its ML-KEM-1024 encapsulation key.
    ///
    /// # Errors
    ///
    /// Returns [`PqcError::InvalidFormat`] or [`PqcError::MlKem`] if the bytes are malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let expected_len = 1 + X25519_KEY_LEN + MLKEM_EK_LEN;
        if bytes.len() != expected_len || bytes[0] != HYBRID_CIPHERTEXT_VERSION {
            return Err(PqcError::InvalidFormat(format!(
                "expected {expected_len} bytes with version {HYBRID_CIPHERTEXT_VERSION}"
            )));
        }
        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        x25519_pk.copy_from_slice(&bytes[1..1 + X25519_KEY_LEN]);
        let ek_arr: [u8; MLKEM_EK_LEN] = bytes[1 + X25519_KEY_LEN..]
            .try_into()
            .map_err(|_| PqcError::InvalidFormat("invalid ml-kem-1024 key slice".to_owned()))?;
        // Validate encapsulation key structure immediately per FIPS 203.
        let _ = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
        Ok(Self {
            ml_kem_ek: ek_arr.to_vec(),
            x25519_pk,
        })
    }
}

/// Zeroizing secret key for hybrid `ML-KEM-1024 + X25519` decryption.
#[derive(Clone)]
pub struct HybridKemSecretKey {
    ml_kem_dk: Zeroizing<Vec<u8>>,
    ml_kem_ek: Vec<u8>,
    x25519_sk: Zeroizing<[u8; X25519_KEY_LEN]>,
    x25519_pk: [u8; X25519_KEY_LEN],
}

impl HybridKemSecretKey {
    /// Returns the corresponding [`HybridKemPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            ml_kem_ek: self.ml_kem_ek.clone(),
            x25519_pk: self.x25519_pk,
        }
    }
}

impl fmt::Debug for HybridKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HybridKemSecretKey([REDACTED])")
    }
}

/// Generated hybrid `ML-KEM-1024 + X25519` keypair.
#[derive(Debug, Clone)]
pub struct HybridKemKeypair {
    public: HybridKemPublicKey,
    secret: HybridKemSecretKey,
}

impl HybridKemKeypair {
    /// Generates a fresh `ML-KEM-1024 + X25519` keypair using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`PqcError::MlKem`] if FIPS 203 key generation fails.
    pub fn generate() -> Result<Self, PqcError> {
        let (ek, dk) =
            ml_kem_1024::KG::try_keygen().map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
        let ml_kem_ek = ek.into_bytes().to_vec();
        let ml_kem_dk = Zeroizing::new(dk.into_bytes().to_vec());

        let mut x_raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
        OsRng.fill_bytes(x_raw.as_mut());
        let x_secret = X25519StaticSecret::from(*x_raw);
        let x_public = X25519PublicKey::from(&x_secret);
        let x25519_pk = x_public.to_bytes();

        let public = HybridKemPublicKey {
            ml_kem_ek: ml_kem_ek.clone(),
            x25519_pk,
        };
        let secret = HybridKemSecretKey {
            ml_kem_dk,
            ml_kem_ek,
            x25519_sk: x_raw,
            x25519_pk,
        };

        Ok(Self { public, secret })
    }

    /// Borrows the public encapsulation key.
    #[must_use]
    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    /// Borrows the zeroizing secret decapsulation key.
    #[must_use]
    pub fn secret_key(&self) -> &HybridKemSecretKey {
        &self.secret
    }

    /// Serializes the full keypair (`version(1) || x25519_sk(32) || ml_kem_dk(3168) || ml_kem_ek(1568)`)
    /// inside a zeroizing buffer for encrypted vault persistence.
    #[must_use]
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + X25519_KEY_LEN + self.secret.ml_kem_dk.len() + self.public.ml_kem_ek.len(),
        ));
        out.push(HYBRID_CIPHERTEXT_VERSION);
        out.extend_from_slice(self.secret.x25519_sk.as_ref());
        out.extend_from_slice(self.secret.ml_kem_dk.as_slice());
        out.extend_from_slice(self.public.ml_kem_ek.as_slice());
        out
    }

    /// Restores a [`HybridKemKeypair`] from bytes produced by [`Self::to_secret_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`PqcError::InvalidFormat`] or [`PqcError::MlKem`] if the bytes are malformed.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let expected_len = 1 + X25519_KEY_LEN + MLKEM_DK_LEN + MLKEM_EK_LEN;
        if bytes.len() != expected_len || bytes[0] != HYBRID_CIPHERTEXT_VERSION {
            return Err(PqcError::InvalidFormat(format!(
                "expected {expected_len} secret keypair bytes with version {HYBRID_CIPHERTEXT_VERSION}"
            )));
        }
        let mut x25519_sk = Zeroizing::new([0u8; X25519_KEY_LEN]);
        x25519_sk.copy_from_slice(&bytes[1..1 + X25519_KEY_LEN]);
        let dk_start = 1 + X25519_KEY_LEN;
        let ek_start = dk_start + MLKEM_DK_LEN;

        let dk_arr: [u8; MLKEM_DK_LEN] = bytes[dk_start..ek_start]
            .try_into()
            .map_err(|_| PqcError::InvalidFormat("invalid ml-kem-1024 dk slice".to_owned()))?;
        let ek_arr: [u8; MLKEM_EK_LEN] = bytes[ek_start..]
            .try_into()
            .map_err(|_| PqcError::InvalidFormat("invalid ml-kem-1024 ek slice".to_owned()))?;

        // Validate both FIPS 203 keys immediately.
        let _ = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
        let _ = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;

        let x_static = X25519StaticSecret::from(*x25519_sk);
        let x25519_pk = X25519PublicKey::from(&x_static).to_bytes();

        let ml_kem_ek = ek_arr.to_vec();
        let ml_kem_dk = Zeroizing::new(dk_arr.to_vec());

        Ok(Self {
            public: HybridKemPublicKey {
                ml_kem_ek: ml_kem_ek.clone(),
                x25519_pk,
            },
            secret: HybridKemSecretKey {
                ml_kem_dk,
                ml_kem_ek,
                x25519_sk,
                x25519_pk,
            },
        })
    }
}

/// Authenticated hybrid `ML-KEM-1024 + X25519` sealed ciphertext envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCiphertext {
    /// Format version byte ([`HYBRID_CIPHERTEXT_VERSION`]).
    pub version: u8,
    /// FIPS 203 `ML-KEM-1024` encapsulated ciphertext (1568 bytes).
    pub ml_kem_ct: Vec<u8>,
    /// Sender ephemeral `X25519` public key (32 bytes).
    pub ephemeral_x25519_pk: [u8; X25519_KEY_LEN],
    /// Random 192-bit `XChaCha20-Poly1305` nonce (24 bytes).
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    /// Authenticated ciphertext plus 16-byte Poly1305 tag.
    pub aead_ciphertext: Vec<u8>,
}

impl HybridCiphertext {
    /// Serializes the hybrid ciphertext into a flat byte envelope.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + X25519_KEY_LEN
                + XCHACHA_NONCE_LEN
                + self.ml_kem_ct.len()
                + self.aead_ciphertext.len(),
        );
        out.push(self.version);
        out.extend_from_slice(&self.ephemeral_x25519_pk);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ml_kem_ct);
        out.extend_from_slice(&self.aead_ciphertext);
        out
    }

    /// Deserializes a flat byte envelope produced by [`HybridCiphertext::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`PqcError::InvalidFormat`] if the envelope is truncated or has an unknown version.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let header_len = 1 + X25519_KEY_LEN + XCHACHA_NONCE_LEN + MLKEM_CT_LEN;
        if bytes.len() < header_len + 16 || bytes[0] != HYBRID_CIPHERTEXT_VERSION {
            return Err(PqcError::InvalidFormat(
                "truncated or unsupported hybrid ciphertext envelope".to_owned(),
            ));
        }

        let mut ephemeral_x25519_pk = [0u8; X25519_KEY_LEN];
        ephemeral_x25519_pk.copy_from_slice(&bytes[1..1 + X25519_KEY_LEN]);

        let nonce_start = 1 + X25519_KEY_LEN;
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(&bytes[nonce_start..nonce_start + XCHACHA_NONCE_LEN]);

        let ct_start = nonce_start + XCHACHA_NONCE_LEN;
        let ml_kem_ct = bytes[ct_start..ct_start + MLKEM_CT_LEN].to_vec();
        let aead_ciphertext = bytes[ct_start + MLKEM_CT_LEN..].to_vec();

        Ok(Self {
            version: bytes[0],
            ml_kem_ct,
            ephemeral_x25519_pk,
            nonce,
            aead_ciphertext,
        })
    }
}

/// Seals `plaintext` and `aad` to `recipient_pk` using hybrid `ML-KEM-1024 + X25519`
/// combined with transcript-bound `HKDF-SHA256` and authenticated `XChaCha20-Poly1305`.
///
/// # Errors
///
/// Returns [`PqcError`] if `recipient_pk` is invalid or AEAD encryption fails.
pub fn hybrid_seal(
    recipient_pk: &HybridKemPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HybridCiphertext, PqcError> {
    let ek_arr: [u8; MLKEM_EK_LEN] =
        recipient_pk.ml_kem_ek.as_slice().try_into().map_err(|_| {
            PqcError::InvalidFormat("invalid ml-kem-1024 encapsulation key length".to_owned())
        })?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;

    let (ml_kem_ss, ml_kem_ct) = ek
        .try_encaps()
        .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
    let ml_kem_ss_bytes = Zeroizing::new(ml_kem_ss.into_bytes());
    let ml_kem_ct_bytes = ml_kem_ct.into_bytes().to_vec();

    let mut eph_raw = Zeroizing::new([0u8; X25519_KEY_LEN]);
    OsRng.fill_bytes(eph_raw.as_mut());
    let eph_secret = X25519StaticSecret::from(*eph_raw);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let eph_pk_bytes = eph_public.to_bytes();

    let recipient_x25519 = X25519PublicKey::from(recipient_pk.x25519_pk);
    let x25519_ss = Zeroizing::new(eph_secret.diffie_hellman(&recipient_x25519).to_bytes());

    let cek = combine_hybrid_secrets(
        &ml_kem_ss_bytes,
        &x25519_ss,
        &eph_pk_bytes,
        &recipient_pk.x25519_pk,
        &ml_kem_ct_bytes,
        &recipient_pk.ml_kem_ek,
    )?;

    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let cipher =
        XChaCha20Poly1305::new_from_slice(cek.as_ref()).map_err(|_| PqcError::AeadFailed)?;
    let aead_ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| PqcError::AeadFailed)?;

    Ok(HybridCiphertext {
        version: HYBRID_CIPHERTEXT_VERSION,
        ml_kem_ct: ml_kem_ct_bytes,
        ephemeral_x25519_pk: eph_pk_bytes,
        nonce,
        aead_ciphertext,
    })
}

/// Opens and authenticates a [`HybridCiphertext`] using `recipient_sk` and expected `aad`.
///
/// # Errors
///
/// Returns [`PqcError`] if decapsulation fails, the ciphertext is tampered with, or `aad` mismatches.
pub fn hybrid_open(
    recipient_sk: &HybridKemSecretKey,
    ciphertext: &HybridCiphertext,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    if ciphertext.version != HYBRID_CIPHERTEXT_VERSION {
        return Err(PqcError::InvalidFormat(format!(
            "unsupported hybrid ciphertext version: {}",
            ciphertext.version
        )));
    }

    let dk_arr: [u8; MLKEM_DK_LEN] =
        recipient_sk.ml_kem_dk.as_slice().try_into().map_err(|_| {
            PqcError::InvalidFormat("invalid ml-kem-1024 decapsulation key length".to_owned())
        })?;
    let ct_arr: [u8; MLKEM_CT_LEN] =
        ciphertext.ml_kem_ct.as_slice().try_into().map_err(|_| {
            PqcError::InvalidFormat("invalid ml-kem-1024 ciphertext length".to_owned())
        })?;

    let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
    let kem_ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;

    let ml_kem_ss = dk
        .try_decaps(&kem_ct)
        .map_err(|e| PqcError::MlKem(format!("{e:?}")))?;
    let ml_kem_ss_bytes = Zeroizing::new(ml_kem_ss.into_bytes());

    let static_secret = X25519StaticSecret::from(*recipient_sk.x25519_sk);
    let eph_pk = X25519PublicKey::from(ciphertext.ephemeral_x25519_pk);
    let x25519_ss = Zeroizing::new(static_secret.diffie_hellman(&eph_pk).to_bytes());

    let cek = combine_hybrid_secrets(
        &ml_kem_ss_bytes,
        &x25519_ss,
        &ciphertext.ephemeral_x25519_pk,
        &recipient_sk.x25519_pk,
        &ciphertext.ml_kem_ct,
        &recipient_sk.ml_kem_ek,
    )?;

    let cipher =
        XChaCha20Poly1305::new_from_slice(cek.as_ref()).map_err(|_| PqcError::AeadFailed)?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&ciphertext.nonce),
            Payload {
                msg: &ciphertext.aead_ciphertext,
                aad,
            },
        )
        .map_err(|_| PqcError::AeadFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn combine_hybrid_secrets(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    ml_kem_ct: &[u8],
    recipient_ml_kem_ek: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut transcript = Sha256::new();
    transcript.update(b"ecclesiamail:hybrid-transcript:v1\0");
    transcript.update(ephemeral_x25519_pk);
    transcript.update(recipient_x25519_pk);
    transcript.update(ml_kem_ct);
    transcript.update(recipient_ml_kem_ek);
    let salt = transcript.finalize();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ml_kem_ss);
    ikm[32..].copy_from_slice(x25519_ss);

    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_ref());
    let mut cek = Zeroizing::new([0u8; 32]);
    hk.expand(COMBINER_INFO, cek.as_mut())
        .map_err(|_| PqcError::KeyDerivation)?;
    Ok(cek)
}

/// Formats a [`HybridCiphertext`] as a line-wrapped ASCII-armored PQC message block suitable for
/// safe transport inside RFC 5322 email bodies.
#[must_use]
pub fn armor_hybrid_ciphertext(ct: &HybridCiphertext, recipient_hint: Option<&str>) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(ct.to_bytes());
    let mut out = String::with_capacity(encoded.len() + 140);
    out.push_str(PQC_ARMOR_BEGIN);
    out.push('\n');
    if let Some(hint) = recipient_hint.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str("Recipient: ");
        out.push_str(hint);
        out.push('\n');
    }
    out.push_str("Cipher: ML-KEM-1024+X25519+XChaCha20-Poly1305\n\n");
    push_wrapped_b64(&mut out, &encoded);
    out.push_str(PQC_ARMOR_END);
    out
}

/// Parses an ASCII-armored block produced by [`armor_hybrid_ciphertext`].
///
/// # Errors
///
/// Returns [`PqcError::InvalidFormat`] if armor markers or Base64 payload are missing or invalid.
pub fn unarmor_hybrid_ciphertext(armored: &str) -> Result<HybridCiphertext, PqcError> {
    let bytes = decode_armored_block(armored, PQC_ARMOR_BEGIN, PQC_ARMOR_END)?;
    HybridCiphertext::from_bytes(&bytes)
}

/// Generates a CSPRNG high-entropy message passphrase (`XXXX-XXXX-XXXX-XXXX`, 80 bits of entropy)
/// using an unambiguous uppercase Crockford-style alphabet for out-of-band sharing.
#[must_use]
pub fn generate_message_passphrase() -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let mut out = Zeroizing::new(String::with_capacity(19));
    for (idx, b) in raw.iter().enumerate() {
        if idx > 0 && idx % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[usize::from(b & 0x1F)] as char);
    }
    out
}

/// Encrypts `plaintext` with an authenticated `Argon2id + XChaCha20-Poly1305` envelope keyed by
/// `passphrase`, returning an ASCII-armored protected message containing zero plaintext bytes.
///
/// # Errors
///
/// Returns [`PqcError::InvalidFormat`] if `passphrase` is empty, [`PqcError::KeyDerivation`] if
/// Argon2id fails, or [`PqcError::AeadFailed`] on encryption failure.
pub fn seal_passphrase_message(plaintext: &[u8], passphrase: &str) -> Result<String, PqcError> {
    let trimmed = passphrase.trim();
    if trimmed.is_empty() {
        return Err(PqcError::InvalidFormat(
            "passphrase must not be empty".to_owned(),
        ));
    }

    let mut salt = [0u8; PROTECTED_MSG_SALT_LEN];
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_db_key_argon2id(trimmed.as_bytes(), &salt, Argon2Params::MOBILE)
        .map_err(|_| PqcError::KeyDerivation)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| PqcError::AeadFailed)?;
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: PROTECTED_MSG_AAD,
            },
        )
        .map_err(|_| PqcError::AeadFailed)?;

    let mut envelope =
        Vec::with_capacity(1 + PROTECTED_MSG_SALT_LEN + XCHACHA_NONCE_LEN + ct.len());
    envelope.push(PROTECTED_MSG_VERSION);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ct);

    let encoded = base64::engine::general_purpose::STANDARD.encode(&envelope);
    let mut out = String::with_capacity(encoded.len() + 140);
    out.push_str(PROTECTED_ARMOR_BEGIN);
    out.push('\n');
    out.push_str("Cipher: Argon2id+XChaCha20-Poly1305\n\n");
    push_wrapped_b64(&mut out, &encoded);
    out.push_str(PROTECTED_ARMOR_END);
    Ok(out)
}

/// Decrypts and authenticates an ASCII-armored message produced by [`seal_passphrase_message`].
///
/// # Errors
///
/// Returns [`PqcError::InvalidFormat`] on malformed armor/header, [`PqcError::KeyDerivation`] if
/// Argon2id fails, or [`PqcError::AeadFailed`] if the passphrase is wrong or ciphertext was altered.
pub fn open_passphrase_message(
    armored: &str,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let trimmed = passphrase.trim();
    if trimmed.is_empty() {
        return Err(PqcError::AeadFailed);
    }
    let bytes = decode_armored_block(armored, PROTECTED_ARMOR_BEGIN, PROTECTED_ARMOR_END)?;
    let header_len = 1 + PROTECTED_MSG_SALT_LEN + XCHACHA_NONCE_LEN;
    if bytes.len() < header_len + 16 || bytes[0] != PROTECTED_MSG_VERSION {
        return Err(PqcError::InvalidFormat(
            "invalid or truncated protected message envelope".to_owned(),
        ));
    }
    let salt = &bytes[1..1 + PROTECTED_MSG_SALT_LEN];
    let nonce_start = 1 + PROTECTED_MSG_SALT_LEN;
    let nonce = &bytes[nonce_start..nonce_start + XCHACHA_NONCE_LEN];
    let ct = &bytes[header_len..];

    let key = derive_db_key_argon2id(trimmed.as_bytes(), salt, Argon2Params::MOBILE)
        .map_err(|_| PqcError::KeyDerivation)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| PqcError::AeadFailed)?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: PROTECTED_MSG_AAD,
            },
        )
        .map_err(|_| PqcError::AeadFailed)?;
    Ok(Zeroizing::new(pt))
}

fn push_wrapped_b64(out: &mut String, encoded: &str) {
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
}

fn decode_armored_block(
    armored: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Vec<u8>, PqcError> {
    let start = armored
        .find(begin_marker)
        .ok_or_else(|| PqcError::InvalidFormat("missing armor begin marker".to_owned()))?;
    let after_begin = &armored[start + begin_marker.len()..];
    let end = after_begin
        .find(end_marker)
        .ok_or_else(|| PqcError::InvalidFormat("missing armor end marker".to_owned()))?;
    let raw_body = after_begin[..end].trim_start_matches([' ', '\t']);
    let body = raw_body
        .strip_prefix("\r\n")
        .or_else(|| raw_body.strip_prefix('\n'))
        .unwrap_or(raw_body);

    let mut b64 = String::with_capacity(body.len());
    let mut in_headers = true;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if line.contains(':') {
                continue;
            }
            in_headers = false;
        }
        if !line.is_empty() {
            b64.push_str(line);
        }
    }

    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| PqcError::InvalidFormat("invalid armored base64 payload".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_keypair_secret_roundtrip_and_armor() {
        let kp = HybridKemKeypair::generate().expect("keygen");
        let serialized = kp.to_secret_bytes();
        let restored = HybridKemKeypair::from_secret_bytes(&serialized).expect("restore");
        assert_eq!(restored.public_key(), kp.public_key());

        let ct = hybrid_seal(kp.public_key(), b"Quantum-safe body", b"aad:1").expect("seal");
        let armored = armor_hybrid_ciphertext(&ct, Some("alice@example.org"));
        assert!(armored.contains(PQC_ARMOR_BEGIN));
        assert!(!armored.contains("Quantum-safe body"));
        let decoded = unarmor_hybrid_ciphertext(&armored).expect("unarmor");
        let pt = hybrid_open(restored.secret_key(), &decoded, b"aad:1").expect("open");
        assert_eq!(pt.as_slice(), b"Quantum-safe body");
    }

    #[test]
    fn passphrase_protected_message_seals_and_rejects_wrong_passphrase() {
        let pass = generate_message_passphrase();
        assert_eq!(pass.len(), 19);
        let secret_msg = b"Confidential quarterly settlement figures";
        let armored = seal_passphrase_message(secret_msg, &pass).expect("seal");
        assert!(armored.contains(PROTECTED_ARMOR_BEGIN));
        assert!(!armored.contains("Confidential"));

        let opened = open_passphrase_message(&armored, &pass).expect("open");
        assert_eq!(opened.as_slice(), secret_msg);
        assert!(open_passphrase_message(&armored, "WRONG-PASS-1234-5678").is_err());
    }
}
