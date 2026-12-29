//! Partner-gated TutaCrypt Entity REST pack adapter (`Argon2id + AES-256 + X25519 + ML-KEM-1024`).
//!
//! Security and compliance invariant:
//! - Disabled by default (`TutaTransportConfig::default().authorization == None`).
//! - Every transport/entity operation returns [`TutaError::PartnerAuthorizationRequired`] unless
//!   an explicit vendor-authorized [`TutaPartnerAuthorization`] is supplied.
//! - Implements the real `Argon2id` passphrase KDF and hybrid `X25519 + ML-KEM-1024` +
//!   `AES-256-CTR + HMAC-SHA256` (Encrypt-then-MAC) cryptographic frame model used once partner
//!   authorization is active.

use std::fmt;
use std::io;

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use fips203::ml_kem_1024::{
    self, CT_LEN as MLKEM1024_CT_LEN, DK_LEN as MLKEM1024_DK_LEN, EK_LEN as MLKEM1024_EK_LEN,
};
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::ipc::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_PARTNER_AUTH_REQUIRED, IpcError,
    IpcRequest, IpcRpcError, serve_framed_loop,
};

type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type Key32 = Zeroizing<[u8; 32]>;

/// Wire version for [`TutaCryptFrame`].
pub const TUTACRYPT_FRAME_VERSION: u8 = 1;

const TUTA_COMBINER_INFO: &[u8] = b"ecclesiamail:tuta:tutacrypt-hybrid:v1";

/// Errors returned by the partner-gated TutaCrypt pack adapter.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TutaError {
    /// Transport is disabled until an explicit vendor partner authorization is provided.
    #[error("partner authorization required before enabling Tuta transport: {reason}")]
    PartnerAuthorizationRequired {
        /// Explanation of why activation was refused.
        reason: String,
    },
    /// Supplied partner authorization config failed validation.
    #[error("invalid Tuta partner authorization: {0}")]
    InvalidAuthorization(String),
    /// Cryptographic key derivation, encapsulation, encryption, or MAC verification failed.
    #[error("TutaCrypt cryptographic error: {0}")]
    Crypto(String),
    /// Frame encoding or header metadata was malformed.
    #[error("malformed TutaCrypt frame: {0}")]
    InvalidFrame(String),
}

/// High-level availability status reported to the UI and IPC callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TutaTransportStatus {
    /// Disabled by default until explicit vendor partner authorization is supplied.
    PartnerAuthorizationRequired {
        /// Human-readable reason.
        reason: String,
    },
    /// Active under an explicitly validated partner authorization session.
    Authorized {
        /// Authorized partner identifier.
        partner_id: String,
        /// Verified HTTPS Entity REST base endpoint.
        entity_api_base: String,
    },
}

/// Explicit vendor-authorized partner session configuration required to enable Tuta transport.
#[derive(Clone, Serialize, Deserialize)]
pub struct TutaPartnerAuthorization {
    /// Registered partner identifier issued by the mail provider.
    pub partner_id: String,
    /// Vendor-issued partner authorization credential (redacted in `Debug`).
    pub authorization_token: String,
    /// HTTPS base URL for Entity REST calls.
    pub entity_api_base: String,
    /// Explicit version tag of accepted vendor terms.
    pub accepted_terms_version: String,
}

impl fmt::Debug for TutaPartnerAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TutaPartnerAuthorization")
            .field("partner_id", &self.partner_id)
            .field("authorization_token", &"[REDACTED]")
            .field("entity_api_base", &self.entity_api_base)
            .field("accepted_terms_version", &self.accepted_terms_version)
            .finish()
    }
}

impl TutaPartnerAuthorization {
    /// Validates structural requirements for a vendor-authorized partner session.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::InvalidAuthorization`] if any field is empty or non-HTTPS.
    pub fn validate(&self) -> Result<(), TutaError> {
        if self.partner_id.trim().is_empty() {
            return Err(TutaError::InvalidAuthorization(
                "partner_id must not be empty".to_owned(),
            ));
        }
        if self.authorization_token.trim().is_empty() {
            return Err(TutaError::InvalidAuthorization(
                "authorization_token must not be empty".to_owned(),
            ));
        }
        if !self.entity_api_base.starts_with("https://")
            || self
                .entity_api_base
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#'))
        {
            return Err(TutaError::InvalidAuthorization(
                "entity_api_base must be a clean https:// base URL".to_owned(),
            ));
        }
        if self.accepted_terms_version.trim().is_empty() {
            return Err(TutaError::InvalidAuthorization(
                "accepted_terms_version must be specified".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Configuration for [`TutaAdapter`]. Defaults to disabled (`authorization: None`).
#[derive(Debug, Clone, Default)]
pub struct TutaTransportConfig {
    /// Optional explicit vendor partner authorization (`None` by default).
    pub authorization: Option<TutaPartnerAuthorization>,
}

impl TutaTransportConfig {
    /// Returns `true` only when a partner authorization object has been supplied.
    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.authorization.is_some()
    }
}

/// Public key for TutaCrypt hybrid `X25519 + ML-KEM-1024` frame encapsulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TutaCryptPublicKey {
    /// Classical X25519 public key (32 bytes).
    pub x25519_pk: [u8; 32],
    /// NIST FIPS 203 `ML-KEM-1024` encapsulation key (1568 bytes).
    pub ml_kem_1024_ek: Vec<u8>,
}

/// Zeroizing private keypair for TutaCrypt hybrid `X25519 + ML-KEM-1024` decryption.
#[derive(Clone)]
pub struct TutaCryptKeypair {
    x25519_sk: Zeroizing<[u8; 32]>,
    x25519_pk: [u8; 32],
    ml_kem_1024_dk: Zeroizing<Vec<u8>>,
    ml_kem_1024_ek: Vec<u8>,
}

impl fmt::Debug for TutaCryptKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TutaCryptKeypair([REDACTED])")
    }
}

impl TutaCryptKeypair {
    /// Generates a fresh hybrid `X25519 + ML-KEM-1024` keypair.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::Crypto`] if FIPS 203 key generation fails.
    pub fn generate() -> Result<Self, TutaError> {
        let mut x_raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(x_raw.as_mut());
        let x_sk = X25519StaticSecret::from(*x_raw);
        let x_pk = X25519PublicKey::from(&x_sk).to_bytes();

        let (ek, dk) =
            ml_kem_1024::KG::try_keygen().map_err(|err| TutaError::Crypto(format!("{err:?}")))?;
        Ok(Self {
            x25519_sk: x_raw,
            x25519_pk: x_pk,
            ml_kem_1024_dk: Zeroizing::new(dk.into_bytes().to_vec()),
            ml_kem_1024_ek: ek.into_bytes().to_vec(),
        })
    }

    /// Exports the public encapsulation key.
    #[must_use]
    pub fn public_key(&self) -> TutaCryptPublicKey {
        TutaCryptPublicKey {
            x25519_pk: self.x25519_pk,
            ml_kem_1024_ek: self.ml_kem_1024_ek.clone(),
        }
    }
}

/// Encrypted TutaCrypt hybrid frame (`X25519 + ML-KEM-1024 + AES-256-CTR + HMAC-SHA256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TutaCryptFrame {
    /// Protocol version byte ([`TUTACRYPT_FRAME_VERSION`]).
    pub version: u8,
    /// Ephemeral X25519 public key (32 bytes).
    pub ephemeral_x25519_pk: [u8; 32],
    /// FIPS 203 `ML-KEM-1024` ciphertext (1568 bytes).
    pub ml_kem_1024_ct: Vec<u8>,
    /// Random 128-bit AES-256-CTR initialization vector.
    pub iv: [u8; 16],
    /// AES-256-CTR encrypted payload bytes.
    pub ciphertext: Vec<u8>,
    /// Encrypt-then-MAC HMAC-SHA256 tag over `(version || eph_pk || ml_kem_ct || iv || aad || ct)`.
    pub mac_tag: [u8; 32],
}

/// Derives a 256-bit passphrase key using Argon2id v1.3 (`TutaCrypt` user-key stretching).
///
/// # Errors
///
/// Returns [`TutaError::Crypto`] if `salt` is shorter than 16 bytes or parameters are invalid.
pub fn tuta_derive_passphrase_key(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, TutaError> {
    if salt.len() < 16 {
        return Err(TutaError::Crypto(
            "Argon2id salt must be at least 16 bytes".to_owned(),
        ));
    }
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|err| TutaError::Crypto(err.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|err| TutaError::Crypto(err.to_string()))?;
    Ok(out)
}

/// Seals `plaintext` into a hybrid `X25519 + ML-KEM-1024 + AES-256-CTR + HMAC-SHA256` frame.
///
/// # Errors
///
/// Returns [`TutaError::Crypto`] if the recipient public key is invalid or encapsulation fails.
pub fn tuta_seal_frame(
    recipient_pk: &TutaCryptPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<TutaCryptFrame, TutaError> {
    let ek_arr: [u8; MLKEM1024_EK_LEN] = recipient_pk
        .ml_kem_1024_ek
        .as_slice()
        .try_into()
        .map_err(|_| TutaError::Crypto("invalid ml-kem-1024 ek length".to_owned()))?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|err| TutaError::Crypto(format!("{err:?}")))?;
    let (pq_ss, pq_ct) = ek
        .try_encaps()
        .map_err(|err| TutaError::Crypto(format!("{err:?}")))?;
    let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());
    let pq_ct_bytes = pq_ct.into_bytes().to_vec();

    let mut eph_raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_raw.as_mut());
    let eph_sk = X25519StaticSecret::from(*eph_raw);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let x_ss = Zeroizing::new(
        eph_sk
            .diffie_hellman(&X25519PublicKey::from(recipient_pk.x25519_pk))
            .to_bytes(),
    );
    if bool::from(x_ss.ct_eq(&[0u8; 32])) {
        return Err(TutaError::Crypto("low-order X25519 secret".to_owned()));
    }

    let (aes_key, mac_key) = derive_tuta_frame_keys(
        &pq_ss_bytes,
        &x_ss,
        &eph_pk,
        &recipient_pk.x25519_pk,
        &pq_ct_bytes,
    )?;

    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let mut ciphertext = plaintext.to_vec();
    let mut cipher = Aes256Ctr::new(aes_key.as_ref().into(), (&iv).into());
    cipher.apply_keystream(&mut ciphertext);

    let mac_tag = compute_frame_mac(
        &mac_key,
        TUTACRYPT_FRAME_VERSION,
        &eph_pk,
        &pq_ct_bytes,
        &iv,
        aad,
        &ciphertext,
    )?;

    Ok(TutaCryptFrame {
        version: TUTACRYPT_FRAME_VERSION,
        ephemeral_x25519_pk: eph_pk,
        ml_kem_1024_ct: pq_ct_bytes,
        iv,
        ciphertext,
        mac_tag,
    })
}

/// Authenticates and opens a [`TutaCryptFrame`] using `recipient` and expected `aad`.
///
/// # Errors
///
/// Returns [`TutaError`] if version, length, decapsulation, or constant-time HMAC verification fails.
pub fn tuta_open_frame(
    recipient: &TutaCryptKeypair,
    frame: &TutaCryptFrame,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TutaError> {
    if frame.version != TUTACRYPT_FRAME_VERSION {
        return Err(TutaError::InvalidFrame(format!(
            "unsupported TutaCrypt version {}",
            frame.version
        )));
    }
    let dk_arr: [u8; MLKEM1024_DK_LEN] = recipient
        .ml_kem_1024_dk
        .as_slice()
        .try_into()
        .map_err(|_| TutaError::Crypto("invalid ml-kem-1024 dk length".to_owned()))?;
    let ct_arr: [u8; MLKEM1024_CT_LEN] = frame
        .ml_kem_1024_ct
        .as_slice()
        .try_into()
        .map_err(|_| TutaError::InvalidFrame("invalid ml-kem-1024 ct length".to_owned()))?;

    let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|err| TutaError::Crypto(format!("{err:?}")))?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|err| TutaError::InvalidFrame(format!("{err:?}")))?;
    let pq_ss = dk
        .try_decaps(&ct)
        .map_err(|err| TutaError::Crypto(format!("{err:?}")))?;
    let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());

    let x_sk = X25519StaticSecret::from(*recipient.x25519_sk);
    let x_ss = Zeroizing::new(
        x_sk.diffie_hellman(&X25519PublicKey::from(frame.ephemeral_x25519_pk))
            .to_bytes(),
    );
    if bool::from(x_ss.ct_eq(&[0u8; 32])) {
        return Err(TutaError::Crypto("low-order X25519 secret".to_owned()));
    }

    let (aes_key, mac_key) = derive_tuta_frame_keys(
        &pq_ss_bytes,
        &x_ss,
        &frame.ephemeral_x25519_pk,
        &recipient.x25519_pk,
        &frame.ml_kem_1024_ct,
    )?;

    let expected_mac = compute_frame_mac(
        &mac_key,
        frame.version,
        &frame.ephemeral_x25519_pk,
        &frame.ml_kem_1024_ct,
        &frame.iv,
        aad,
        &frame.ciphertext,
    )?;
    if !bool::from(expected_mac.ct_eq(&frame.mac_tag)) {
        return Err(TutaError::Crypto(
            "TutaCrypt HMAC-SHA256 verification failed".to_owned(),
        ));
    }

    let mut plaintext = Zeroizing::new(frame.ciphertext.clone());
    let mut cipher = Aes256Ctr::new(aes_key.as_ref().into(), (&frame.iv).into());
    cipher.apply_keystream(plaintext.as_mut());
    Ok(plaintext)
}

fn derive_tuta_frame_keys(
    pq_ss: &[u8; 32],
    x_ss: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
    pq_ct: &[u8],
) -> Result<(Key32, Key32), TutaError> {
    let mut transcript = Sha256::new();
    transcript.update(b"ecclesiamail:tuta:transcript:v1\0");
    transcript.update(eph_pk);
    transcript.update(recipient_pk);
    transcript.update(pq_ct);
    let salt = transcript.finalize();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(pq_ss);
    ikm[32..].copy_from_slice(x_ss);

    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_ref());
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(TUTA_COMBINER_INFO, okm.as_mut())
        .map_err(|_| TutaError::Crypto("HKDF expansion failed".to_owned()))?;
    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..]);
    Ok((aes_key, mac_key))
}

fn compute_frame_mac(
    mac_key: &[u8; 32],
    version: u8,
    eph_pk: &[u8; 32],
    pq_ct: &[u8],
    iv: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], TutaError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|_| TutaError::Crypto("HMAC key init failed".to_owned()))?;
    let pq_ct_len = u32::try_from(pq_ct.len())
        .map_err(|_| TutaError::Crypto("PQ ciphertext length exceeds u32::MAX".to_owned()))?;
    let aad_len = u32::try_from(aad.len())
        .map_err(|_| TutaError::Crypto("AAD length exceeds u32::MAX".to_owned()))?;
    mac.update(&[version]);
    mac.update(eph_pk);
    mac.update(&pq_ct_len.to_be_bytes());
    mac.update(pq_ct);
    mac.update(iv);
    mac.update(&aad_len.to_be_bytes());
    mac.update(aad);
    mac.update(ciphertext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Constructed Entity REST request descriptor emitted only when partner authorization is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TutaEntityRequest {
    /// Full HTTPS URL for the Entity REST resource.
    pub url: String,
    /// Partner identifier sent in vendor-authorized headers.
    pub partner_id: String,
    /// Entity type identifier (for example `"tutanota/Mail"`).
    pub entity_type: String,
    /// Entity instance ID.
    pub entity_id: String,
}

/// Partner-gated TutaCrypt Entity REST pack adapter (disabled by default).
#[derive(Debug, Clone, Default)]
pub struct TutaAdapter {
    config: TutaTransportConfig,
}

impl TutaAdapter {
    /// Creates an adapter from `config` (defaults to disabled when `config.authorization` is `None`).
    #[must_use]
    pub fn new(config: TutaTransportConfig) -> Self {
        Self { config }
    }

    /// Reports whether partner authorization is present and structurally valid.
    #[must_use]
    pub fn status(&self) -> TutaTransportStatus {
        match &self.config.authorization {
            None => TutaTransportStatus::PartnerAuthorizationRequired {
                reason: "Tuta Entity REST transport is disabled by default until vendor partner authorization is configured".to_owned(),
            },
            Some(auth) => match auth.validate() {
                Ok(()) => TutaTransportStatus::Authorized {
                    partner_id: auth.partner_id.clone(),
                    entity_api_base: auth.entity_api_base.clone(),
                },
                Err(err) => TutaTransportStatus::PartnerAuthorizationRequired {
                    reason: err.to_string(),
                },
            },
        }
    }

    /// Ensures a valid vendor partner authorization is active before executing any transport call.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::PartnerAuthorizationRequired`] whenever authorization is absent, or
    /// [`TutaError::InvalidAuthorization`] if the supplied config is malformed.
    pub fn require_authorized(&self) -> Result<&TutaPartnerAuthorization, TutaError> {
        let Some(auth) = self.config.authorization.as_ref() else {
            return Err(TutaError::PartnerAuthorizationRequired {
                reason: "explicit vendor partner authorization is required under Tuta terms"
                    .to_owned(),
            });
        };
        auth.validate()?;
        Ok(auth)
    }

    /// Builds an authorized Entity REST fetch descriptor for `(entity_type, entity_id)`.
    ///
    /// Enforces strict allowlist validation on `entity_type` (1 or 2 `[A-Za-z0-9_-]+` segments such
    /// as `"Mail"` or `"tutanota/Mail"`) and `entity_id` (a single `[A-Za-z0-9_-]+` segment),
    /// rejecting `..`, extra `/`, `?`, `#`, `%`, whitespace, and control characters to prevent
    /// REST path/query injection.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::PartnerAuthorizationRequired`] unless explicitly authorized, or
    /// [`TutaError::InvalidFrame`] if `entity_type` or `entity_id` fails path validation.
    pub fn build_entity_request(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<TutaEntityRequest, TutaError> {
        let auth = self.require_authorized()?;
        validate_tuta_entity_type(entity_type)?;
        validate_tuta_entity_segment(entity_id, "entity_id")?;
        let base = auth.entity_api_base.trim_end_matches('/');
        Ok(TutaEntityRequest {
            url: format!("{base}/rest/{entity_type}/{entity_id}"),
            partner_id: auth.partner_id.clone(),
            entity_type: entity_type.to_owned(),
            entity_id: entity_id.to_owned(),
        })
    }

    /// Seals an entity payload under TutaCrypt hybrid crypto, gated on partner authorization.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::PartnerAuthorizationRequired`] when unauthorized, or crypto errors.
    pub fn seal_entity_payload(
        &self,
        recipient_pk: &TutaCryptPublicKey,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<TutaCryptFrame, TutaError> {
        let _ = self.require_authorized()?;
        tuta_seal_frame(recipient_pk, plaintext, aad)
    }

    /// Opens an entity payload under TutaCrypt hybrid crypto, gated on partner authorization.
    ///
    /// # Errors
    ///
    /// Returns [`TutaError::PartnerAuthorizationRequired`] when unauthorized, or crypto errors.
    pub fn open_entity_payload(
        &self,
        recipient: &TutaCryptKeypair,
        frame: &TutaCryptFrame,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TutaError> {
        let _ = self.require_authorized()?;
        tuta_open_frame(recipient, frame, aad)
    }
}

/// Validates a single Tuta REST path segment: non-empty, `<= 128` ASCII chars, strictly
/// `[A-Za-z0-9_-]` (rejecting `..`, `/`, `\`, `?`, `#`, `%`, whitespace, and control chars).
fn validate_tuta_entity_segment(segment: &str, field: &str) -> Result<(), TutaError> {
    if segment.is_empty()
        || segment.len() > 128
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TutaError::InvalidFrame(format!(
            "invalid {field}: only ASCII alphanumeric, '-', and '_' characters are permitted"
        )));
    }
    Ok(())
}

/// Validates a Tuta REST `entity_type`: either `<Type>` or `<app>/<Type>` where each segment
/// passes [`validate_tuta_entity_segment`] (at most one `/` separator, never leading/trailing).
fn validate_tuta_entity_type(entity_type: &str) -> Result<(), TutaError> {
    if entity_type.is_empty() || entity_type.len() > 128 {
        return Err(TutaError::InvalidFrame(
            "invalid entity_type length".to_owned(),
        ));
    }
    let mut parts = entity_type.split('/');
    let first = parts.next().unwrap_or_default();
    validate_tuta_entity_segment(first, "entity_type")?;
    if let Some(second) = parts.next() {
        validate_tuta_entity_segment(second, "entity_type")?;
        if parts.next().is_some() {
            return Err(TutaError::InvalidFrame(
                "invalid entity_type: too many '/' path segments".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Framed JSON-RPC 2.0 request handler for the standalone `tuta-transport` pack worker.
#[derive(Debug, Default)]
pub struct TutaIpcHandler {
    adapter: TutaAdapter,
}

impl TutaIpcHandler {
    /// Creates a Tuta IPC handler from `config` (disabled by default).
    #[must_use]
    pub fn new(config: TutaTransportConfig) -> Self {
        Self {
            adapter: TutaAdapter::new(config),
        }
    }

    /// Dispatches one JSON-RPC request (`"tuta.status"`, `"tuta.build_entity_request"`,
    /// `"tuta.seal_entity"`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcRpcError`] with [`ERR_PARTNER_AUTH_REQUIRED`] when partner authorization is
    /// missing.
    pub fn handle_request(&mut self, req: &IpcRequest) -> Result<Value, IpcRpcError> {
        match req.method.as_str() {
            "tuta.status" => serde_json::to_value(self.adapter.status())
                .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string())),
            "tuta.build_entity_request" => {
                let entity_type = req
                    .params
                    .get("entity_type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing entity_type"))?;
                let entity_id = req
                    .params
                    .get("entity_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing entity_id"))?;
                match self.adapter.build_entity_request(entity_type, entity_id) {
                    Ok(descriptor) => serde_json::to_value(&descriptor)
                        .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string())),
                    Err(TutaError::PartnerAuthorizationRequired { reason }) => {
                        Err(IpcRpcError::with_data(
                            ERR_PARTNER_AUTH_REQUIRED,
                            reason,
                            json!({ "status": "partner_authorization_required" }),
                        ))
                    }
                    Err(err) => Err(IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string())),
                }
            }
            "tuta.seal_entity" => {
                let pk_val =
                    req.params.get("recipient_pk").cloned().ok_or_else(|| {
                        IpcRpcError::new(ERR_INVALID_PARAMS, "missing recipient_pk")
                    })?;
                let recipient_pk: TutaCryptPublicKey = serde_json::from_value(pk_val)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                let pt_b64 = req
                    .params
                    .get("plaintext_b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing plaintext_b64"))?;
                let aad = req
                    .params
                    .get("aad")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let pt = BASE64
                    .decode(pt_b64)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                match self
                    .adapter
                    .seal_entity_payload(&recipient_pk, &pt, aad.as_bytes())
                {
                    Ok(frame) => serde_json::to_value(&frame)
                        .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string())),
                    Err(TutaError::PartnerAuthorizationRequired { reason }) => {
                        Err(IpcRpcError::with_data(
                            ERR_PARTNER_AUTH_REQUIRED,
                            reason,
                            json!({ "status": "partner_authorization_required" }),
                        ))
                    }
                    Err(err) => Err(IpcRpcError::new(ERR_INTERNAL, err.to_string())),
                }
            }
            other => Err(IpcRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown tuta pack method `{other}`"),
            )),
        }
    }
}

/// Runs the standalone partner-gated Tuta pack worker over stdin/stdout framed JSON-RPC pipes.
///
/// Starts disabled by default with `TutaTransportConfig::default()`.
///
/// # Errors
///
/// Returns [`IpcError`] on stream framing failure.
pub fn run_stdio_worker() -> Result<(), IpcError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut handler = TutaIpcHandler::new(TutaTransportConfig::default());
    serve_framed_loop(&mut reader, &mut writer, |req| handler.handle_request(req))
}
