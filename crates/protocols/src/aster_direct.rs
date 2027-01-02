//! In-process bridgeless **Aster Mail Direct** protocol adapter.
//!
//! Connects directly over HTTPS TLS 1.3 to Aster Mail (`https://app.astermail.org/api`) or a
//! self-hosted Aster / Stalwart server without requiring the external Aster Bridge desktop
//! daemon.
//!
//! Implements the AGPL-3.0 Aster Mail wire protocol (`https://github.com/Aster-Privacy/Aster-Bridge`):
//! - **Post-Quantum Device-Bound Pairing (`POST /core/v1/auth/device/code` & `GET /status`):**
//!   Generates a local `Ed25519` + NIST FIPS 203 `ML-KEM-768` + `X25519` device identity, obtains
//!   a live server pairing code for `https://app.astermail.org/link-device`, and unseals V1/V2
//!   hybrid `ML-KEM-768 + X25519 + XChaCha20-Poly1305` enrollment envelopes to recover the account's
//!   vault passphrase cleanly on-device.
//! - **Passwordless Device Login (`POST /core/v1/auth/device/challenge` & `/device/login`):**
//!   Authenticates with an `Ed25519` signature over `"aster-device-challenge-v1" || nonce`,
//!   refreshes tokens via `/core/v1/auth/refresh`, and decrypts the user's PBKDF2-HMAC-SHA256 +
//!   AES-256-GCM vault (`aster-vault-v1`) to unlock OpenPGP `identity_key`, `data_kek`, and
//!   P-256 + ML-KEM-768 inbound keys.
//! - **Full On-Device Mail Decryption & Send (`/bridge/v1/messages`, `/mail/v1/labels`,
//!   `/bridge/v1/send`):** Decrypts OpenPGP (pure-Rust rPGP), PBKDF2 (`0x01`), storage-key (`0x02`
//!   HKDF-SHA256 `"aster-envelope-v2"`), and hybrid inbound (`0x03..=0x07` P-256 + ML-KEM-768 +
//!   zlib) mail envelopes into clean RFC 5322 messages, while retaining JMAP fallback for custom
//!   Stalwart / JMAP servers.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use ecclesiamail_crypto::{
    OpenPgpPublicKeyHandle, OpenPgpSecretKeyHandle, decrypt_armored_message,
    unlock_secret_key_armored,
};
use ed25519_dalek::{Signer as _, SigningKey};
use fips203::ml_kem_768::{
    self, CT_LEN as MLKEM768_CT_LEN, DK_LEN as MLKEM768_DK_LEN, EK_LEN as MLKEM768_EK_LEN,
};
use fips203::traits::{Decaps as _, KeyGen as _, SerDes as _};
use flate2::read::ZlibDecoder;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use p256::ecdh::diffie_hellman as p256_diffie_hellman;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::jmap::{JmapAdapter, JmapConfig};
use crate::{
    BoxFuture, EmailAddress, EmailProvider, FlagMutation, FlagSet, IdleEvent, Mailbox, MailboxRole,
    MessageEnvelope, MessageFlag, OutboundMessage, ProtocolError, ProtocolResult,
    ProviderCapabilities, RawMessage, SendReceipt, SyncCursor, SyncDelta,
    percent_encode_path_segment,
};

/// Default Aster Mail cloud origin.
pub const DEFAULT_ASTER_API_BASE: &str = "https://app.astermail.org";

/// Official browser page where users approve a device-pairing code for Aster Mail.
pub const ASTER_LINK_DEVICE_URL: &str = "https://app.astermail.org/link-device";

/// Default localhost port for Aster Bridge JMAP.
pub const ASTER_BRIDGE_DEFAULT_JMAP_PORT: u16 = 1080;

/// Default localhost port for Aster Bridge IMAP (STARTTLS).
pub const ASTER_BRIDGE_DEFAULT_IMAP_PORT: u16 = 1143;

/// Default localhost port for Aster Bridge IMAP (Implicit TLS).
pub const ASTER_BRIDGE_DEFAULT_IMAPS_PORT: u16 = 1993;

/// Default localhost port for Aster Bridge SMTP (STARTTLS).
pub const ASTER_BRIDGE_DEFAULT_SMTP_PORT: u16 = 1025;

/// Default localhost port for Aster Bridge CalDAV & CardDAV.
pub const ASTER_BRIDGE_DEFAULT_DAV_PORT: u16 = 1081;

const DEVICE_CHALLENGE_LABEL: &[u8] = b"aster-device-challenge-v1";
const ENROLL_INFO_V1: &[u8] = b"astermail-device-enroll-v1";
const ENROLL_INFO_V2: &[u8] = b"astermail-device-enroll-v2";
const ENVELOPE_V2_MAGIC: &[u8; 4] = b"AEV2";
const VAULT_AAD: &[u8] = b"aster-vault-v1";
const STORAGE_KEY_ENVELOPE_INFO: &[u8] = b"aster-envelope-v2";
const PBKDF2_ITERATIONS_DEFAULT: u32 = 310_000;
const PBKDF2_ITERATIONS_STRONG: u32 = 600_000;
const MAX_INFLATED_BYTES: usize = 64 * 1024 * 1024;

const INBOUND_ECDH_MARKER: u8 = 0x03;
const INBOUND_PQ_HYBRID_MARKER: u8 = 0x04;
const INBOUND_ECDH_BOUND_MARKER: u8 = 0x05;
const INBOUND_PQ_HYBRID_BOUND_MARKER: u8 = 0x06;
const INBOUND_PQ_TRANSCRIPT_MARKER: u8 = 0x07;
const BOUND_AAD_LABEL: &[u8] = b"aster-inbound-v2";
const INFO_ECDH: &[u8] = b"aster-inbound-v1";
const INFO_PQ: &[u8] = b"aster-inbound-pq-v1";
const INFO_ECDH_BOUND: &[u8] = b"aster-inbound-v2";
const INFO_PQ_BOUND: &[u8] = b"aster-inbound-pq-v2";
const PQ_TRANSCRIPT_LABEL: &[u8] = b"aster-inbound-pq-v3";

/// Persistent post-quantum device identity (`Ed25519` + `ML-KEM-768` + `X25519`) sealed inside
/// `AccountConnectionProfile` for zero-bridge Aster Mail Direct authentication and vault unlock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterDeviceIdentity {
    /// Server-assigned device UUID once pairing has been confirmed.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Account user UUID returned on device login (used for bound inbound AAD and refresh).
    #[serde(default)]
    pub user_id: Option<String>,
    /// Base64url-encoded 32-byte Ed25519 signing seed.
    pub ed25519_sk_b64: String,
    /// Base64url-encoded 2400-byte FIPS 203 ML-KEM-768 decapsulation key.
    pub mlkem768_dk_b64: String,
    /// Base64url-encoded 1184-byte FIPS 203 ML-KEM-768 encapsulation key.
    pub mlkem768_ek_b64: String,
    /// Base64url-encoded 32-byte X25519 static secret.
    pub x25519_sk_b64: String,
    /// Base64url-encoded 32-byte X25519 public key.
    pub x25519_pk_b64: String,
    /// Recovered Aster account vault passphrase (Base64-encoded raw bytes, zeroized on drop).
    #[serde(default)]
    pub vault_passphrase_b64: Option<String>,
    /// Cached short-lived Aster API bearer access token.
    #[serde(default)]
    pub access_token: Option<String>,
    /// Cached Aster API refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
}

impl fmt::Debug for AsterDeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterDeviceIdentity")
            .field("device_id", &self.device_id)
            .field("user_id", &self.user_id)
            .field("paired", &self.is_paired())
            .field("has_vault_passphrase", &self.vault_passphrase_b64.is_some())
            .field("secrets", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Drop for AsterDeviceIdentity {
    fn drop(&mut self) {
        self.ed25519_sk_b64.zeroize();
        self.mlkem768_dk_b64.zeroize();
        self.x25519_sk_b64.zeroize();
        if let Some(ref mut v) = self.vault_passphrase_b64 {
            v.zeroize();
        }
        if let Some(ref mut v) = self.access_token {
            v.zeroize();
        }
        if let Some(ref mut v) = self.refresh_token {
            v.zeroize();
        }
    }
}

impl AsterDeviceIdentity {
    /// Generates a fresh post-quantum `Ed25519 + ML-KEM-768 + X25519` Aster device identity.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if FIPS 203 ML-KEM-768 key generation fails.
    pub fn generate() -> ProtocolResult<Self> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(ed_seed.as_mut());

        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|err| ProtocolError::Parse(format!("aster ml-kem-768 keygen: {err:?}")))?;
        let ek_bytes = ek.into_bytes();
        let dk_bytes = Zeroizing::new(dk.into_bytes());

        let mut x_seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(x_seed.as_mut());
        let x_secret = X25519StaticSecret::from(*x_seed);
        let x_pub = X25519PublicKey::from(&x_secret);

        Ok(Self {
            device_id: None,
            user_id: None,
            ed25519_sk_b64: URL_SAFE_NO_PAD.encode(ed_seed.as_slice()),
            mlkem768_dk_b64: URL_SAFE_NO_PAD.encode(dk_bytes.as_slice()),
            mlkem768_ek_b64: URL_SAFE_NO_PAD.encode(ek_bytes),
            x25519_sk_b64: URL_SAFE_NO_PAD.encode(x_seed.as_slice()),
            x25519_pk_b64: URL_SAFE_NO_PAD.encode(x_pub.as_bytes()),
            vault_passphrase_b64: None,
            access_token: None,
            refresh_token: None,
        })
    }

    /// Returns `true` when this device has completed pairing and holds both `device_id` and
    /// `vault_passphrase_b64`.
    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.device_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .vault_passphrase_b64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }

    /// Returns the Base64url-encoded `(ed25519_pk, mlkem_pk, x25519_pk)` tuple sent to
    /// `POST /core/v1/auth/device/code`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Parse`] if stored key bytes are malformed.
    pub fn pubkeys_b64url(&self) -> ProtocolResult<(String, String, String)> {
        let sk = self.ed25519_signing_key()?;
        let ed_pk_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
        Ok((
            ed_pk_b64,
            self.mlkem768_ek_b64.clone(),
            self.x25519_pk_b64.clone(),
        ))
    }

    fn ed25519_signing_key(&self) -> ProtocolResult<SigningKey> {
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(self.ed25519_sk_b64.as_bytes())
                .map_err(|err| ProtocolError::Parse(format!("aster ed25519 decode: {err}")))?,
        );
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::Parse("aster ed25519 key must be 32 bytes".to_owned()))?;
        Ok(SigningKey::from_bytes(&arr))
    }

    /// Signs a 32-byte Base64url challenge nonce from `POST /core/v1/auth/device/challenge`
    /// using `Ed25519("aster-device-challenge-v1" || nonce)`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Parse`] if `nonce_b64url` is invalid or not 32 bytes.
    pub fn sign_challenge(&self, nonce_b64url: &str) -> ProtocolResult<String> {
        let nonce = URL_SAFE_NO_PAD
            .decode(nonce_b64url.trim().as_bytes())
            .map_err(|err| ProtocolError::Parse(format!("aster challenge nonce decode: {err}")))?;
        if nonce.len() != 32 {
            return Err(ProtocolError::Parse(format!(
                "aster challenge nonce must be 32 bytes, got {}",
                nonce.len()
            )));
        }
        let mut msg = Vec::with_capacity(DEVICE_CHALLENGE_LABEL.len() + nonce.len());
        msg.extend_from_slice(DEVICE_CHALLENGE_LABEL);
        msg.extend_from_slice(&nonce);
        let sk = self.ed25519_signing_key()?;
        let sig = sk.sign(&msg);
        Ok(URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    /// Unseals a V1 or V2 (`AEV2`) hybrid `ML-KEM-768 + X25519 + XChaCha20-Poly1305` device
    /// enrollment `sealed_envelope` returned by `GET /core/v1/auth/device/code/status`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::Parse`] if decapsulation or AEAD authentication fails.
    pub fn unseal_vault_envelope(
        &self,
        envelope_b64url: &str,
    ) -> ProtocolResult<Zeroizing<Vec<u8>>> {
        let data = URL_SAFE_NO_PAD
            .decode(envelope_b64url.trim().as_bytes())
            .or_else(|_| STANDARD.decode(envelope_b64url.trim().as_bytes()))
            .map_err(|err| ProtocolError::Parse(format!("aster sealed_envelope decode: {err}")))?;

        let (body, versioned) = match data.strip_prefix(ENVELOPE_V2_MAGIC.as_slice()) {
            Some(rest) => (rest, true),
            None => (data.as_slice(), false),
        };
        let header_len = 32 + MLKEM768_CT_LEN + 24;
        if body.len() < header_len + 16 {
            return Err(ProtocolError::Parse(
                "aster sealed_envelope payload too short".to_owned(),
            ));
        }

        let eph_pk = &body[..32];
        let mlkem_ct = &body[32..32 + MLKEM768_CT_LEN];
        let nonce = &body[32 + MLKEM768_CT_LEN..header_len];
        let ciphertext = &body[header_len..];

        let ed_pk = self.ed25519_signing_key()?.verifying_key().to_bytes();
        let mlkem_pk = URL_SAFE_NO_PAD
            .decode(self.mlkem768_ek_b64.as_bytes())
            .map_err(|err| ProtocolError::Parse(format!("aster mlkem_ek decode: {err}")))?;
        let x_pk = URL_SAFE_NO_PAD
            .decode(self.x25519_pk_b64.as_bytes())
            .map_err(|err| ProtocolError::Parse(format!("aster x25519_pk decode: {err}")))?;

        let transcript = if versioned {
            let mut h = Sha256::new();
            h.update(ENROLL_INFO_V2);
            h.update(ENVELOPE_V2_MAGIC);
            h.update(ed_pk);
            h.update(&mlkem_pk);
            h.update(&x_pk);
            h.update(eph_pk);
            h.update(mlkem_ct);
            let hash: [u8; 32] = h.finalize().into();
            Some(hash)
        } else {
            None
        };

        let dk_raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(self.mlkem768_dk_b64.as_bytes())
                .map_err(|err| ProtocolError::Parse(format!("aster mlkem_dk decode: {err}")))?,
        );
        let dk_arr: [u8; MLKEM768_DK_LEN] = dk_raw
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::Parse("aster mlkem768 dk wrong length".to_owned()))?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|err| ProtocolError::Parse(format!("aster mlkem768 dk parse: {err:?}")))?;
        let ct_arr: [u8; MLKEM768_CT_LEN] = mlkem_ct
            .try_into()
            .map_err(|_| ProtocolError::Parse("aster mlkem768 ct wrong length".to_owned()))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|err| ProtocolError::Parse(format!("aster mlkem768 ct parse: {err:?}")))?;
        let ss_pq = dk
            .try_decaps(&ct)
            .map_err(|err| ProtocolError::Parse(format!("aster mlkem768 decaps: {err:?}")))?;
        let ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());

        let x_sk_raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(self.x25519_sk_b64.as_bytes())
                .map_err(|err| ProtocolError::Parse(format!("aster x25519_sk decode: {err}")))?,
        );
        let x_sk_arr: [u8; 32] = x_sk_raw
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::Parse("aster x25519_sk wrong length".to_owned()))?;
        let x_sk = X25519StaticSecret::from(x_sk_arr);
        let eph_arr: [u8; 32] = eph_pk
            .try_into()
            .map_err(|_| ProtocolError::Parse("aster eph_pk wrong length".to_owned()))?;
        let ss_cl = x_sk.diffie_hellman(&X25519PublicKey::from(eph_arr));

        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(ss_pq_bytes.as_slice());
        ikm[32..].copy_from_slice(ss_cl.as_bytes());

        let mut info = Vec::with_capacity(ENROLL_INFO_V2.len() + 32);
        match transcript {
            Some(ref hash) => {
                info.extend_from_slice(ENROLL_INFO_V2);
                info.extend_from_slice(hash);
            }
            None => info.extend_from_slice(ENROLL_INFO_V1),
        }
        let mut aead_key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(nonce), ikm.as_slice())
            .expand(&info, aead_key.as_mut_slice())
            .map_err(|_| ProtocolError::Parse("aster envelope hkdf expand failed".to_owned()))?;

        let cipher = XChaCha20Poly1305::new_from_slice(aead_key.as_slice())
            .map_err(|err| ProtocolError::Parse(format!("aster envelope cipher: {err}")))?;
        let xnonce = XNonce::from_slice(nonce);
        let plaintext = match transcript {
            Some(ref hash) => {
                let mut aad = Vec::with_capacity(ENVELOPE_V2_MAGIC.len() + hash.len());
                aad.extend_from_slice(ENVELOPE_V2_MAGIC);
                aad.extend_from_slice(hash);
                cipher.decrypt(
                    xnonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
            }
            None => cipher.decrypt(xnonce, ciphertext),
        }
        .map_err(|_| {
            ProtocolError::AuthenticationFailed(
                "Aster Mail device enrollment envelope decryption failed".to_owned(),
            )
        })?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Returns the decoded vault passphrase bytes if paired.
    #[must_use]
    pub fn vault_passphrase_bytes(&self) -> Option<Zeroizing<Vec<u8>>> {
        let b64 = self.vault_passphrase_b64.as_deref()?.trim();
        if b64.is_empty() {
            return None;
        }
        STANDARD
            .decode(b64.as_bytes())
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64.as_bytes()))
            .ok()
            .map(Zeroizing::new)
    }
}

/// Result of polling `GET /core/v1/auth/device/code/status`.
#[derive(Clone, PartialEq, Eq)]
pub enum AsterPairingPollStatus {
    /// Waiting for the user to enter and approve the pairing code on `app.astermail.org`.
    Pending,
    /// Approved, awaiting server activation window.
    ActivationPending {
        /// Optional ISO-8601 activation timestamp reported by Aster Guard.
        activates_at: Option<String>,
    },
    /// Pairing code expired before confirmation.
    Expired,
    /// Device pairing confirmed and vault passphrase unsealed locally.
    Confirmed {
        /// Server-assigned device UUID.
        device_id: String,
        /// Unsealed vault passphrase (Base64-encoded for storage in [`AsterDeviceIdentity`]).
        vault_passphrase_b64: String,
    },
}

impl fmt::Debug for AsterPairingPollStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::ActivationPending { activates_at } => f
                .debug_struct("ActivationPending")
                .field("activates_at", activates_at)
                .finish(),
            Self::Expired => f.write_str("Expired"),
            Self::Confirmed { device_id, .. } => f
                .debug_struct("Confirmed")
                .field("device_id", device_id)
                .field("vault_passphrase_b64", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for direct bridgeless connections to Aster Mail.
#[derive(Clone)]
pub struct AsterDirectConfig {
    /// Base HTTPS URL (defaults to [`DEFAULT_ASTER_API_BASE`], or a custom Aster/Stalwart host).
    pub api_base_url: String,
    /// Optional explicit JMAP session URL (defaults to `<api_base_url>/.well-known/jmap`).
    pub jmap_session_url: Option<String>,
    /// Account email address.
    pub email: String,
    /// Optional bearer access token, device session token, or JMAP app password (zeroized on drop).
    pub token: Zeroizing<String>,
    /// Optional paired post-quantum device identity for direct Aster Mail Cloud access.
    pub device_identity: Option<AsterDeviceIdentity>,
}

impl fmt::Debug for AsterDirectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterDirectConfig")
            .field("api_base_url", &self.api_base_url)
            .field("jmap_session_url", &self.jmap_session_url)
            .field("email", &self.email)
            .field("has_device_identity", &self.device_identity.is_some())
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl AsterDirectConfig {
    /// Validates and builds an [`AsterDirectConfig`] using a bearer token or JMAP password.
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`] if the URL is not HTTPS (unless loopback) or if
    /// the credential token is empty.
    pub fn new(
        email: impl Into<String>,
        token: impl Into<String>,
        api_base_url: Option<&str>,
        jmap_session_url: Option<String>,
    ) -> ProtocolResult<Self> {
        let base = validate_aster_base_url(api_base_url)?;
        let secret = token.into();
        if secret.trim().is_empty() {
            return Err(ProtocolError::AuthenticationFailed(
                "Missing Aster Mail device pairing or access token".to_owned(),
            ));
        }
        Ok(Self {
            api_base_url: base,
            jmap_session_url: jmap_session_url
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            email: email.into().trim().to_ascii_lowercase(),
            token: Zeroizing::new(secret.trim().to_owned()),
            device_identity: None,
        })
    }

    /// Validates and builds an [`AsterDirectConfig`] backed by a post-quantum
    /// [`AsterDeviceIdentity`] (supports both unpaired pairing initiation and paired direct sync).
    ///
    /// # Errors
    /// Returns [`ProtocolError::InvalidInput`] if the base URL is not HTTPS (unless loopback).
    pub fn new_with_device(
        email: impl Into<String>,
        device_identity: AsterDeviceIdentity,
        api_base_url: Option<&str>,
    ) -> ProtocolResult<Self> {
        let base = validate_aster_base_url(api_base_url)?;
        let tok = device_identity.access_token.clone().unwrap_or_default();
        Ok(Self {
            api_base_url: base,
            jmap_session_url: None,
            email: email.into().trim().to_ascii_lowercase(),
            token: Zeroizing::new(tok),
            device_identity: Some(device_identity),
        })
    }

    /// Resolves the Aster Cloud API root (`https://app.astermail.org/api` when pointing at the
    /// default origin or an origin without `/api`).
    #[must_use]
    pub fn effective_aster_api_root(&self) -> String {
        let trimmed = self.api_base_url.trim_end_matches('/');
        if trimmed.ends_with("/api") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/api")
        }
    }

    /// Resolves the effective JMAP session URL (`<base>/.well-known/jmap` by default).
    #[must_use]
    pub fn effective_jmap_session_url(&self) -> String {
        self.jmap_session_url
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/jmap", self.api_base_url))
    }
}

fn validate_aster_base_url(api_base_url: Option<&str>) -> ProtocolResult<String> {
    let base = api_base_url
        .unwrap_or(DEFAULT_ASTER_API_BASE)
        .trim()
        .trim_end_matches('/')
        .to_owned();
    let parsed = url::Url::parse(&base)
        .map_err(|err| ProtocolError::InvalidInput(format!("invalid Aster API URL: {err}")))?;
    let host = parsed.host_str().unwrap_or_default();
    if parsed.scheme() != "https" && !crate::discovery::is_loopback_host(host) {
        return Err(ProtocolError::InvalidInput(
            "Aster Mail Direct requires HTTPS for remote endpoints".to_owned(),
        ));
    }
    Ok(base)
}

/// Device-pairing handoff metadata for approving EcclesiaMail on `app.astermail.org/link-device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterDevicePairingInfo {
    /// Human-readable pairing code displayed to the user.
    pub pairing_code: String,
    /// Official browser approval URL.
    pub verification_url: String,
    /// Pairing code validity window in seconds (if returned by the server).
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
}

/// Generates a crisp 8-character uppercase pairing code (`XXXX-XXXX`) and official verification
/// link for device pairing on [`ASTER_LINK_DEVICE_URL`].
#[must_use]
pub fn build_aster_device_pairing(code_override: Option<&str>) -> AsterDevicePairingInfo {
    let code = if let Some(existing) = code_override.map(str::trim).filter(|s| !s.is_empty()) {
        existing.to_owned()
    } else {
        const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut bytes = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        let chars: Vec<char> = bytes
            .iter()
            .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char)
            .collect();
        format!(
            "{}{}{}{}-{}{}{}{}",
            chars[0], chars[1], chars[2], chars[3], chars[4], chars[5], chars[6], chars[7]
        )
    };
    AsterDevicePairingInfo {
        pairing_code: code,
        verification_url: ASTER_LINK_DEVICE_URL.to_owned(),
        expires_in_secs: Some(300),
    }
}

/// One unlocked inbound P-256 + optional ML-KEM-768 key candidate parsed from Aster's vault.
#[derive(Clone)]
struct AsterInboundKey {
    ecdh_secret_d: Zeroizing<Vec<u8>>,
    pq_decap_key: Option<Zeroizing<Vec<u8>>>,
    owner: Option<[u8; 16]>,
}

/// Decrypted Aster Mail vault key material held purely in memory for the lifetime of a sync/send pass.
#[derive(Clone)]
struct AsterUnlockedVault {
    vault_passphrase: Zeroizing<Vec<u8>>,
    openpgp_keys: Vec<OpenPgpSecretKeyHandle>,
    openpgp_pubkeys: Vec<OpenPgpPublicKeyHandle>,
    storage_keys: Vec<Zeroizing<[u8; 32]>>,
    inbound_keys: Vec<AsterInboundKey>,
}

impl fmt::Debug for AsterUnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterUnlockedVault")
            .field("openpgp_keys", &self.openpgp_keys.len())
            .field("storage_keys", &self.storage_keys.len())
            .field("inbound_keys", &self.inbound_keys.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct AsterRuntimeSession {
    email: String,
    access_token: Zeroizing<String>,
    vault: AsterUnlockedVault,
}

/// Pure-Rust RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key (matching Aster's 310k / 600k KDF).
fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    type HmacSha256 = Hmac<Sha256>;
    let mut u = [0u8; 32];
    let mut out = Zeroizing::new([0u8; 32]);
    let Ok(mut mac) = <HmacSha256 as hmac::Mac>::new_from_slice(password) else {
        return out;
    };
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    u.copy_from_slice(&mac.finalize().into_bytes());
    out.copy_from_slice(&u);

    for _ in 1..iterations.max(1) {
        let Ok(mut iter_mac) = <HmacSha256 as hmac::Mac>::new_from_slice(password) else {
            break;
        };
        iter_mac.update(&u);
        let next = iter_mac.finalize().into_bytes();
        u.copy_from_slice(&next);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// Decrypts an Aster Mail encrypted vault payload (`encrypted_vault`, `vault_nonce`,
/// `vault_kdf_iterations`) using PBKDF2-HMAC-SHA256 + AES-256-GCM (`aster-vault-v1` AAD with
/// legacy empty-AAD fallback) and returns the parsed JSON object.
///
/// # Errors
/// Returns [`ProtocolError::AuthenticationFailed`] if decryption or JSON parsing fails.
pub fn decrypt_aster_vault_json(
    encrypted_vault_b64: &str,
    vault_nonce_b64: &str,
    vault_kdf_iterations: Option<u32>,
    passphrase: &[u8],
) -> ProtocolResult<Value> {
    let iterations = match vault_kdf_iterations {
        None | Some(PBKDF2_ITERATIONS_DEFAULT) => PBKDF2_ITERATIONS_DEFAULT,
        Some(PBKDF2_ITERATIONS_STRONG) => PBKDF2_ITERATIONS_STRONG,
        Some(other) if (10_000..=2_000_000).contains(&other) => other,
        Some(other) => {
            return Err(ProtocolError::Parse(format!(
                "unsupported Aster vault KDF iterations: {other}"
            )));
        }
    };

    let combined = STANDARD
        .decode(encrypted_vault_b64.trim().as_bytes())
        .map_err(|err| ProtocolError::Parse(format!("aster vault base64: {err}")))?;
    let nonce_bytes = STANDARD
        .decode(vault_nonce_b64.trim().as_bytes())
        .map_err(|err| ProtocolError::Parse(format!("aster vault nonce base64: {err}")))?;
    if combined.len() < 16 + 16 || nonce_bytes.len() != 12 {
        return Err(ProtocolError::Parse(
            "aster vault ciphertext or nonce invalid length".to_owned(),
        ));
    }

    let salt = &combined[..16];
    let ciphertext = &combined[16..];
    let key = pbkdf2_hmac_sha256_32(passphrase, salt, iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|err| ProtocolError::Parse(format!("aster vault cipher: {err}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: VAULT_AAD,
            },
        )
        .or_else(|_| cipher.decrypt(nonce, ciphertext))
        .map_err(|_| {
            ProtocolError::AuthenticationFailed(
                "Aster Mail vault decryption failed with the paired device passphrase".to_owned(),
            )
        })?;
    let plaintext = Zeroizing::new(plaintext);
    serde_json::from_slice::<Value>(plaintext.as_slice())
        .map_err(|err| ProtocolError::Parse(format!("aster vault json: {err}")))
}

fn jwk_d_bytes(jwk_str: &str) -> Option<Zeroizing<Vec<u8>>> {
    let val: Value = serde_json::from_str(jwk_str).ok()?;
    let d_b64 = val["d"].as_str()?;
    let raw = URL_SAFE_NO_PAD
        .decode(d_b64.trim().as_bytes())
        .or_else(|_| STANDARD.decode(d_b64.trim().as_bytes()))
        .ok()?;
    (!raw.is_empty()).then_some(Zeroizing::new(raw))
}

fn decode_pq_decap_key(
    expanded_b64: Option<&str>,
    seed_b64: Option<&str>,
) -> Option<Zeroizing<Vec<u8>>> {
    if let Some(exp) = expanded_b64
        && let Ok(bytes) = STANDARD.decode(exp.trim().as_bytes())
        && bytes.len() == MLKEM768_DK_LEN
    {
        return Some(Zeroizing::new(bytes));
    }
    let seed = Zeroizing::new(STANDARD.decode(seed_b64?.trim().as_bytes()).ok()?);
    if seed.len() != 64 {
        return None;
    }
    let d: [u8; 32] = seed[..32].try_into().ok()?;
    let z: [u8; 32] = seed[32..64].try_into().ok()?;
    let (_ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    Some(Zeroizing::new(dk.into_bytes().to_vec()))
}

fn build_unlocked_vault(
    vault_json: &Value,
    passphrase: &[u8],
    owner_uuid: Option<&str>,
) -> AsterUnlockedVault {
    let mut openpgp_keys = Vec::new();
    let mut openpgp_pubkeys = Vec::new();
    let mut push_pgp = |armor: &str| {
        if let Ok(sec) = unlock_secret_key_armored(armor, passphrase)
            .or_else(|_| unlock_secret_key_armored(armor, &[]))
        {
            openpgp_pubkeys.push(sec.to_public_handle());
            openpgp_keys.push(sec);
        }
    };
    if let Some(ik) = vault_json["identity_key"].as_str() {
        push_pgp(ik);
    }
    if let Some(prev) = vault_json["previous_keys"].as_array() {
        for item in prev {
            if let Some(armor) = item.as_str() {
                push_pgp(armor);
            }
        }
    }

    let mut storage_keys = Vec::new();
    let mut push_kek = |b64: &str| {
        if let Ok(raw) = STANDARD.decode(b64.trim().as_bytes())
            && raw.len() == 32
        {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&raw);
            storage_keys.push(arr);
        }
    };
    if let Some(kek) = vault_json["data_kek"].as_str() {
        push_kek(kek);
    }
    if let Some(legacy) = vault_json["legacy_keks"].as_array() {
        for item in legacy {
            if let Some(k) = item["k"].as_str() {
                push_kek(k);
            }
        }
    }

    let owner_bytes: Option<[u8; 16]> = owner_uuid
        .and_then(|s| uuid::Uuid::parse_str(s.trim()).ok())
        .map(|u| *u.as_bytes());
    let mut inbound_keys = Vec::new();
    let mut push_inbound = |jwk: Option<&str>, exp: Option<&str>, seed: Option<&str>| {
        if let Some(d) = jwk.and_then(jwk_d_bytes) {
            inbound_keys.push(AsterInboundKey {
                ecdh_secret_d: d,
                pq_decap_key: decode_pq_decap_key(exp, seed),
                owner: owner_bytes,
            });
        }
    };
    push_inbound(
        vault_json["ratchet_identity_key"].as_str(),
        vault_json["ratchet_pq_identity_key"].as_str(),
        vault_json["ratchet_pq_identity_seed"].as_str(),
    );
    if let Some(prev_r) = vault_json["ratchet_previous_keys"].as_array() {
        for item in prev_r {
            push_inbound(
                item["ratchet_identity_key"].as_str(),
                item["ratchet_pq_identity_key"].as_str(),
                item["ratchet_pq_identity_seed"].as_str(),
            );
        }
    }

    AsterUnlockedVault {
        vault_passphrase: Zeroizing::new(passphrase.to_vec()),
        openpgp_keys,
        openpgp_pubkeys,
        storage_keys,
        inbound_keys,
    }
}

fn decrypt_storage_key_envelope(
    encrypted_data_b64: &str,
    storage_keys: &[Zeroizing<[u8; 32]>],
) -> ProtocolResult<String> {
    let data = STANDARD
        .decode(encrypted_data_b64.trim().as_bytes())
        .map_err(|err| ProtocolError::Parse(format!("aster storage envelope b64: {err}")))?;
    if data.len() < 16 + 12 + 16 {
        return Err(ProtocolError::Parse(
            "aster storage envelope too short".to_owned(),
        ));
    }
    let salt = &data[..16];
    let iv = &data[16..28];
    let ct = &data[28..];
    for kek in storage_keys {
        let hk = Hkdf::<Sha256>::new(Some(salt), kek.as_slice());
        let mut okm = Zeroizing::new([0u8; 32]);
        if hk
            .expand(STORAGE_KEY_ENVELOPE_INFO, okm.as_mut_slice())
            .is_err()
        {
            continue;
        }
        let Ok(cipher) = Aes256Gcm::new_from_slice(okm.as_slice()) else {
            continue;
        };
        if let Ok(plain) = cipher.decrypt(Nonce::from_slice(iv), ct)
            && let Ok(s) = String::from_utf8(plain)
        {
            return Ok(s);
        }
    }
    Err(ProtocolError::AuthenticationFailed(
        "Aster storage-key envelope decryption failed".to_owned(),
    ))
}

fn decrypt_pbkdf2_envelope(encrypted_data_b64: &str, passphrase: &[u8]) -> ProtocolResult<String> {
    let data = STANDARD
        .decode(encrypted_data_b64.trim().as_bytes())
        .map_err(|err| ProtocolError::Parse(format!("aster pbkdf2 envelope b64: {err}")))?;
    if data.len() < 16 + 12 + 16 {
        return Err(ProtocolError::Parse(
            "aster pbkdf2 envelope too short".to_owned(),
        ));
    }
    let salt = &data[..16];
    let iv = &data[16..28];
    let ct = &data[28..];
    let key = pbkdf2_hmac_sha256_32(passphrase, salt, PBKDF2_ITERATIONS_DEFAULT);
    let cipher = Aes256Gcm::new_from_slice(key.as_slice())
        .map_err(|err| ProtocolError::Parse(format!("aster pbkdf2 cipher: {err}")))?;
    let plain = cipher.decrypt(Nonce::from_slice(iv), ct).map_err(|_| {
        ProtocolError::AuthenticationFailed("Aster PBKDF2 envelope decryption failed".to_owned())
    })?;
    String::from_utf8(plain)
        .map_err(|err| ProtocolError::Parse(format!("aster pbkdf2 utf8: {err}")))
}

fn decrypt_inbound_envelope(
    data: &[u8],
    nonce_bytes: &[u8],
    inbound_keys: &[AsterInboundKey],
) -> ProtocolResult<String> {
    if nonce_bytes.len() != 12 || data.len() < 1 + 65 + 16 {
        return Err(ProtocolError::Parse(
            "aster inbound envelope invalid length".to_owned(),
        ));
    }
    let marker = data[0];
    let is_pq = matches!(
        marker,
        INBOUND_PQ_HYBRID_MARKER | INBOUND_PQ_HYBRID_BOUND_MARKER | INBOUND_PQ_TRANSCRIPT_MARKER
    );
    let is_bound = matches!(
        marker,
        INBOUND_ECDH_BOUND_MARKER | INBOUND_PQ_HYBRID_BOUND_MARKER | INBOUND_PQ_TRANSCRIPT_MARKER
    );
    let eph_point = &data[1..66];
    let peer_pub = P256PublicKey::from_sec1_bytes(eph_point)
        .map_err(|err| ProtocolError::Parse(format!("aster inbound eph point: {err}")))?;

    let (mlkem_ct_slice, header_end) = if is_pq {
        if data.len() < 1 + 65 + MLKEM768_CT_LEN + 16 {
            return Err(ProtocolError::Parse(
                "aster pq inbound envelope too short".to_owned(),
            ));
        }
        (Some(&data[66..66 + MLKEM768_CT_LEN]), 66 + MLKEM768_CT_LEN)
    } else {
        (None, 66)
    };
    let header_bytes = &data[1..header_end];
    let ciphertext = &data[header_end..];

    for cand in inbound_keys {
        let Ok(sk) = P256SecretKey::from_slice(cand.ecdh_secret_d.as_slice()) else {
            continue;
        };
        let ss_ecdh = p256_diffie_hellman(sk.to_nonzero_scalar(), peer_pub.as_affine());

        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(ss_ecdh.raw_secret_bytes().as_slice());

        if let Some(ct_bytes) = mlkem_ct_slice {
            let Some(ref dk_raw) = cand.pq_decap_key else {
                continue;
            };
            let Ok(dk_arr) = <[u8; MLKEM768_DK_LEN]>::try_from(dk_raw.as_slice()) else {
                continue;
            };
            let Ok(dk) = ml_kem_768::DecapsKey::try_from_bytes(dk_arr) else {
                continue;
            };
            let Ok(ct_arr) = <[u8; MLKEM768_CT_LEN]>::try_from(ct_bytes) else {
                continue;
            };
            let Ok(ct) = ml_kem_768::CipherText::try_from_bytes(ct_arr) else {
                continue;
            };
            let Ok(ss_pq) = dk.try_decaps(&ct) else {
                continue;
            };
            let ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());
            ikm.extend_from_slice(ss_pq_bytes.as_slice());
        }

        let aes_key = if marker == INBOUND_PQ_TRANSCRIPT_MARKER {
            let Some(ref dk_raw) = cand.pq_decap_key else {
                continue;
            };
            let Some(ek_slice) = dk_raw.get(1152..1152 + MLKEM768_EK_LEN) else {
                continue;
            };
            let mut th = Sha256::new();
            th.update(PQ_TRANSCRIPT_LABEL);
            th.update(eph_point);
            if let Some(ct_bytes) = mlkem_ct_slice {
                th.update(ct_bytes);
            }
            th.update(ek_slice);
            let transcript = th.finalize();
            let mut info = Vec::with_capacity(PQ_TRANSCRIPT_LABEL.len() + 32);
            info.extend_from_slice(PQ_TRANSCRIPT_LABEL);
            info.extend_from_slice(&transcript);
            let mut key = Zeroizing::new([0u8; 32]);
            if Hkdf::<Sha256>::new(None, ikm.as_slice())
                .expand(&info, key.as_mut_slice())
                .is_err()
            {
                continue;
            }
            key
        } else {
            let info = match marker {
                INBOUND_ECDH_MARKER => INFO_ECDH,
                INBOUND_PQ_HYBRID_MARKER => INFO_PQ,
                INBOUND_ECDH_BOUND_MARKER => INFO_ECDH_BOUND,
                _ => INFO_PQ_BOUND,
            };
            let mut key = Zeroizing::new([0u8; 32]);
            if Hkdf::<Sha256>::new(None, ikm.as_slice())
                .expand(info, key.as_mut_slice())
                .is_err()
            {
                continue;
            }
            key
        };

        let Ok(cipher) = Aes256Gcm::new_from_slice(aes_key.as_slice()) else {
            continue;
        };
        let aad = if is_bound {
            let Some(owner) = cand.owner else {
                continue;
            };
            let mut buf = Vec::with_capacity(BOUND_AAD_LABEL.len() + 1 + 16 + header_bytes.len());
            buf.extend_from_slice(BOUND_AAD_LABEL);
            buf.push(marker);
            buf.extend_from_slice(&owner);
            buf.extend_from_slice(header_bytes);
            buf
        } else {
            Vec::new()
        };

        let Ok(compressed) = cipher.decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        ) else {
            continue;
        };

        // Inflate zlib-compressed JSON envelope with 64 MiB anti-zip-bomb guard.
        let mut decoder =
            ZlibDecoder::new(compressed.as_slice()).take((MAX_INFLATED_BYTES + 1) as u64);
        let mut inflated = Vec::new();
        if decoder.read_to_end(&mut inflated).is_ok()
            && inflated.len() <= MAX_INFLATED_BYTES
            && let Ok(text) = String::from_utf8(inflated)
        {
            return Ok(text);
        }
        // Fallback if uncompressed UTF-8 JSON was stored directly.
        if let Ok(text) = String::from_utf8(compressed) {
            return Ok(text);
        }
    }

    Err(ProtocolError::AuthenticationFailed(
        "Aster inbound envelope decryption failed".to_owned(),
    ))
}

fn decrypt_aster_envelope(
    encrypted_data: &str,
    nonce_b64: Option<&str>,
    vault: &AsterUnlockedVault,
) -> ProtocolResult<String> {
    let nonce_bytes = match nonce_b64.map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => STANDARD
            .decode(n.as_bytes())
            .map_err(|err| ProtocolError::Parse(format!("aster envelope nonce b64: {err}")))?,
        None => Vec::new(),
    };

    // 1. Empty nonce -> OpenPGP armored envelope decrypted via pure-Rust rPGP.
    if nonce_bytes.is_empty() {
        let dec =
            decrypt_armored_message(encrypted_data, &vault.openpgp_keys, &vault.openpgp_pubkeys)
                .map_err(|err| {
                    ProtocolError::Parse(format!("aster pgp envelope decrypt: {err}"))
                })?;
        return String::from_utf8(dec.plaintext)
            .map_err(|err| ProtocolError::Parse(format!("aster pgp envelope utf8: {err}")));
    }

    // 2. Nonce marker `0x01` -> PBKDF2-HMAC-SHA256 + AES-256-GCM envelope.
    if nonce_bytes.as_slice() == [0x01] {
        return decrypt_pbkdf2_envelope(encrypted_data, vault.vault_passphrase.as_slice());
    }

    // 3. Nonce marker `0x02` -> Storage-key (`data_kek`) HKDF-SHA256 + AES-256-GCM envelope.
    if nonce_bytes.as_slice() == [0x02] {
        return decrypt_storage_key_envelope(encrypted_data, &vault.storage_keys);
    }

    // 4. 12-byte nonce with inbound marker byte (`0x03..=0x07`) -> P-256 (+ ML-KEM-768) + zlib.
    if nonce_bytes.len() == 12
        && let Ok(raw_data) = STANDARD.decode(encrypted_data.trim().as_bytes())
        && raw_data.first().copied().is_some_and(|m| {
            matches!(
                m,
                INBOUND_ECDH_MARKER
                    | INBOUND_PQ_HYBRID_MARKER
                    | INBOUND_ECDH_BOUND_MARKER
                    | INBOUND_PQ_HYBRID_BOUND_MARKER
                    | INBOUND_PQ_TRANSCRIPT_MARKER
            )
        })
    {
        return decrypt_inbound_envelope(&raw_data, &nonce_bytes, &vault.inbound_keys);
    }

    // Fallback: try PBKDF2 envelope.
    decrypt_pbkdf2_envelope(encrypted_data, vault.vault_passphrase.as_slice())
}

fn aster_folder_role(token: &str) -> MailboxRole {
    match token.trim().to_ascii_lowercase().as_str() {
        "inbox" => MailboxRole::Inbox,
        "sent" => MailboxRole::Sent,
        "drafts" | "draft" => MailboxRole::Drafts,
        "archive" | "archived" => MailboxRole::Archive,
        "trash" | "deleted" => MailboxRole::Trash,
        "spam" | "junk" => MailboxRole::Spam,
        "starred" => MailboxRole::Flagged,
        "all" | "all_mail" => MailboxRole::AllMail,
        _ => MailboxRole::Custom,
    }
}

fn parse_aster_email_value(v: &Value) -> Option<EmailAddress> {
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(open) = trimmed.find('<')
            && let Some(close) = trimmed[open + 1..].find('>')
        {
            let name = trimmed[..open].trim().trim_matches('"');
            let addr = trimmed[open + 1..open + 1 + close].trim();
            return Some(EmailAddress::new(
                addr,
                (!name.is_empty()).then(|| name.to_owned()),
            ));
        }
        return Some(EmailAddress::new(trimmed, None));
    }
    if let Some(obj) = v.as_object() {
        let addr = obj
            .get("address")
            .or_else(|| obj.get("email"))
            .and_then(Value::as_str)?
            .trim();
        if addr.is_empty() {
            return None;
        }
        let name = obj
            .get("name")
            .or_else(|| obj.get("display_name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return Some(EmailAddress::new(addr, name));
    }
    None
}

fn parse_aster_addr_list(v: &Value) -> Vec<EmailAddress> {
    if let Some(arr) = v.as_array() {
        return arr.iter().filter_map(parse_aster_email_value).collect();
    }
    if let Some(s) = v.as_str() {
        return s
            .split(',')
            .filter_map(|part| parse_aster_email_value(&Value::String(part.trim().to_owned())))
            .collect();
    }
    parse_aster_email_value(v).into_iter().collect()
}

fn assemble_aster_rfc5322(item: &Value, envelope_json: &Value) -> Vec<u8> {
    let from = parse_aster_email_value(&envelope_json["from"])
        .or_else(|| parse_aster_email_value(&envelope_json["sender"]));
    let to = parse_aster_addr_list(&envelope_json["to"]);
    let cc = parse_aster_addr_list(&envelope_json["cc"]);
    let subject = envelope_json["subject"]
        .as_str()
        .unwrap_or("(No subject)")
        .replace(['\r', '\n'], " ");
    let date_hdr = envelope_json["date"]
        .as_str()
        .or_else(|| item["message_ts"].as_str())
        .or_else(|| item["created_at"].as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now)
        .to_rfc2822();
    let msg_id = envelope_json["message_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let id = item["id"].as_str().unwrap_or("unknown");
            format!("<aster-{id}@astermail.org>")
        });

    let body_html = envelope_json["body_html"]
        .as_str()
        .or_else(|| envelope_json["html"].as_str())
        .filter(|s| !s.is_empty());
    let body_text = envelope_json["body_text"]
        .as_str()
        .or_else(|| envelope_json["text"].as_str())
        .or_else(|| envelope_json["body"].as_str())
        .unwrap_or_default();
    let is_html = body_html.is_some()
        || envelope_json["is_html"].as_bool().unwrap_or(false)
        || body_text.trim_start().starts_with('<');
    let chosen_body = body_html.unwrap_or(body_text);
    let mime_type = if is_html { "text/html" } else { "text/plain" };

    let fmt_addr = |a: &EmailAddress| match &a.name {
        Some(n) if !n.is_empty() => format!("\"{}\" <{}>", n.replace('"', "'"), a.address),
        _ => a.address.clone(),
    };

    let mut hdrs = format!("Date: {date_hdr}\r\n");
    if let Some(f) = &from {
        hdrs.push_str(&format!("From: {}\r\n", fmt_addr(f)));
    }
    if !to.is_empty() {
        let joined: Vec<String> = to.iter().map(fmt_addr).collect();
        hdrs.push_str(&format!("To: {}\r\n", joined.join(", ")));
    }
    if !cc.is_empty() {
        let joined: Vec<String> = cc.iter().map(fmt_addr).collect();
        hdrs.push_str(&format!("Cc: {}\r\n", joined.join(", ")));
    }
    let subj_val = if subject.is_ascii() {
        subject
    } else {
        format!("=?UTF-8?B?{}?=", STANDARD.encode(subject.as_bytes()))
    };
    hdrs.push_str(&format!("Subject: {subj_val}\r\n"));
    hdrs.push_str(&format!("Message-ID: {msg_id}\r\n"));
    hdrs.push_str("MIME-Version: 1.0\r\n");
    hdrs.push_str(&format!("Content-Type: {mime_type}; charset=utf-8\r\n"));
    hdrs.push_str("Content-Transfer-Encoding: base64\r\n\r\n");

    let b64 = STANDARD.encode(chosen_body.as_bytes());
    let mut out = hdrs.into_bytes();
    for chunk in b64.as_bytes().chunks(76) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Maximum message IDs stored in an Aster watermark cursor when timestamps are equal or absent.
const ASTER_WATERMARK_MAX_IDS: usize = 64;

/// Parsed high-water mark decoded from `SyncCursor::state_token` for Aster Direct delta sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AsterSyncWatermark {
    latest_ts: Option<DateTime<Utc>>,
    seen_ids: BTreeSet<String>,
}

fn parse_aster_sync_watermark(state_token: Option<&str>) -> AsterSyncWatermark {
    let Some(trimmed) = state_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return AsterSyncWatermark::default();
    };
    if let Some(rest) = trimmed.strip_prefix("wm:") {
        let (ts_part, ids_part) = rest.split_once('|').unwrap_or((rest, ""));
        let latest_ts = DateTime::parse_from_rfc3339(ts_part.trim())
            .ok()
            .map(|d| d.with_timezone(&Utc));
        let seen_ids = ids_part
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        return AsterSyncWatermark {
            latest_ts,
            seen_ids,
        };
    }
    if let Ok(ts) = DateTime::parse_from_rfc3339(trimmed) {
        return AsterSyncWatermark {
            latest_ts: Some(ts.with_timezone(&Utc)),
            seen_ids: BTreeSet::new(),
        };
    }
    let mut seen_ids = BTreeSet::new();
    seen_ids.insert(trimmed.to_owned());
    AsterSyncWatermark {
        latest_ts: None,
        seen_ids,
    }
}

fn aster_item_timestamp(item: &Value) -> Option<DateTime<Utc>> {
    item["message_ts"]
        .as_str()
        .or_else(|| item["created_at"].as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn is_aster_item_at_or_before_watermark(
    item_id: &str,
    item_ts: Option<DateTime<Utc>>,
    watermark: &AsterSyncWatermark,
) -> bool {
    if !item_id.is_empty() && watermark.seen_ids.contains(item_id) {
        return true;
    }
    if let (Some(saved_ts), Some(ts)) = (watermark.latest_ts, item_ts) {
        if watermark.seen_ids.is_empty() {
            return ts <= saved_ts;
        }
        return ts < saved_ts;
    }
    false
}

fn advance_aster_sync_watermark(prev: &AsterSyncWatermark, items: &[Value]) -> Option<String> {
    let mut latest_ts = prev.latest_ts;
    let mut latest_ids = prev.seen_ids.clone();

    for item in items {
        let Some(id) = item["id"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        match (latest_ts, aster_item_timestamp(item)) {
            (None, Some(ts)) => {
                latest_ts = Some(ts);
                latest_ids.clear();
                latest_ids.insert(id.to_owned());
            }
            (Some(cur), Some(ts)) if ts > cur => {
                latest_ts = Some(ts);
                latest_ids.clear();
                latest_ids.insert(id.to_owned());
            }
            (Some(cur), Some(ts)) if ts == cur => {
                if latest_ids.len() < ASTER_WATERMARK_MAX_IDS {
                    latest_ids.insert(id.to_owned());
                }
            }
            (None, None) => {
                if latest_ids.len() < ASTER_WATERMARK_MAX_IDS {
                    latest_ids.insert(id.to_owned());
                }
            }
            _ => {}
        }
    }

    if latest_ts.is_none() && latest_ids.is_empty() {
        return None;
    }
    let ts_part = latest_ts.map(|t| t.to_rfc3339()).unwrap_or_default();
    let ids_part = latest_ids.into_iter().collect::<Vec<_>>().join(",");
    Some(format!("wm:{ts_part}|{ids_part}"))
}

/// In-process bridgeless **Aster Mail Direct** [`EmailProvider`] adapter.
///
/// Speaks directly to Aster Mail's cloud API (`https://app.astermail.org/api`) using device-bound
/// post-quantum authentication and on-device decryption with zero external bridge process required,
/// while preserving JMAP fallback for custom self-hosted Stalwart / JMAP servers.
#[derive(Clone)]
pub struct AsterDirectAdapter {
    config: AsterDirectConfig,
    jmap: Option<JmapAdapter>,
    http: reqwest::Client,
    runtime_session: Arc<Mutex<Option<AsterRuntimeSession>>>,
}

impl fmt::Debug for AsterDirectAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterDirectAdapter")
            .field("config", &self.config)
            .field("has_jmap", &self.jmap.is_some())
            .finish_non_exhaustive()
    }
}

impl AsterDirectAdapter {
    /// Creates a new bridgeless [`AsterDirectAdapter`].
    ///
    /// # Errors
    /// Returns [`ProtocolError::Transport`] if the underlying TLS 1.3 HTTP client fails to initialize.
    pub fn new(config: AsterDirectConfig) -> ProtocolResult<Self> {
        let jmap = if !config.token.is_empty() && config.device_identity.is_none() {
            let session_url = config.effective_jmap_session_url();
            Some(JmapAdapter::new(JmapConfig {
                session_url,
                bearer_token: config.token.clone(),
                account_id: None,
            })?)
        } else {
            None
        };
        let http = crate::discovery::shared_http_client()?;
        Ok(Self {
            config,
            jmap,
            http,
            runtime_session: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns `true` when this adapter holds a paired [`AsterDeviceIdentity`].
    #[must_use]
    pub fn has_paired_device(&self) -> bool {
        self.config
            .device_identity
            .as_ref()
            .is_some_and(AsterDeviceIdentity::is_paired)
    }

    fn attach_aster_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("x-aster-client", "aster-bridge")
            .header("x-aster-client-level", "1")
            .header("x-aster-vault-level", "2")
            .header("x-aster-guard", "1")
    }

    fn aster_endpoint(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.config.effective_aster_api_root(),
            path.trim_start_matches('/')
        )
    }

    /// Requests a live device-pairing code from Aster Mail Cloud (`POST /core/v1/auth/device/code`)
    /// bound to `self.config.device_identity`'s `Ed25519 + ML-KEM-768 + X25519` public keys.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if no device identity is configured or the API rejects the request.
    pub async fn request_device_pairing(
        &self,
        machine_name: &str,
    ) -> ProtocolResult<AsterDevicePairingInfo> {
        let identity = self.config.device_identity.as_ref().ok_or_else(|| {
            ProtocolError::InvalidInput(
                "AsterDeviceIdentity required to request pairing".to_owned(),
            )
        })?;
        let (ed25519_pk, mlkem_pk, x25519_pk) = identity.pubkeys_b64url()?;
        let resp = self
            .attach_aster_headers(self.http.post(self.aster_endpoint("core/v1/auth/device/code")))
            .json(&json!({
                "ed25519_pk": ed25519_pk,
                "mlkem_pk": mlkem_pk,
                "x25519_pk": x25519_pk,
                "machine_name": if machine_name.trim().is_empty() { "EcclesiaMail Desktop" } else { machine_name.trim() },
                "device_type": "bridge",
                "envelope_versions": [1, 2],
            }))
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster device/code POST: {err}")))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster device/code body: {err}")))?;
        if !status.is_success() {
            return Err(ProtocolError::Transport(format!(
                "Aster Mail device pairing failed (HTTP {}): {}",
                status.as_u16(),
                body.chars().take(180).collect::<String>()
            )));
        }
        let parsed: Value = serde_json::from_str(&body)
            .map_err(|err| ProtocolError::Parse(format!("aster device/code json: {err}")))?;
        let code = parsed["code"]
            .as_str()
            .ok_or_else(|| ProtocolError::Parse("aster device/code missing code".to_owned()))?
            .to_owned();
        let expires_in = parsed["expires_in"].as_u64();
        Ok(AsterDevicePairingInfo {
            pairing_code: code,
            verification_url: ASTER_LINK_DEVICE_URL.to_owned(),
            expires_in_secs: expires_in,
        })
    }

    /// Polls `GET /core/v1/auth/device/code/status?code=...` and unseals the hybrid post-quantum
    /// `sealed_envelope` as soon as the user approves this device on `app.astermail.org`.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] on transport, API error, or envelope decryption failure.
    pub async fn poll_device_pairing(&self, code: &str) -> ProtocolResult<AsterPairingPollStatus> {
        let identity = self.config.device_identity.as_ref().ok_or_else(|| {
            ProtocolError::InvalidInput("AsterDeviceIdentity required to poll pairing".to_owned())
        })?;
        let status_url = url::Url::parse_with_params(
            &self.aster_endpoint("core/v1/auth/device/code/status"),
            &[("code", code.trim())],
        )
        .map_err(|err| ProtocolError::Parse(format!("aster code/status url: {err}")))?;
        let resp = self
            .attach_aster_headers(self.http.get(status_url.as_str()))
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster code/status GET: {err}")))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster code/status body: {err}")))?;
        if !status.is_success() {
            return Err(ProtocolError::Transport(format!(
                "Aster device status HTTP {}: {}",
                status.as_u16(),
                body.chars().take(180).collect::<String>()
            )));
        }
        let parsed: Value = serde_json::from_str(&body)
            .map_err(|err| ProtocolError::Parse(format!("aster code/status json: {err}")))?;
        match parsed["status"].as_str().unwrap_or("pending") {
            "confirmed" => {
                let device_id = parsed["device_id"]
                    .as_str()
                    .ok_or_else(|| {
                        ProtocolError::Parse("aster confirmed status missing device_id".to_owned())
                    })?
                    .to_owned();
                let sealed = parsed["sealed_envelope"].as_str().ok_or_else(|| {
                    ProtocolError::Parse(
                        "aster confirmed status missing sealed_envelope".to_owned(),
                    )
                })?;
                let passphrase_bytes = identity.unseal_vault_envelope(sealed)?;
                Ok(AsterPairingPollStatus::Confirmed {
                    device_id,
                    vault_passphrase_b64: STANDARD.encode(passphrase_bytes.as_slice()),
                })
            }
            "activation_pending" => Ok(AsterPairingPollStatus::ActivationPending {
                activates_at: parsed["activates_at"].as_str().map(str::to_owned),
            }),
            "expired" => Ok(AsterPairingPollStatus::Expired),
            _ => Ok(AsterPairingPollStatus::Pending),
        }
    }

    /// Executes live Ed25519 challenge-response login (`POST /core/v1/auth/device/challenge` ->
    /// `POST /core/v1/auth/device/login`), decrypts the Aster vault on-device, unlocks all OpenPGP
    /// and hybrid post-quantum keys in memory, and returns the updated [`AsterDeviceIdentity`].
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if the device is unpaired, authentication is refused, or vault
    /// decryption fails.
    pub async fn login_device_live(&self) -> ProtocolResult<AsterDeviceIdentity> {
        let mut identity = self.config.device_identity.clone().ok_or_else(|| {
            ProtocolError::AuthenticationFailed(
                "Aster Mail Direct requires pairing this device once in Add/Edit Account -> Link Device."
                    .to_owned(),
            )
        })?;
        let device_id = identity.device_id.clone().ok_or_else(|| {
            ProtocolError::AuthenticationFailed(
                "Aster Mail device is not yet paired. Click Link Device to approve EcclesiaMail on app.astermail.org."
                    .to_owned(),
            )
        })?;
        let passphrase = identity.vault_passphrase_bytes().ok_or_else(|| {
            ProtocolError::AuthenticationFailed(
                "Aster Mail vault passphrase missing. Re-pair this device via Link Device."
                    .to_owned(),
            )
        })?;

        let chal_resp = self
            .attach_aster_headers(
                self.http
                    .post(self.aster_endpoint("core/v1/auth/device/challenge")),
            )
            .json(&json!({ "device_id": device_id }))
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster challenge POST: {err}")))?;
        let chal_status = chal_resp.status();
        let chal_body = chal_resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster challenge body: {err}")))?;
        if !chal_status.is_success() {
            return Err(ProtocolError::AuthenticationFailed(format!(
                "Aster device challenge refused (HTTP {}): {}",
                chal_status.as_u16(),
                chal_body.chars().take(180).collect::<String>()
            )));
        }
        let chal_json: Value = serde_json::from_str(&chal_body)
            .map_err(|err| ProtocolError::Parse(format!("aster challenge json: {err}")))?;
        let challenge_id = chal_json["challenge_id"].as_str().ok_or_else(|| {
            ProtocolError::Parse("aster challenge missing challenge_id".to_owned())
        })?;
        let nonce = chal_json["nonce"]
            .as_str()
            .ok_or_else(|| ProtocolError::Parse("aster challenge missing nonce".to_owned()))?;
        let signature = identity.sign_challenge(nonce)?;

        let login_resp = self
            .attach_aster_headers(
                self.http
                    .post(self.aster_endpoint("core/v1/auth/device/login")),
            )
            .json(&json!({
                "challenge_id": challenge_id,
                "signature": signature,
            }))
            .send()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster device/login POST: {err}")))?;
        let login_status = login_resp.status();
        let login_body = login_resp
            .text()
            .await
            .map_err(|err| ProtocolError::Transport(format!("aster device/login body: {err}")))?;
        if !login_status.is_success() {
            return Err(ProtocolError::AuthenticationFailed(format!(
                "Aster Mail device login refused (HTTP {}): {}",
                login_status.as_u16(),
                login_body.chars().take(180).collect::<String>()
            )));
        }
        let login_json: Value = serde_json::from_str(&login_body)
            .map_err(|err| ProtocolError::Parse(format!("aster device/login json: {err}")))?;

        let user_id = login_json["user_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let email = login_json["email"]
            .as_str()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.email.clone());
        let access_token = login_json["access_token"]
            .as_str()
            .ok_or_else(|| {
                ProtocolError::AuthenticationFailed(
                    "Aster device login did not return an access_token".to_owned(),
                )
            })?
            .to_owned();
        let refresh_token = login_json["refresh_token"].as_str().map(str::to_owned);

        let enc_vault = login_json["encrypted_vault"].as_str().ok_or_else(|| {
            ProtocolError::Parse("aster device login missing encrypted_vault".to_owned())
        })?;
        let vault_nonce = login_json["vault_nonce"].as_str().ok_or_else(|| {
            ProtocolError::Parse("aster device login missing vault_nonce".to_owned())
        })?;
        let vault_iters = login_json["vault_kdf_iterations"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok());

        let vault_json =
            decrypt_aster_vault_json(enc_vault, vault_nonce, vault_iters, passphrase.as_slice())?;
        let unlocked_vault =
            build_unlocked_vault(&vault_json, passphrase.as_slice(), Some(&user_id));

        identity.user_id = Some(user_id.clone());
        identity.access_token = Some(access_token.clone());
        identity.refresh_token = refresh_token.clone();

        if let Ok(mut guard) = self.runtime_session.lock() {
            *guard = Some(AsterRuntimeSession {
                email,
                access_token: Zeroizing::new(access_token),
                vault: unlocked_vault,
            });
        }
        Ok(identity)
    }

    fn current_session(&self) -> Option<AsterRuntimeSession> {
        self.runtime_session.lock().ok()?.clone()
    }

    /// Verifies live direct connectivity to Aster Mail (either via paired post-quantum device
    /// login or custom JMAP session probe) and returns the authenticated email/username.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if authentication fails or the remote endpoint is unreachable.
    pub async fn verify_direct_session(&self) -> ProtocolResult<String> {
        if self.has_paired_device() {
            let _updated = self.login_device_live().await?;
            let email = self
                .current_session()
                .map(|s| s.email)
                .unwrap_or_else(|| self.config.email.clone());
            return Ok(email);
        }
        if let Some(ref jmap) = self.jmap {
            if let Ok(session) = jmap.fetch_session().await {
                return Ok(session.username);
            }
            let alt_url = format!("{}/api/jmap/session", self.config.api_base_url);
            let alt = JmapAdapter::new(JmapConfig {
                session_url: alt_url,
                bearer_token: self.config.token.clone(),
                account_id: None,
            })?;
            if let Ok(session) = alt.fetch_session().await {
                return Ok(session.username);
            }
        }
        // Lightweight REST check against Aster Cloud `/core/v1/auth/me` if a bearer token was supplied.
        if !self.config.token.is_empty() {
            let resp = self
                .attach_aster_headers(self.http.get(self.aster_endpoint("core/v1/auth/me")))
                .bearer_auth(self.config.token.as_str())
                .send()
                .await
                .map_err(|err| {
                    ProtocolError::Transport(format!(
                        "Could not reach Aster Mail Direct ({err}). Click 'Link Device' to pair directly or switch to Aster Bridge (127.0.0.1)."
                    ))
                })?;
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await
                    && let Ok(v) = serde_json::from_str::<Value>(&body)
                    && let Some(em) = v["email"].as_str()
                {
                    return Ok(em.to_owned());
                }
                return Ok(self.config.email.clone());
            }
            if matches!(resp.status().as_u16(), 401 | 403) {
                return Err(ProtocolError::AuthenticationFailed(
                    "Aster Mail refused the credential. Click 'Link Device' to pair EcclesiaMail directly with Aster Mail (Settings -> Devices -> Add Device)."
                        .to_owned(),
                ));
            }
        }
        Err(ProtocolError::AuthenticationFailed(
            "Aster Mail Direct requires pairing this device once. Click 'Link Device' and approve the pairing code on app.astermail.org."
                .to_owned(),
        ))
    }

    fn parse_mail_item_envelope(
        item: &Value,
        vault: &AsterUnlockedVault,
    ) -> ProtocolResult<MessageEnvelope> {
        let remote_id = item["id"]
            .as_str()
            .ok_or_else(|| ProtocolError::Parse("aster mail item missing id".to_owned()))?
            .to_owned();
        let folder_token = item["folder_token"].as_str().unwrap_or("inbox").to_owned();
        let mut mailbox_ids = BTreeSet::new();
        mailbox_ids.insert(folder_token);

        let mut flags = FlagSet::new();
        if item["is_read"].as_bool().unwrap_or(false) {
            flags.standard.insert(MessageFlag::Seen);
        }
        if item["is_starred"].as_bool().unwrap_or(false) {
            flags.standard.insert(MessageFlag::Flagged);
        }

        let decrypted_env: Option<Value> = item["encrypted_envelope"]
            .as_str()
            .and_then(|enc| {
                decrypt_aster_envelope(enc, item["envelope_nonce"].as_str(), vault).ok()
            })
            .and_then(|plain| serde_json::from_str(&plain).ok());

        let from = decrypted_env.as_ref().and_then(|e| {
            parse_aster_email_value(&e["from"]).or_else(|| parse_aster_email_value(&e["sender"]))
        });
        let to = decrypted_env
            .as_ref()
            .map(|e| parse_aster_addr_list(&e["to"]))
            .unwrap_or_default();
        let cc = decrypted_env
            .as_ref()
            .map(|e| parse_aster_addr_list(&e["cc"]))
            .unwrap_or_default();
        let subject = decrypted_env
            .as_ref()
            .and_then(|e| e["subject"].as_str())
            .unwrap_or("(Encrypted Aster message)")
            .to_owned();
        let canonical_msg_id = decrypted_env
            .as_ref()
            .and_then(|e| e["message_id"].as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("aster:{remote_id}"));
        let date = item["message_ts"]
            .as_str()
            .or_else(|| item["created_at"].as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);
        let has_attachments = item["has_attachments"].as_bool().unwrap_or(false)
            || item["attachment_count"].as_i64().unwrap_or(0) > 0;

        Ok(MessageEnvelope {
            remote_id,
            remote_uid: None,
            canonical_msg_id,
            remote_thread_id: item["thread_token"].as_str().map(str::to_owned),
            mailbox_ids,
            from,
            to,
            cc,
            subject,
            date,
            snippet: None,
            flags,
            size_bytes: 0,
            mod_seq: None,
            in_reply_to: None,
            references: Vec::new(),
            has_attachments,
        })
    }
}

impl EmailProvider for AsterDirectAdapter {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            protocol_name: "aster-direct".to_owned(),
            supports_idle_push: true,
            supports_condstore: true,
            supports_multi_label: true,
            supports_server_search: false,
            supports_delegation: false,
            supports_native_send: true,
            max_message_bytes: Some(50 * 1024 * 1024),
        }
    }

    fn list_mailboxes(&self) -> BoxFuture<'_, ProtocolResult<Vec<Mailbox>>> {
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.list_mailboxes().await;
                }
                return Err(ProtocolError::AuthenticationFailed(
                    "Aster Mail Direct session not unlocked; call login_device_live first"
                        .to_owned(),
                ));
            };

            let mut mailboxes: Vec<Mailbox> = [
                ("inbox", "Inbox"),
                ("sent", "Sent"),
                ("drafts", "Drafts"),
                ("archive", "Archive"),
                ("trash", "Trash"),
                ("spam", "Spam"),
                ("starred", "Starred"),
            ]
            .into_iter()
            .map(|(id, name)| Mailbox {
                id: id.to_owned(),
                name: name.to_owned(),
                delimiter: Some('/'),
                role: aster_folder_role(id),
                uid_validity: None,
                uid_next: None,
                highest_mod_seq: None,
                total_messages: 0,
                unread_messages: 0,
                selectable: true,
                delegated_owner: None,
            })
            .collect();

            if let Ok(resp) = self
                .attach_aster_headers(self.http.get(self.aster_endpoint("mail/v1/labels")))
                .bearer_auth(sess.access_token.as_str())
                .send()
                .await
                && resp.status().is_success()
                && let Ok(text) = resp.text().await
                && let Ok(root) = serde_json::from_str::<Value>(&text)
                && let Some(arr) = root["labels"].as_array()
            {
                for item in arr {
                    if item["is_system"].as_bool().unwrap_or(false) {
                        continue;
                    }
                    let Some(token) = item["label_token"].as_str() else {
                        continue;
                    };
                    let decrypted_name = item["encrypted_name"]
                        .as_str()
                        .and_then(|enc| {
                            decrypt_aster_envelope(enc, item["name_nonce"].as_str(), &sess.vault)
                                .ok()
                        })
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| token.to_owned());
                    mailboxes.push(Mailbox {
                        id: token.to_owned(),
                        name: decrypted_name,
                        delimiter: Some('/'),
                        role: MailboxRole::Custom,
                        uid_validity: None,
                        uid_next: None,
                        highest_mod_seq: None,
                        total_messages: 0,
                        unread_messages: 0,
                        selectable: true,
                        delegated_owner: None,
                    });
                }
            }
            Ok(mailboxes)
        })
    }

    fn sync_delta(&self, cursor: &SyncCursor) -> BoxFuture<'_, ProtocolResult<SyncDelta>> {
        let cursor = cursor.clone();
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.sync_delta(&cursor).await;
                }
                return Err(ProtocolError::AuthenticationFailed(
                    "Aster Mail Direct session not unlocked".to_owned(),
                ));
            };

            let list_url = url::Url::parse_with_params(
                &self.aster_endpoint("bridge/v1/messages"),
                &[("folder", cursor.mailbox_id.as_str()), ("limit", "50")],
            )
            .map_err(|err| ProtocolError::Parse(format!("aster messages url: {err}")))?;
            let resp = self
                .attach_aster_headers(self.http.get(list_url.as_str()))
                .bearer_auth(sess.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster messages GET: {err}")))?;
            let status = resp.status();
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster messages body: {err}")))?;
            if !status.is_success() {
                return Err(ProtocolError::Transport(format!(
                    "Aster messages list failed (HTTP {}): {}",
                    status.as_u16(),
                    text.chars().take(180).collect::<String>()
                )));
            }
            let root: Value = serde_json::from_str(&text)
                .map_err(|err| ProtocolError::Parse(format!("aster messages json: {err}")))?;
            let items = root["items"]
                .as_array()
                .or_else(|| root["messages"].as_array())
                .cloned()
                .unwrap_or_default();
            let watermark = parse_aster_sync_watermark(cursor.state_token.as_deref());
            let mut upserted = Vec::with_capacity(items.len());
            for item in &items {
                let item_id = item["id"].as_str().map(str::trim).unwrap_or_default();
                let item_ts = aster_item_timestamp(item);
                if is_aster_item_at_or_before_watermark(item_id, item_ts, &watermark) {
                    continue;
                }
                if let Ok(env) = Self::parse_mail_item_envelope(item, &sess.vault) {
                    upserted.push(env);
                }
            }
            let next_token = advance_aster_sync_watermark(&watermark, &items)
                .or_else(|| root["next_cursor"].as_str().map(str::to_owned))
                .or(cursor.state_token);
            let has_more = !upserted.is_empty() && root["has_more"].as_bool().unwrap_or(false);
            Ok(SyncDelta {
                upserted,
                flag_changes: Vec::new(),
                vanished_ids: Vec::new(),
                next_cursor: SyncCursor {
                    mailbox_id: cursor.mailbox_id,
                    uid_validity: None,
                    highest_uid: None,
                    highest_mod_seq: None,
                    state_token: next_token,
                },
                has_more,
            })
        })
    }

    fn fetch_message(
        &self,
        mailbox_id: &str,
        remote_id: &str,
    ) -> BoxFuture<'_, ProtocolResult<RawMessage>> {
        let mailbox_id = mailbox_id.to_owned();
        let remote_id = remote_id.to_owned();
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.fetch_message(&mailbox_id, &remote_id).await;
                }
                return Err(ProtocolError::AuthenticationFailed(
                    "Aster Mail Direct session not unlocked".to_owned(),
                ));
            };

            let enc_id = percent_encode_path_segment(&remote_id)?;
            let resp = self
                .attach_aster_headers(
                    self.http
                        .get(self.aster_endpoint(&format!("bridge/v1/messages/{enc_id}"))),
                )
                .bearer_auth(sess.access_token.as_str())
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster message GET: {err}")))?;
            let status = resp.status();
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster message body: {err}")))?;
            if !status.is_success() {
                return Err(ProtocolError::Transport(format!(
                    "Aster message fetch HTTP {}",
                    status.as_u16()
                )));
            }
            let item: Value = serde_json::from_str(&text)
                .map_err(|err| ProtocolError::Parse(format!("aster message json: {err}")))?;
            let envelope = Self::parse_mail_item_envelope(&item, &sess.vault)?;
            let enc_env = item["encrypted_envelope"].as_str().unwrap_or_default();
            let plain_str =
                decrypt_aster_envelope(enc_env, item["envelope_nonce"].as_str(), &sess.vault)?;
            let env_json: Value = serde_json::from_str(&plain_str).unwrap_or_else(|_| {
                json!({
                    "subject": envelope.subject,
                    "body": plain_str,
                })
            });
            let raw_rfc5322 = assemble_aster_rfc5322(&item, &env_json);
            Ok(RawMessage {
                envelope,
                raw_rfc5322,
            })
        })
    }

    fn apply_flags(
        &self,
        mailbox_id: &str,
        remote_ids: &[String],
        mutation: &FlagMutation,
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let mailbox_id = mailbox_id.to_owned();
        let ids = remote_ids.to_vec();
        let mutation = mutation.clone();
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.apply_flags(&mailbox_id, &ids, &mutation).await;
                }
                return Ok(());
            };
            let mut body = serde_json::Map::new();
            if mutation.add.contains(MessageFlag::Seen) {
                body.insert("is_read".to_owned(), Value::Bool(true));
            } else if mutation.remove.contains(MessageFlag::Seen) {
                body.insert("is_read".to_owned(), Value::Bool(false));
            }
            if mutation.add.contains(MessageFlag::Flagged) {
                body.insert("is_starred".to_owned(), Value::Bool(true));
            } else if mutation.remove.contains(MessageFlag::Flagged) {
                body.insert("is_starred".to_owned(), Value::Bool(false));
            }
            if body.is_empty() {
                return Ok(());
            }
            let payload = Value::Object(body);
            for id in &ids {
                let enc_id = percent_encode_path_segment(id)?;
                let _ = self
                    .attach_aster_headers(self.http.patch(
                        self.aster_endpoint(&format!("bridge/v1/messages/{enc_id}/metadata")),
                    ))
                    .bearer_auth(sess.access_token.as_str())
                    .json(&payload)
                    .send()
                    .await;
            }
            Ok(())
        })
    }

    fn move_message(
        &self,
        source_mailbox_id: &str,
        target_mailbox_id: &str,
        remote_ids: &[String],
    ) -> BoxFuture<'_, ProtocolResult<()>> {
        let source = source_mailbox_id.to_owned();
        let target = target_mailbox_id.to_owned();
        let ids = remote_ids.to_vec();
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.move_message(&source, &target, &ids).await;
                }
                return Ok(());
            };
            let payload = json!({ "folder_token": target });
            for id in &ids {
                let enc_id = percent_encode_path_segment(id)?;
                let _ = self
                    .attach_aster_headers(self.http.patch(
                        self.aster_endpoint(&format!("bridge/v1/messages/{enc_id}/metadata")),
                    ))
                    .bearer_auth(sess.access_token.as_str())
                    .json(&payload)
                    .send()
                    .await;
            }
            Ok(())
        })
    }

    fn append_message(
        &self,
        mailbox_id: &str,
        raw_rfc5322: &[u8],
        flags: &FlagSet,
    ) -> BoxFuture<'_, ProtocolResult<String>> {
        let mailbox_id = mailbox_id.to_owned();
        let raw = raw_rfc5322.to_vec();
        let flags = flags.clone();
        Box::pin(async move {
            if let Some(ref jmap) = self.jmap {
                return jmap.append_message(&mailbox_id, &raw, &flags).await;
            }
            Ok(format!("aster-local-{}", Utc::now().timestamp_millis()))
        })
    }

    fn send_message(
        &self,
        message: &OutboundMessage,
    ) -> BoxFuture<'_, ProtocolResult<SendReceipt>> {
        let message = message.clone();
        Box::pin(async move {
            let Some(sess) = self.current_session() else {
                if let Some(ref jmap) = self.jmap {
                    return jmap.send_message(&message).await;
                }
                return Err(ProtocolError::AuthenticationFailed(
                    "Aster Mail Direct session not unlocked; pair this device via Link Device."
                        .to_owned(),
                ));
            };

            let raw_str = String::from_utf8_lossy(&message.raw_rfc5322);
            let (hdrs, body) = raw_str
                .split_once("\r\n\r\n")
                .or_else(|| raw_str.split_once("\n\n"))
                .unwrap_or(("", raw_str.as_ref()));
            let is_html = hdrs.to_ascii_lowercase().contains("text/html");
            let to_addrs: Vec<String> = message
                .recipients
                .iter()
                .map(|r| r.address.trim().to_owned())
                .collect();

            let mut payload = json!({
                "to": to_addrs,
                "cc": Value::Null,
                "bcc": Value::Null,
                "subject": message.subject,
                "body": body,
                "is_html": is_html,
                "is_e2e_encrypted": false,
                "sender_email": sess.email,
                "client_source": "bridge",
            });
            if is_html {
                payload["body_html"] = Value::String(body.to_owned());
            }
            if let Some(ref name) = message.from.name
                && !name.trim().is_empty()
            {
                payload["sender_display_name"] = Value::String(name.trim().to_owned());
            }

            let resp = self
                .attach_aster_headers(self.http.post(self.aster_endpoint("bridge/v1/send")))
                .bearer_auth(sess.access_token.as_str())
                .json(&payload)
                .send()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster send POST: {err}")))?;
            let status = resp.status();
            let text = resp
                .text()
                .await
                .map_err(|err| ProtocolError::Transport(format!("aster send body: {err}")))?;
            if !status.is_success() {
                return Err(ProtocolError::Transport(format!(
                    "Aster Mail send failed (HTTP {}): {}",
                    status.as_u16(),
                    text.chars().take(180).collect::<String>()
                )));
            }
            let sent_id = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    v["id"]
                        .as_str()
                        .or_else(|| v["message_id"].as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| message.message_id.clone());
            Ok(SendReceipt {
                provider_message_id: sent_id,
                accepted_at: Utc::now(),
                transport_used: "aster-direct".to_owned(),
            })
        })
    }

    fn idle_watch(
        &self,
        mailbox_id: &str,
        watch_timeout: Duration,
    ) -> BoxFuture<'_, ProtocolResult<IdleEvent>> {
        let mailbox_id = mailbox_id.to_owned();
        Box::pin(async move {
            if let Some(ref jmap) = self.jmap {
                return jmap.idle_watch(&mailbox_id, watch_timeout).await;
            }
            tokio::time::sleep(watch_timeout).await;
            Ok(IdleEvent::Timeout)
        })
    }
}

#[cfg(test)]
mod tests {
    use fips203::traits::Encaps as _;

    use super::*;

    fn seal_test_device_envelope(
        identity: &AsterDeviceIdentity,
        plaintext: &[u8],
        versioned: bool,
    ) -> String {
        let (ed_b64, mlkem_b64, x_b64) = identity.pubkeys_b64url().expect("pubkeys");
        let ed_pk = URL_SAFE_NO_PAD.decode(ed_b64).expect("decode ed_pk");
        let mlkem_pk = URL_SAFE_NO_PAD.decode(mlkem_b64).expect("decode mlkem_pk");
        let x_pk = URL_SAFE_NO_PAD.decode(x_b64).expect("decode x_pk");

        let ek_arr: [u8; MLKEM768_EK_LEN] = mlkem_pk.as_slice().try_into().expect("ek len");
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr).expect("ek parse");
        let (ss_pq, ct) = ek.try_encaps().expect("encaps");
        let ct_bytes = ct.into_bytes();

        let mut eph_seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut eph_seed);
        let eph_sk = X25519StaticSecret::from(eph_seed);
        let eph_pk = *X25519PublicKey::from(&eph_sk).as_bytes();
        let rcpt_x: [u8; 32] = x_pk.as_slice().try_into().expect("x_pk len");
        let ss_cl = eph_sk.diffie_hellman(&X25519PublicKey::from(rcpt_x));

        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let transcript = if versioned {
            let mut h = Sha256::new();
            h.update(ENROLL_INFO_V2);
            h.update(ENVELOPE_V2_MAGIC);
            h.update(&ed_pk);
            h.update(&mlkem_pk);
            h.update(&x_pk);
            h.update(eph_pk);
            h.update(ct_bytes);
            let hash: [u8; 32] = h.finalize().into();
            Some(hash)
        } else {
            None
        };

        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&ss_pq.into_bytes());
        ikm[32..].copy_from_slice(ss_cl.as_bytes());
        let mut info = Vec::new();
        match transcript {
            Some(ref hash) => {
                info.extend_from_slice(ENROLL_INFO_V2);
                info.extend_from_slice(hash);
            }
            None => info.extend_from_slice(ENROLL_INFO_V1),
        }
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&nonce), &ikm)
            .expand(&info, &mut key)
            .expect("hkdf expand");
        let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("xchacha cipher");
        let ciphertext = match transcript {
            Some(ref hash) => {
                let mut aad = Vec::new();
                aad.extend_from_slice(ENVELOPE_V2_MAGIC);
                aad.extend_from_slice(hash);
                cipher
                    .encrypt(
                        XNonce::from_slice(&nonce),
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .expect("encrypt v2")
            }
            None => cipher
                .encrypt(XNonce::from_slice(&nonce), plaintext)
                .expect("encrypt v1"),
        };

        let mut out = Vec::new();
        if versioned {
            out.extend_from_slice(ENVELOPE_V2_MAGIC);
        }
        out.extend_from_slice(&eph_pk);
        out.extend_from_slice(&ct_bytes);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        URL_SAFE_NO_PAD.encode(&out)
    }

    #[test]
    fn aster_direct_config_enforces_https_for_remote_hosts() {
        let err = AsterDirectConfig::new(
            "alice@astermail.org",
            "tok-123",
            Some("http://app.astermail.org"),
            None,
        )
        .expect_err("remote http must be rejected");
        assert!(err.to_string().contains("HTTPS"));

        let ok = AsterDirectConfig::new("alice@astermail.org", "tok-123", None, None)
            .expect("default https succeeds");
        assert_eq!(
            ok.effective_aster_api_root(),
            "https://app.astermail.org/api"
        );
        assert_eq!(
            ok.effective_jmap_session_url(),
            "https://app.astermail.org/.well-known/jmap"
        );
    }

    #[test]
    fn aster_device_pairing_generates_formatted_code() {
        let info = build_aster_device_pairing(None);
        assert_eq!(info.pairing_code.len(), 9);
        assert_eq!(info.pairing_code.as_bytes()[4], b'-');
        assert_eq!(info.verification_url, ASTER_LINK_DEVICE_URL);
    }

    #[test]
    fn aster_pq_device_envelope_v1_v2_vault_and_all_mail_envelope_decrypt_round_trip() {
        let id = AsterDeviceIdentity::generate().expect("generate pq device identity");
        let passphrase = b"super-secret-aster-vault-passphrase";

        // 1. Both V1 and V2 (AEV2) hybrid ML-KEM-768 + X25519 device enrollment envelopes unseal cleanly.
        for versioned in [false, true] {
            let sealed = seal_test_device_envelope(&id, passphrase, versioned);
            let opened = id.unseal_vault_envelope(&sealed).expect("unseal envelope");
            assert_eq!(opened.as_slice(), passphrase);
        }

        // 2. Ed25519 device challenge signing works cleanly.
        let nonce_b64 = URL_SAFE_NO_PAD.encode([0x44u8; 32]);
        let sig_b64 = id.sign_challenge(&nonce_b64).expect("sign challenge");
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&sig_b64).expect("decode sig").len(),
            64
        );

        // 3. Vault PBKDF2-HMAC-SHA256 + AES-256-GCM decryption round-trip + OpenPGP & storage-key unlock.
        let (pgp_sec, pgp_pub) = ecclesiamail_crypto::generate_curve25519_keypair_armored(
            "Ada <ada@astermail.org>",
            std::str::from_utf8(passphrase).expect("utf8 passphrase"),
        )
        .expect("aster pgp keygen");
        let data_kek = [0x77u8; 32];
        let vault_plain = json!({
            "identity_key": pgp_sec,
            "data_kek": STANDARD.encode(data_kek),
        })
        .to_string();

        let vault_salt = [0x11u8; 16];
        let vault_nonce = [0x22u8; 12];
        let vault_key = pbkdf2_hmac_sha256_32(passphrase, &vault_salt, 10_000);
        let cipher = Aes256Gcm::new_from_slice(vault_key.as_slice()).expect("vault cipher");
        let vault_ct = cipher
            .encrypt(
                Nonce::from_slice(&vault_nonce),
                Payload {
                    msg: vault_plain.as_bytes(),
                    aad: VAULT_AAD,
                },
            )
            .expect("encrypt vault");
        let mut combined_vault = vault_salt.to_vec();
        combined_vault.extend_from_slice(&vault_ct);
        let parsed_vault = decrypt_aster_vault_json(
            &STANDARD.encode(&combined_vault),
            &STANDARD.encode(vault_nonce),
            Some(10_000),
            passphrase,
        )
        .expect("decrypt vault");
        let unlocked = build_unlocked_vault(&parsed_vault, passphrase, None);
        assert_eq!(unlocked.openpgp_keys.len(), 1);
        assert_eq!(unlocked.storage_keys.len(), 1);

        // 4. Storage-key envelope (`0x02`) decryption round-trip.
        let env_salt = [0x33u8; 16];
        let env_iv = [0x44u8; 12];
        let mut okm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&env_salt), &data_kek)
            .expand(STORAGE_KEY_ENVELOPE_INFO, &mut okm)
            .expect("hkdf expand");
        let env_json_str = r#"{"subject":"Aster Direct Test","from":"bob@example.com","body":"Decrypted via data_kek!"}"#;
        let env_ct = Aes256Gcm::new_from_slice(&okm)
            .expect("aes cipher")
            .encrypt(Nonce::from_slice(&env_iv), env_json_str.as_bytes())
            .expect("encrypt env");
        let mut env_wire = env_salt.to_vec();
        env_wire.extend_from_slice(&env_iv);
        env_wire.extend_from_slice(&env_ct);
        let dec_storage = decrypt_aster_envelope(
            &STANDARD.encode(&env_wire),
            Some(&STANDARD.encode([0x02u8])),
            &unlocked,
        )
        .expect("decrypt storage-key envelope");
        assert_eq!(dec_storage, env_json_str);

        // 5. OpenPGP armored envelope (empty nonce) decryption round-trip.
        let pub_handle = ecclesiamail_crypto::parse_public_key_armored(&pgp_pub).expect("pub key");
        let pgp_armored = ecclesiamail_crypto::encrypt_armored_message(
            env_json_str.as_bytes(),
            &[pub_handle],
            None,
        )
        .expect("encrypt pgp");
        let dec_pgp = decrypt_aster_envelope(&pgp_armored, None, &unlocked)
            .expect("decrypt OpenPGP envelope");
        assert_eq!(dec_pgp, env_json_str);
    }

    #[test]
    fn aster_sync_watermark_skips_seen_items_and_advances_cleanly() {
        let items_initial = vec![
            json!({ "id": "m2", "message_ts": "2026-12-22T11:00:00Z" }),
            json!({ "id": "m1", "message_ts": "2026-12-22T10:00:00Z" }),
        ];

        // Initial sync: empty watermark keeps both items and advances to m2 @ 11:00Z.
        let wm0 = parse_aster_sync_watermark(None);
        assert!(!is_aster_item_at_or_before_watermark(
            "m2",
            aster_item_timestamp(&items_initial[0]),
            &wm0
        ));
        let tok1 = advance_aster_sync_watermark(&wm0, &items_initial).expect("watermark token");
        let wm1 = parse_aster_sync_watermark(Some(&tok1));

        // Repeat sync: both m1 (older) and m2 (same ts, seen id) are skipped.
        assert!(is_aster_item_at_or_before_watermark(
            "m1",
            aster_item_timestamp(&items_initial[1]),
            &wm1
        ));
        assert!(is_aster_item_at_or_before_watermark(
            "m2",
            aster_item_timestamp(&items_initial[0]),
            &wm1
        ));

        // New message m3 arriving at the exact same second (11:00Z) is NOT skipped.
        let item_same_sec = json!({ "id": "m3", "message_ts": "2026-12-22T11:00:00Z" });
        assert!(!is_aster_item_at_or_before_watermark(
            "m3",
            aster_item_timestamp(&item_same_sec),
            &wm1
        ));

        // Advancing with m3 preserves both m2 and m3 at 11:00Z.
        let tok2 = advance_aster_sync_watermark(&wm1, &[item_same_sec]).expect("watermark 2");
        let wm2 = parse_aster_sync_watermark(Some(&tok2));
        assert!(wm2.seen_ids.contains("m2"));
        assert!(wm2.seen_ids.contains("m3"));

        // Newer message m4 at 12:00Z is kept and advances the watermark timestamp.
        let item_newer = json!({ "id": "m4", "message_ts": "2026-12-22T12:00:00Z" });
        assert!(!is_aster_item_at_or_before_watermark(
            "m4",
            aster_item_timestamp(&item_newer),
            &wm2
        ));
        let tok3 = advance_aster_sync_watermark(&wm2, &[item_newer]).expect("watermark 3");
        let wm3 = parse_aster_sync_watermark(Some(&tok3));
        assert_eq!(wm3.seen_ids.len(), 1);
        assert!(wm3.seen_ids.contains("m4"));

        // Legacy plain RFC 3339 cursor skips messages at or before the saved timestamp.
        let legacy_wm = parse_aster_sync_watermark(Some("2026-12-22T11:00:00Z"));
        assert!(is_aster_item_at_or_before_watermark(
            "m2",
            aster_item_timestamp(&items_initial[0]),
            &legacy_wm
        ));
        assert!(!is_aster_item_at_or_before_watermark(
            "m4",
            DateTime::parse_from_rfc3339("2026-12-22T12:00:00Z")
                .ok()
                .map(|d| d.with_timezone(&Utc)),
            &legacy_wm
        ));
    }
}
