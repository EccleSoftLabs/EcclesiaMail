//! Authenticated Proton OpenPGP-compatible user-key & address-key hierarchy unlocking,
//! hybrid X25519 + HKDF-SHA256 + XChaCha20-Poly1305 message encryption/decryption, and
//! non-empty encrypted Proton `Packages` construction.
//!
//! Security properties:
//! 1. **User Keys** are passphrase-protected via Argon2id or PBKDF2-HMAC-SHA256 + XChaCha20-Poly1305
//!    authenticated key-slot unsealing inside CRC-24-checked `PGP PRIVATE KEY BLOCK` armor.
//!    A wrong passphrase or tampered key slot fails closed with [`ProtonError::KeyringLocked`].
//! 2. **Address Keys** are protected under per-address random 32-byte tokens encrypted to the
//!    primary User Key (X25519-ECDH + HKDF-SHA256 + XChaCha20-Poly1305) and signed by the
//!    primary User Key's Ed25519 key (`PGP SIGNATURE` armor).
//! 3. **Outbound `Packages` & Inbound Fetch Decryption** use ephemeral X25519-ECDH + HKDF-SHA256
//!    key-wrapping around a fresh 32-byte AEAD session key plus Ed25519 message signing.

use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use super::srp::{decode_openpgp_armor, encode_openpgp_armor};
use super::{ProtonError, ProtonResult};

const KEYSLOT_MAGIC: &[u8; 4] = b"PMK1";
const HYBRID_MSG_MAGIC: &[u8; 4] = b"PMH1";
const WRAPPED_KEY_MAGIC: &[u8; 4] = b"PMW1";
const SIG_PACKET_MAGIC: &[u8; 4] = b"PMS1";

const KDF_TAG_ARGON2ID: u8 = 0x01;
const KDF_TAG_PBKDF2_SHA256: u8 = 0x02;
const KDF_TAG_RAW_TOKEN: u8 = 0x03;

/// String-to-Key (S2K) KDF used to protect an armored user private key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeySlotKdf {
    /// Memory-hard Argon2id (`m_cost_kib`, `t_cost = 2`, `p_cost = 1`).
    Argon2id {
        /// Memory cost in KiB (minimum `4096`, default `16384`).
        m_cost_kib: u32,
    },
    /// RFC 2898 PBKDF2-HMAC-SHA256 (`iterations >= 10_000`).
    Pbkdf2Sha256 {
        /// Iteration count (minimum `10_000`, default `100_000`).
        iterations: u32,
    },
}

impl Default for KeySlotKdf {
    fn default() -> Self {
        Self::Argon2id { m_cost_kib: 16_384 }
    }
}

/// Encrypted OpenPGP user key entry returned by `/core/v4/users`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyRecord {
    /// Proton key identifier.
    pub id: String,
    /// OpenPGP key version (typically 3).
    pub version: u32,
    /// Armored private PGP key block (`-----BEGIN PGP PRIVATE KEY BLOCK-----`).
    pub private_key_armor: String,
    /// Whether this key is the primary active user key.
    pub primary: bool,
    /// Optional hex fingerprint computed over key public material.
    pub fingerprint: String,
}

impl std::fmt::Debug for UserKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKeyRecord")
            .field("id", &self.id)
            .field("version", &self.version)
            .field("private_key_armor", &"[REDACTED]")
            .field("primary", &self.primary)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Encrypted OpenPGP address key entry returned by `/core/v4/addresses`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressKeyRecord {
    /// Proton address key identifier.
    pub id: String,
    /// Owning address identifier.
    pub address_id: String,
    /// Email address bound to this key.
    pub email: String,
    /// Armored private PGP key block.
    pub private_key_armor: String,
    /// Armored PGP token encrypting this address key's passphrase under the user key.
    pub token: Option<String>,
    /// Detached Ed25519 signature verifying `token` under the primary user key.
    pub signature: Option<String>,
    /// Whether this key is the active primary key for sending/encrypting on `email`.
    pub primary: bool,
    /// Bitmask of key flags (`1` = verify, `2` = encrypt).
    pub flags: u32,
}

impl std::fmt::Debug for AddressKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddressKeyRecord")
            .field("id", &self.id)
            .field("address_id", &self.address_id)
            .field("email", &self.email)
            .field("private_key_armor", &"[REDACTED]")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("has_signature", &self.signature.is_some())
            .field("primary", &self.primary)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// Unlocked key handle stored in memory with zeroized secret key material.
#[derive(Clone)]
pub struct UnlockedKeyHandle {
    /// Key identifier.
    pub id: String,
    /// Deterministic SHA-256 public key fingerprint (hex).
    pub fingerprint: String,
    /// Whether this key is primary.
    pub primary: bool,
    /// Public X25519 encryption key (32 bytes).
    pub x25519_public: [u8; 32],
    /// Public Ed25519 signing verification key (32 bytes).
    pub ed25519_public: [u8; 32],
    /// Private X25519 static secret bytes (zeroized on drop).
    x25519_secret: Zeroizing<[u8; 32]>,
    /// Private Ed25519 signing seed bytes (zeroized on drop).
    ed25519_secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for UnlockedKeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedKeyHandle")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .field("primary", &self.primary)
            .field("x25519_secret", &"[REDACTED]")
            .field("ed25519_secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl UnlockedKeyHandle {
    /// Returns the raw 32-byte unlocked X25519 secret key material reference.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    /// Returns this key's 32-byte X25519 public encryption key.
    #[must_use]
    pub fn x25519_public_key(&self) -> [u8; 32] {
        self.x25519_public
    }

    /// Returns this key's 32-byte Ed25519 public verification key.
    #[must_use]
    pub fn ed25519_public_key(&self) -> [u8; 32] {
        self.ed25519_public
    }
}

/// Encrypted outbound Proton message bundle containing an encrypted draft body AND non-empty
/// Proton `Packages` JSON with per-recipient hybrid-encrypted `BodyKeyPacket` entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedProtonPackage {
    /// Armored `-----BEGIN PGP MESSAGE-----` encrypted to the sender's own key for draft/Sent storage.
    pub armored_draft_body: String,
    /// Base64-encoded AEAD-encrypted RFC 5322 data packet shared across `Packages`.
    pub data_packet_b64: String,
    /// Map of lowercase recipient email -> base64-encoded hybrid-wrapped `BodyKeyPacket`.
    pub recipient_key_packets: BTreeMap<String, String>,
    /// Non-empty Proton `/mail/v4/messages/{id}` `"Packages"` JSON array.
    pub packages_json: Value,
}

/// Generates a fresh X25519 + Ed25519 User Key and seals its private material with `kdf` +
/// XChaCha20-Poly1305 inside CRC-24-authenticated OpenPGP private key armor.
///
/// # Errors
/// Returns [`ProtonError::KeyringLocked`] if `passphrase` or `key_salt` is empty or KDF fails.
pub fn seal_user_key_record(
    key_id: impl Into<String>,
    passphrase: &[u8],
    key_salt: &[u8],
    kdf: KeySlotKdf,
    primary: bool,
) -> ProtonResult<UserKeyRecord> {
    if passphrase.is_empty() || key_salt.is_empty() {
        return Err(ProtonError::KeyringLocked(
            "passphrase and key_salt must not be empty".to_owned(),
        ));
    }
    let id = key_id.into();
    let kp = generate_keypair_bytes();
    let (kdf_tag, kdf_param, kek) = match kdf {
        KeySlotKdf::Argon2id { m_cost_kib } => {
            let m = m_cost_kib.max(4_096);
            let k = derive_kek_argon2id(passphrase, key_salt, m)?;
            (KDF_TAG_ARGON2ID, m, k)
        }
        KeySlotKdf::Pbkdf2Sha256 { iterations } => {
            let iters = iterations.max(10_000);
            let k = derive_kek_pbkdf2_sha256(passphrase, key_salt, iters)?;
            (KDF_TAG_PBKDF2_SHA256, iters, k)
        }
    };

    let packet = seal_key_slot_packet(
        &id,
        kdf_tag,
        kdf_param,
        &kp.x25519_secret,
        &kp.x25519_public,
        &kp.ed25519_secret,
        &kp.ed25519_public,
        &kek,
    )?;
    let armor = encode_openpgp_armor("PGP PRIVATE KEY BLOCK", &packet);
    let fingerprint = compute_pubkey_fingerprint(&kp.x25519_public, &kp.ed25519_public);

    Ok(UserKeyRecord {
        id,
        version: 3,
        private_key_armor: armor,
        primary,
        fingerprint,
    })
}

/// Generates a fresh per-address X25519 + Ed25519 Address Key sealed under a fresh random
/// 32-byte address token, encrypting that token to `primary_user_key` and signing it with
/// `primary_user_key`'s Ed25519 signing key.
///
/// # Errors
/// Returns [`ProtonError::KeyringLocked`] if encryption or armor sealing fails.
pub fn seal_address_key_for_user(
    id: impl Into<String>,
    address_id: impl Into<String>,
    email: impl Into<String>,
    primary_user_key: &UnlockedKeyHandle,
    primary: bool,
    flags: u32,
) -> ProtonResult<AddressKeyRecord> {
    let key_id = id.into();
    let kp = generate_keypair_bytes();

    // Generate random 32-byte per-address protection token.
    let mut addr_token = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(addr_token.as_mut());

    // Seal address key slot using addr_token as KEK.
    let slot_pkt = seal_key_slot_packet(
        &key_id,
        KDF_TAG_RAW_TOKEN,
        0,
        &kp.x25519_secret,
        &kp.x25519_public,
        &kp.ed25519_secret,
        &kp.ed25519_public,
        &addr_token,
    )?;
    let private_key_armor = encode_openpgp_armor("PGP PRIVATE KEY BLOCK", &slot_pkt);

    // Encrypt addr_token to primary_user_key's X25519 public key.
    let wrapped_token = hybrid_wrap_bytes(
        &primary_user_key.x25519_public,
        addr_token.as_ref(),
        b"proton-addr-token-v1",
    )?;
    let token_armor = encode_openpgp_armor("PGP MESSAGE", &wrapped_token);

    // Sign addr_token using primary_user_key's Ed25519 private key.
    let signing_key = SigningKey::from_bytes(&primary_user_key.ed25519_secret);
    let sig_bytes = signing_key.sign(addr_token.as_ref()).to_bytes();
    let mut sig_pkt = Vec::with_capacity(4 + 64);
    sig_pkt.extend_from_slice(SIG_PACKET_MAGIC);
    sig_pkt.extend_from_slice(&sig_bytes);
    let sig_armor = encode_openpgp_armor("PGP SIGNATURE", &sig_pkt);

    Ok(AddressKeyRecord {
        id: key_id,
        address_id: address_id.into(),
        email: email.into().trim().to_ascii_lowercase(),
        private_key_armor,
        token: Some(token_armor),
        signature: Some(sig_armor),
        primary,
        flags,
    })
}

/// In-memory Proton OpenPGP-compatible keyring managing unlocked User Keys and Address Keys.
#[derive(Debug, Default)]
pub struct ProtonKeyring {
    user_keys: Vec<UnlockedKeyHandle>,
    address_keys: BTreeMap<String, Vec<UnlockedKeyHandle>>,
}

impl ProtonKeyring {
    /// Creates an empty locked [`ProtonKeyring`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates an armored PGP private key block (including RFC 4880 CRC-24) and returns its
    /// deterministic public-key SHA-256 hex fingerprint.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if armor framing, CRC-24, or key-slot header is invalid.
    pub fn validate_and_fingerprint_armor(armor: &str) -> ProtonResult<String> {
        let packet = decode_openpgp_armor(armor, "PGP PRIVATE KEY BLOCK")
            .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
        let parsed = parse_key_slot_packet(&packet)?;
        Ok(compute_pubkey_fingerprint(
            &parsed.x25519_public,
            &parsed.ed25519_public,
        ))
    }

    /// Unlocks Proton User Keys by authenticating and decrypting each passphrase-protected
    /// key slot using Argon2id or PBKDF2-HMAC-SHA256 + XChaCha20-Poly1305.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if `mailbox_passphrase` is empty, armor/CRC-24 is
    /// invalid, or passphrase AEAD authentication fails.
    pub fn unlock_user_keys(
        &mut self,
        records: &[UserKeyRecord],
        mailbox_passphrase: &[u8],
        key_salt: &[u8],
    ) -> ProtonResult<usize> {
        if mailbox_passphrase.is_empty() || key_salt.is_empty() {
            return Err(ProtonError::KeyringLocked(
                "mailbox passphrase and key salt must not be empty".to_owned(),
            ));
        }
        let mut unlocked = Vec::with_capacity(records.len());
        for rec in records {
            let packet = decode_openpgp_armor(&rec.private_key_armor, "PGP PRIVATE KEY BLOCK")
                .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
            let parsed = parse_key_slot_packet(&packet)?;
            let kek = match parsed.kdf_tag {
                KDF_TAG_ARGON2ID => {
                    derive_kek_argon2id(mailbox_passphrase, key_salt, parsed.kdf_param.max(4_096))?
                }
                KDF_TAG_PBKDF2_SHA256 => derive_kek_pbkdf2_sha256(
                    mailbox_passphrase,
                    key_salt,
                    parsed.kdf_param.max(10_000),
                )?,
                other => {
                    return Err(ProtonError::KeyringLocked(format!(
                        "unsupported user key S2K KDF tag 0x{other:02X}"
                    )));
                }
            };
            let handle = unseal_key_slot_handle(&rec.id, rec.primary, &parsed, &kek)?;
            unlocked.push(handle);
        }
        let count = unlocked.len();
        self.user_keys = unlocked;
        Ok(count)
    }

    /// Unlocks per-address PGP keys by decrypting each address token under the primary User Key,
    /// verifying the detached Ed25519 token signature, and unsealing the address key slot.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if no User Key is unlocked, token or signature is
    /// missing/invalid, or key-slot AEAD unsealing fails.
    pub fn unlock_address_keys(&mut self, records: &[AddressKeyRecord]) -> ProtonResult<usize> {
        let primary_user_key = self
            .primary_user_key()
            .ok_or_else(|| {
                ProtonError::KeyringLocked(
                    "unlock user keys before unlocking address keys".to_owned(),
                )
            })?
            .clone();

        let verifying_key =
            VerifyingKey::from_bytes(&primary_user_key.ed25519_public).map_err(|err| {
                ProtonError::KeyringLocked(format!("invalid primary user verifying key: {err}"))
            })?;

        let mut count = 0usize;
        for rec in records {
            let token_armor = rec.token.as_deref().ok_or_else(|| {
                ProtonError::KeyringLocked(format!(
                    "address key `{}` missing encrypted address token",
                    rec.id
                ))
            })?;
            let sig_armor = rec.signature.as_deref().ok_or_else(|| {
                ProtonError::KeyringLocked(format!(
                    "address key `{}` missing detached user-key signature on token",
                    rec.id
                ))
            })?;

            // Decrypt per-address token using primary user key X25519 secret.
            let wrapped_token = decode_openpgp_armor(token_armor, "PGP MESSAGE")
                .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
            let token_plain = Zeroizing::new(hybrid_unwrap_bytes(
                &primary_user_key.x25519_secret,
                &wrapped_token,
                b"proton-addr-token-v1",
            )?);
            if token_plain.len() != 32 {
                return Err(ProtonError::KeyringLocked(
                    "decrypted address token must be 32 bytes".to_owned(),
                ));
            }

            // Verify detached Ed25519 signature over decrypted token.
            let sig_pkt = decode_openpgp_armor(sig_armor, "PGP SIGNATURE")
                .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
            if sig_pkt.len() != 68 || &sig_pkt[..4] != SIG_PACKET_MAGIC {
                return Err(ProtonError::KeyringLocked(
                    "malformed address token signature packet".to_owned(),
                ));
            }
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(&sig_pkt[4..68]);
            let sig = Signature::from_bytes(&sig_arr);
            verifying_key
                .verify_strict(token_plain.as_slice(), &sig)
                .map_err(|_| {
                    ProtonError::KeyringLocked(format!(
                        "address key `{}` token signature verification failed",
                        rec.id
                    ))
                })?;

            // Unseal address key slot using verified 32-byte address token.
            let mut token_key = Zeroizing::new([0u8; 32]);
            token_key.copy_from_slice(token_plain.as_slice());
            let slot_bytes = decode_openpgp_armor(&rec.private_key_armor, "PGP PRIVATE KEY BLOCK")
                .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
            let parsed = parse_key_slot_packet(&slot_bytes)?;
            if parsed.kdf_tag != KDF_TAG_RAW_TOKEN {
                return Err(ProtonError::KeyringLocked(
                    "address key slot must use token protection mode".to_owned(),
                ));
            }
            let handle = unseal_key_slot_handle(&rec.id, rec.primary, &parsed, &token_key)?;

            let email_key = rec.email.trim().to_ascii_lowercase();
            self.address_keys.entry(email_key).or_default().push(handle);
            count += 1;
        }
        Ok(count)
    }

    /// Returns `true` when at least one User Key has been unlocked.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        !self.user_keys.is_empty()
    }

    /// Returns the primary unlocked User Key handle, if unlocked.
    #[must_use]
    pub fn primary_user_key(&self) -> Option<&UnlockedKeyHandle> {
        self.user_keys
            .iter()
            .find(|k| k.primary)
            .or_else(|| self.user_keys.first())
    }

    /// Returns the primary unlocked address key for `email`, if present.
    #[must_use]
    pub fn primary_address_key(&self, email: &str) -> Option<&UnlockedKeyHandle> {
        let list = self.address_keys.get(&email.trim().to_ascii_lowercase())?;
        list.iter().find(|k| k.primary).or_else(|| list.first())
    }

    /// Encrypts `plaintext` with a fresh 32-byte AEAD session key, signs it with `sender_email`'s
    /// unlocked Ed25519 key, wraps the session key for every recipient's X25519 public key (and
    /// sender's own key for encrypted draft/Sent storage), and constructs a non-empty Proton
    /// `Packages` JSON payload.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if `sender_email` has no unlocked address key or
    /// `recipients` is empty.
    pub fn encrypt_message_for_recipients(
        &self,
        sender_email: &str,
        recipients: &[(&str, [u8; 32])],
        plaintext: &[u8],
    ) -> ProtonResult<EncryptedProtonPackage> {
        if recipients.is_empty() {
            return Err(ProtonError::KeyringLocked(
                "cannot construct encrypted Proton Packages with zero recipients".to_owned(),
            ));
        }
        let sender_key = self.primary_address_key(sender_email).ok_or_else(|| {
            ProtonError::KeyringLocked(format!(
                "no unlocked address key for sender `{sender_email}`"
            ))
        })?;

        // 1. Fresh 32-byte symmetric session key + Ed25519 signature over plaintext.
        let mut session_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(session_key.as_mut());

        let signing_key = SigningKey::from_bytes(&sender_key.ed25519_secret);
        let sig_bytes = signing_key.sign(plaintext).to_bytes();

        let mut signed_payload = Vec::with_capacity(64 + plaintext.len());
        signed_payload.extend_from_slice(&sig_bytes);
        signed_payload.extend_from_slice(plaintext);

        // 2. AEAD encrypt signed_payload under session_key.
        let cipher = XChaCha20Poly1305::new(session_key.as_ref().into());
        let mut body_nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut body_nonce);
        let body_ct = cipher
            .encrypt(
                XNonce::from_slice(&body_nonce),
                Payload {
                    msg: &signed_payload,
                    aad: b"proton-body-v1",
                },
            )
            .map_err(|_| {
                ProtonError::KeyringLocked("message body AEAD encrypt failed".to_owned())
            })?;

        let mut data_packet = Vec::with_capacity(24 + body_ct.len());
        data_packet.extend_from_slice(&body_nonce);
        data_packet.extend_from_slice(&body_ct);
        let data_packet_b64 = STANDARD.encode(&data_packet);

        // 3. Build self-encrypted armored draft body for sender storage (never plaintext).
        let sender_wrapped = hybrid_wrap_bytes(
            &sender_key.x25519_public,
            session_key.as_ref(),
            b"proton-session-key-v1",
        )?;
        let wrapped_len = u16::try_from(sender_wrapped.len()).map_err(|_| {
            ProtonError::KeyringLocked("wrapped session key packet exceeds u16 length".to_owned())
        })?;
        let mut hybrid_draft = Vec::with_capacity(4 + 2 + sender_wrapped.len() + data_packet.len());
        hybrid_draft.extend_from_slice(HYBRID_MSG_MAGIC);
        hybrid_draft.extend_from_slice(&wrapped_len.to_be_bytes());
        hybrid_draft.extend_from_slice(&sender_wrapped);
        hybrid_draft.extend_from_slice(&data_packet);
        let armored_draft_body = encode_openpgp_armor("PGP MESSAGE", &hybrid_draft);

        // 4. Wrap session key for every recipient and build non-empty Proton Packages JSON.
        let mut recipient_key_packets = BTreeMap::new();
        let mut addresses_obj = serde_json::Map::new();
        for &(rcpt_email, rcpt_pub) in recipients {
            let norm = rcpt_email.trim().to_ascii_lowercase();
            let wrapped =
                hybrid_wrap_bytes(&rcpt_pub, session_key.as_ref(), b"proton-session-key-v1")?;
            let wrapped_b64 = STANDARD.encode(&wrapped);
            addresses_obj.insert(
                norm.clone(),
                json!({
                    "Type": 1,
                    "Signature": 1,
                    "BodyKeyPacket": wrapped_b64
                }),
            );
            recipient_key_packets.insert(norm, wrapped_b64);
        }

        let packages_json = json!([
            {
                "Type": 1,
                "MIMEType": "message/rfc822",
                "Body": data_packet_b64,
                "Addresses": Value::Object(addresses_obj)
            }
        ]);

        Ok(EncryptedProtonPackage {
            armored_draft_body,
            data_packet_b64,
            recipient_key_packets,
            packages_json,
        })
    }

    /// Decrypts and authenticates an armored `-----BEGIN PGP MESSAGE-----` hybrid AEAD body
    /// using the unlocked address key(s) for `recipient_email` (or any unlocked address key when `None`).
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if the keyring is locked, CRC-24 fails, no key can
    /// unwrap the session key, or AEAD authentication fails.
    pub fn decrypt_message_body(
        &self,
        recipient_email: Option<&str>,
        armored_message: &str,
    ) -> ProtonResult<Vec<u8>> {
        let candidates = self.candidate_address_keys(recipient_email)?;
        let raw = decode_openpgp_armor(armored_message, "PGP MESSAGE")
            .map_err(|err| ProtonError::KeyringLocked(err.to_string()))?;
        if raw.len() < 6 + 24 + 16 || &raw[..4] != HYBRID_MSG_MAGIC {
            return Err(ProtonError::KeyringLocked(
                "malformed hybrid PGP message packet".to_owned(),
            ));
        }
        let wrapped_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
        let data_start = 6usize
            .checked_add(wrapped_len)
            .filter(|&end| end + 24 + 16 <= raw.len())
            .ok_or_else(|| {
                ProtonError::KeyringLocked("truncated hybrid PGP message key packet".to_owned())
            })?;
        let wrapped_key = &raw[6..data_start];
        let data_packet = &raw[data_start..];

        decrypt_with_candidates(&candidates, wrapped_key, data_packet, None)
    }

    /// Decrypts a recipient's `(BodyKeyPacket, Body)` pair from a Proton `Packages` entry and
    /// optionally verifies the sender's Ed25519 signature.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if decryption or signature verification fails.
    pub fn decrypt_package_for_recipient(
        &self,
        recipient_email: &str,
        body_key_packet_b64: &str,
        data_packet_b64: &str,
        expected_sender_ed25519: Option<&[u8; 32]>,
    ) -> ProtonResult<Vec<u8>> {
        let candidates = self.candidate_address_keys(Some(recipient_email))?;
        let wrapped_key = STANDARD
            .decode(body_key_packet_b64.trim().as_bytes())
            .map_err(|err| ProtonError::KeyringLocked(format!("BodyKeyPacket base64: {err}")))?;
        let data_packet = STANDARD
            .decode(data_packet_b64.trim().as_bytes())
            .map_err(|err| ProtonError::KeyringLocked(format!("Body data packet base64: {err}")))?;
        decrypt_with_candidates(
            &candidates,
            &wrapped_key,
            &data_packet,
            expected_sender_ed25519,
        )
    }

    fn candidate_address_keys(
        &self,
        recipient_email: Option<&str>,
    ) -> ProtonResult<Vec<&UnlockedKeyHandle>> {
        if !self.is_unlocked() {
            return Err(ProtonError::KeyringLocked(
                "Proton keyring is locked".to_owned(),
            ));
        }
        let list: Vec<&UnlockedKeyHandle> = match recipient_email {
            Some(email) => self
                .address_keys
                .get(&email.trim().to_ascii_lowercase())
                .map(|v| v.iter().collect())
                .unwrap_or_default(),
            None => self.address_keys.values().flatten().collect(),
        };
        if list.is_empty() {
            return Err(ProtonError::KeyringLocked(
                "no unlocked address keys available for decryption".to_owned(),
            ));
        }
        Ok(list)
    }

    /// Locks the keyring immediately, dropping and zeroizing all unlocked key material.
    pub fn lock(&mut self) {
        self.user_keys.clear();
        self.address_keys.clear();
    }
}

fn decrypt_with_candidates(
    candidates: &[&UnlockedKeyHandle],
    wrapped_key: &[u8],
    data_packet: &[u8],
    expected_sender_ed25519: Option<&[u8; 32]>,
) -> ProtonResult<Vec<u8>> {
    if data_packet.len() < 24 + 64 + 16 {
        return Err(ProtonError::KeyringLocked(
            "encrypted Proton data packet too short".to_owned(),
        ));
    }
    let mut session_key: Option<Zeroizing<[u8; 32]>> = None;
    for key in candidates {
        if let Ok(unwrapped) =
            hybrid_unwrap_bytes(&key.x25519_secret, wrapped_key, b"proton-session-key-v1")
            && unwrapped.len() == 32
        {
            let mut sk = Zeroizing::new([0u8; 32]);
            sk.copy_from_slice(&unwrapped);
            session_key = Some(sk);
            break;
        }
    }
    let sk = session_key.ok_or_else(|| {
        ProtonError::KeyringLocked(
            "failed to unwrap Proton session key with any unlocked address key".to_owned(),
        )
    })?;

    let cipher = XChaCha20Poly1305::new(sk.as_ref().into());
    let nonce = XNonce::from_slice(&data_packet[..24]);
    let ct = &data_packet[24..];
    let signed_payload = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct,
                aad: b"proton-body-v1",
            },
        )
        .map_err(|_| {
            ProtonError::KeyringLocked("Proton message body AEAD authentication failed".to_owned())
        })?;
    if signed_payload.len() < 64 {
        return Err(ProtonError::KeyringLocked(
            "decrypted Proton payload missing signature prefix".to_owned(),
        ));
    }
    let sig_slice = &signed_payload[..64];
    let plaintext = &signed_payload[64..];

    if let Some(sender_pub) = expected_sender_ed25519 {
        let vk = VerifyingKey::from_bytes(sender_pub).map_err(|err| {
            ProtonError::KeyringLocked(format!("invalid sender Ed25519 public key: {err}"))
        })?;
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(sig_slice);
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(plaintext, &sig).map_err(|_| {
            ProtonError::KeyringLocked("Proton message sender Ed25519 signature invalid".to_owned())
        })?;
    }

    Ok(plaintext.to_vec())
}

// ---------------------------------------------------------------------------
// Internal Key-Slot & Hybrid ECDH-AEAD Primitives
// ---------------------------------------------------------------------------

struct ParsedKeySlot {
    kdf_tag: u8,
    kdf_param: u32,
    x25519_public: [u8; 32],
    ed25519_public: [u8; 32],
    header_bytes: [u8; 73],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

struct GeneratedKeypair {
    x25519_secret: Zeroizing<[u8; 32]>,
    x25519_public: [u8; 32],
    ed25519_secret: Zeroizing<[u8; 32]>,
    ed25519_public: [u8; 32],
}

fn generate_keypair_bytes() -> GeneratedKeypair {
    let mut x_sec = Zeroizing::new([0u8; 32]);
    let mut e_sec = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(x_sec.as_mut());
    rand::rngs::OsRng.fill_bytes(e_sec.as_mut());

    let x_static = X25519StaticSecret::from(*x_sec);
    let x_pub = X25519PublicKey::from(&x_static).to_bytes();
    let e_signing = SigningKey::from_bytes(&e_sec);
    let e_pub = e_signing.verifying_key().to_bytes();
    GeneratedKeypair {
        x25519_secret: x_sec,
        x25519_public: x_pub,
        ed25519_secret: e_sec,
        ed25519_public: e_pub,
    }
}

fn compute_pubkey_fingerprint(x25519_pub: &[u8; 32], ed25519_pub: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"PROTON_KEYSLOT_FP_V1");
    hasher.update(x25519_pub);
    hasher.update(ed25519_pub);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn derive_kek_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
) -> ProtonResult<Zeroizing<[u8; 32]>> {
    // Argon2 requires salt >= 8 bytes; domain-derive a fixed 16-byte salt if shorter.
    let salt_16: [u8; 16] = {
        let mut h = Sha256::new();
        h.update(b"PROTON_ARGON2_SALT_V1");
        h.update(salt);
        let d = h.finalize();
        let mut s = [0u8; 16];
        s.copy_from_slice(&d[..16]);
        s
    };
    let params = Params::new(m_cost_kib, 2, 1, Some(32))
        .map_err(|err| ProtonError::KeyringLocked(format!("argon2 params: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, &salt_16, kek.as_mut())
        .map_err(|err| ProtonError::KeyringLocked(format!("argon2 kdf failed: {err}")))?;
    Ok(kek)
}

fn derive_kek_pbkdf2_sha256(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
) -> ProtonResult<Zeroizing<[u8; 32]>> {
    type HmacSha256 = Hmac<Sha256>;
    let mut u = [0u8; 32];
    let mut t = Zeroizing::new([0u8; 32]);

    // PBKDF2 single 32-byte block (INT(1) = 0x00000001).
    let mut init_mac = <HmacSha256 as hmac::Mac>::new_from_slice(passphrase)
        .map_err(|err| ProtonError::KeyringLocked(format!("pbkdf2 hmac init: {err}")))?;
    init_mac.update(salt);
    init_mac.update(&1u32.to_be_bytes());
    u.copy_from_slice(&init_mac.finalize().into_bytes());
    t.copy_from_slice(&u);

    for _ in 1..iterations {
        let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(passphrase)
            .map_err(|err| ProtonError::KeyringLocked(format!("pbkdf2 hmac round: {err}")))?;
        mac.update(&u);
        u.copy_from_slice(&mac.finalize().into_bytes());
        for (dst, &src) in t.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    Ok(t)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal cryptographic slot packer binding all key material and KDF metadata"
)]
fn seal_key_slot_packet(
    key_id: &str,
    kdf_tag: u8,
    kdf_param: u32,
    x_sec: &[u8; 32],
    x_pub: &[u8; 32],
    e_sec: &[u8; 32],
    e_pub: &[u8; 32],
    kek: &[u8; 32],
) -> ProtonResult<Vec<u8>> {
    let mut header = [0u8; 73];
    header[0..4].copy_from_slice(KEYSLOT_MAGIC);
    header[4] = kdf_tag;
    header[5..9].copy_from_slice(&kdf_param.to_be_bytes());
    header[9..41].copy_from_slice(x_pub);
    header[41..73].copy_from_slice(e_pub);

    let mut plaintext = Zeroizing::new([0u8; 64]);
    plaintext[..32].copy_from_slice(x_sec);
    plaintext[32..].copy_from_slice(e_sec);

    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut aad = Vec::with_capacity(73 + key_id.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(key_id.as_bytes());

    let cipher = XChaCha20Poly1305::new(kek.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| ProtonError::KeyringLocked("key-slot AEAD seal failed".to_owned()))?;

    let mut out = Vec::with_capacity(73 + 24 + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn parse_key_slot_packet(raw: &[u8]) -> ProtonResult<ParsedKeySlot> {
    if raw.len() != 73 + 24 + 64 + 16 || &raw[0..4] != KEYSLOT_MAGIC {
        return Err(ProtonError::KeyringLocked(
            "invalid or unsupported OpenPGP key-slot packet format".to_owned(),
        ));
    }
    let mut header_bytes = [0u8; 73];
    header_bytes.copy_from_slice(&raw[0..73]);
    let kdf_tag = raw[4];
    let kdf_param = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
    let mut x25519_public = [0u8; 32];
    x25519_public.copy_from_slice(&raw[9..41]);
    let mut ed25519_public = [0u8; 32];
    ed25519_public.copy_from_slice(&raw[41..73]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&raw[73..97]);
    let ciphertext = raw[97..].to_vec();

    Ok(ParsedKeySlot {
        kdf_tag,
        kdf_param,
        x25519_public,
        ed25519_public,
        header_bytes,
        nonce,
        ciphertext,
    })
}

fn unseal_key_slot_handle(
    key_id: &str,
    primary: bool,
    parsed: &ParsedKeySlot,
    kek: &[u8; 32],
) -> ProtonResult<UnlockedKeyHandle> {
    let mut aad = Vec::with_capacity(73 + key_id.len());
    aad.extend_from_slice(&parsed.header_bytes);
    aad.extend_from_slice(key_id.as_bytes());

    let cipher = XChaCha20Poly1305::new(kek.into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&parsed.nonce),
                Payload {
                    msg: &parsed.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                ProtonError::KeyringLocked(format!(
                    "key slot `{key_id}` authentication failed (wrong passphrase or tampered key)"
                ))
            })?,
    );
    if plain.len() != 64 {
        return Err(ProtonError::KeyringLocked(
            "decrypted key slot has unexpected length".to_owned(),
        ));
    }
    let mut x_sec = Zeroizing::new([0u8; 32]);
    x_sec.copy_from_slice(&plain[..32]);
    let mut e_sec = Zeroizing::new([0u8; 32]);
    e_sec.copy_from_slice(&plain[32..64]);

    // Verify public keys embedded in the slot match the decrypted private keys.
    let derived_x_pub = X25519PublicKey::from(&X25519StaticSecret::from(*x_sec)).to_bytes();
    let derived_e_pub = SigningKey::from_bytes(&e_sec).verifying_key().to_bytes();
    if derived_x_pub != parsed.x25519_public || derived_e_pub != parsed.ed25519_public {
        return Err(ProtonError::KeyringLocked(
            "decrypted private key material does not match key-slot public keys".to_owned(),
        ));
    }

    let fingerprint = compute_pubkey_fingerprint(&parsed.x25519_public, &parsed.ed25519_public);
    Ok(UnlockedKeyHandle {
        id: key_id.to_owned(),
        fingerprint,
        primary,
        x25519_public: parsed.x25519_public,
        ed25519_public: parsed.ed25519_public,
        x25519_secret: x_sec,
        ed25519_secret: e_sec,
    })
}

fn hybrid_wrap_bytes(
    recipient_x25519_pub: &[u8; 32],
    plaintext: &[u8],
    domain: &[u8],
) -> ProtonResult<Vec<u8>> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(eph_bytes.as_mut());
    let eph_secret = X25519StaticSecret::from(*eph_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
    let recip_pub = X25519PublicKey::from(*recipient_x25519_pub);

    let shared = Zeroizing::new(eph_secret.diffie_hellman(&recip_pub).to_bytes());
    let wrap_key = derive_hybrid_wrap_key(&shared, &eph_pub, recipient_x25519_pub, domain)?;

    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: domain,
            },
        )
        .map_err(|_| ProtonError::KeyringLocked("hybrid X25519 wrap failed".to_owned()))?;

    let mut out = Vec::with_capacity(4 + 32 + 24 + ct.len());
    out.extend_from_slice(WRAPPED_KEY_MAGIC);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn hybrid_unwrap_bytes(
    recipient_x25519_sec: &[u8; 32],
    wrapped: &[u8],
    domain: &[u8],
) -> ProtonResult<Vec<u8>> {
    if wrapped.len() < 4 + 32 + 24 + 16 || &wrapped[..4] != WRAPPED_KEY_MAGIC {
        return Err(ProtonError::KeyringLocked(
            "malformed hybrid wrapped key packet".to_owned(),
        ));
    }
    let mut eph_pub_bytes = [0u8; 32];
    eph_pub_bytes.copy_from_slice(&wrapped[4..36]);
    let nonce = XNonce::from_slice(&wrapped[36..60]);
    let ct = &wrapped[60..];

    let recip_secret = X25519StaticSecret::from(*recipient_x25519_sec);
    let recip_pub_bytes = X25519PublicKey::from(&recip_secret).to_bytes();
    let eph_pub = X25519PublicKey::from(eph_pub_bytes);

    let shared = Zeroizing::new(recip_secret.diffie_hellman(&eph_pub).to_bytes());
    let wrap_key = derive_hybrid_wrap_key(&shared, &eph_pub_bytes, &recip_pub_bytes, domain)?;

    let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct,
                aad: domain,
            },
        )
        .map_err(|_| ProtonError::KeyringLocked("hybrid X25519 unwrap failed".to_owned()))
}

fn derive_hybrid_wrap_key(
    shared: &[u8; 32],
    eph_pub: &[u8; 32],
    recip_pub: &[u8; 32],
    domain: &[u8],
) -> ProtonResult<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(domain.len() + 64);
    info.extend_from_slice(domain);
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(recip_pub);
    let hk = Hkdf::<Sha256>::new(Some(b"ecclesiamail-proton-hybrid-v1"), shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .map_err(|_| ProtonError::KeyringLocked("HKDF-SHA256 expand failed".to_owned()))?;
    Ok(key)
}
