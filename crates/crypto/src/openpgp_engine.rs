//! Pure-Rust OpenPGP (RFC 4880 / RFC 6637 / RFC 9580) decryption, encryption, key unlocking,
//! and signature verification backed by [`pgp`] (rPGP, zero C dependencies).
//!
//! Shared across:
//! - Bridgeless Proton Direct (`crates/protocols/src/proton`) for unlocking User Keys and
//!   Address Keys (`Token` decryption + signature verification) and decrypting/encrypting
//!   Proton Mail messages natively without Proton Mail Bridge.
//! - Standard OpenPGP/MIME (`multipart/encrypted`, `multipart/signed`) and inline PGP messages
//!   in `crates/app/src/crypto_bridge.rs`.

use std::fmt;
use std::io::Read as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, EncryptionCaps,
    KeyType, Message, MessageBuilder, RawSessionKey, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{PacketTrait as _, PublicKeyEncryptedSessionKey};
use pgp::types::{CompressionAlgorithm, KeyDetails as _, Password, VerifyingKey};
use rand::RngCore as _;
use zeroize::Zeroizing;

use crate::pgp_smime::CryptoMessageError;

/// Maximum decompressed OpenPGP message body read into memory (64 MiB anti-zip-bomb guard).
const MAX_DECRYPTED_OPENPGP_BYTES: usize = 64 * 1024 * 1024;

/// Maximum nested OpenPGP compression layers unwrapped during decryption.
const MAX_COMPRESSION_DEPTH: usize = 8;

/// Verified, unlocked OpenPGP secret key handle holding its zeroized passphrase in memory.
#[derive(Clone)]
pub struct OpenPgpSecretKeyHandle {
    key: SignedSecretKey,
    passphrase: Zeroizing<Vec<u8>>,
    fingerprint_hex: String,
    user_ids: Vec<String>,
}

impl fmt::Debug for OpenPgpSecretKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenPgpSecretKeyHandle")
            .field("fingerprint_hex", &self.fingerprint_hex)
            .field("user_ids", &self.user_ids)
            .field("subkey_count", &self.key.secret_subkeys.len())
            .field("passphrase", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl OpenPgpSecretKeyHandle {
    fn pgp_password(&self) -> Password {
        if self.passphrase.is_empty() {
            Password::empty()
        } else {
            Password::from(self.passphrase.as_slice())
        }
    }
    /// Returns the lowercase hex OpenPGP primary key fingerprint.
    #[must_use]
    pub fn fingerprint_hex(&self) -> &str {
        &self.fingerprint_hex
    }

    /// Returns all User ID strings embedded in this key certificate.
    #[must_use]
    pub fn user_ids(&self) -> &[String] {
        &self.user_ids
    }

    /// Returns the first User ID string if present.
    #[must_use]
    pub fn primary_user_id(&self) -> Option<&str> {
        self.user_ids.first().map(String::as_str)
    }

    /// Extracts the corresponding public certificate handle without any secret key material.
    #[must_use]
    pub fn to_public_handle(&self) -> OpenPgpPublicKeyHandle {
        let pub_key = self.key.to_public_key();
        OpenPgpPublicKeyHandle {
            fingerprint_hex: self.fingerprint_hex.clone(),
            user_ids: self.user_ids.clone(),
            key: pub_key,
        }
    }
}

/// Parsed OpenPGP public key certificate handle ready for signature verification and encryption.
#[derive(Clone)]
pub struct OpenPgpPublicKeyHandle {
    key: SignedPublicKey,
    fingerprint_hex: String,
    user_ids: Vec<String>,
}

impl fmt::Debug for OpenPgpPublicKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenPgpPublicKeyHandle")
            .field("fingerprint_hex", &self.fingerprint_hex)
            .field("user_ids", &self.user_ids)
            .field("subkey_count", &self.key.public_subkeys.len())
            .finish_non_exhaustive()
    }
}

impl OpenPgpPublicKeyHandle {
    /// Returns the lowercase hex OpenPGP primary key fingerprint.
    #[must_use]
    pub fn fingerprint_hex(&self) -> &str {
        &self.fingerprint_hex
    }

    /// Returns all User ID strings embedded in this public key certificate.
    #[must_use]
    pub fn user_ids(&self) -> &[String] {
        &self.user_ids
    }

    /// Returns the first User ID string if present.
    #[must_use]
    pub fn primary_user_id(&self) -> Option<&str> {
        self.user_ids.first().map(String::as_str)
    }
}

/// Result of decrypting an armored or binary OpenPGP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedOpenPgpMessage {
    /// Decrypted plaintext bytes (UTF-8 HTML/plain text or nested MIME entity).
    pub plaintext: Vec<u8>,
    /// Whether the decrypted message carried at least one OpenPGP signature packet.
    pub was_signed: bool,
    /// Lowercase hex primary fingerprint of the matching trusted verifier key, if verified.
    pub verified_signer_fingerprint: Option<String>,
    /// First User ID of the matching trusted verifier key, if verified.
    pub verified_signer_user_id: Option<String>,
}

/// Split AES-256 OpenPGP encryption output separating the raw SEIPDv1 encrypted data packet from
/// its session key so per-recipient PKESK packets or Proton `ClearScheme` `BodyKey` envelopes can
/// be constructed independently.
#[derive(Clone)]
pub struct SplitEncryptedOpenPgp {
    /// Raw 32-byte AES-256 session key (zeroized on drop).
    pub session_key: Zeroizing<[u8; 32]>,
    /// Standard Base64 encoding of [`Self::session_key`] (zeroized on drop).
    pub session_key_b64: Zeroizing<String>,
    /// Proton algorithm identifier (`"aes256"`).
    pub algorithm_name: &'static str,
    /// Raw Tag 18 SEIPDv1 `SymEncryptedProtectedData` packet bytes (zero ESK headers).
    pub data_packet: Vec<u8>,
    /// Standard Base64 encoding of [`Self::data_packet`].
    pub data_packet_b64: String,
}

impl fmt::Debug for SplitEncryptedOpenPgp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitEncryptedOpenPgp")
            .field("session_key", &"[REDACTED]")
            .field("algorithm_name", &self.algorithm_name)
            .field("data_packet_len", &self.data_packet.len())
            .finish_non_exhaustive()
    }
}

fn extract_user_ids_from_details(details: &pgp::composed::SignedKeyDetails) -> Vec<String> {
    details
        .users
        .iter()
        .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
        .collect()
}

/// Parses an ASCII-armored OpenPGP public key (`-----BEGIN PGP PUBLIC KEY BLOCK-----`).
///
/// # Errors
/// Returns [`CryptoMessageError::InvalidFormat`] if armor or OpenPGP packets are malformed.
pub fn parse_public_key_armored(
    armored: &str,
) -> Result<OpenPgpPublicKeyHandle, CryptoMessageError> {
    let (key, _headers) = SignedPublicKey::from_string(armored.trim()).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid OpenPGP public key: {err}"))
    })?;
    let fingerprint_hex = key.primary_key.fingerprint().to_string();
    let user_ids = extract_user_ids_from_details(&key.details);
    Ok(OpenPgpPublicKeyHandle {
        key,
        fingerprint_hex,
        user_ids,
    })
}

/// Parses and verifies unlocking an ASCII-armored OpenPGP secret key
/// (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) with `passphrase` (empty slice for unprotected keys).
///
/// Fails closed if `passphrase` cannot unlock the primary secret key or any encrypted decryption
/// subkey.
///
/// # Errors
/// Returns [`CryptoMessageError::InvalidFormat`] if the armor is malformed or
/// [`CryptoMessageError::VerificationFailed`] if `passphrase` does not unlock the secret key.
pub fn unlock_secret_key_armored(
    armored: &str,
    passphrase: &[u8],
) -> Result<OpenPgpSecretKeyHandle, CryptoMessageError> {
    let (key, _headers) = SignedSecretKey::from_string(armored.trim()).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid OpenPGP private key: {err}"))
    })?;
    let pw = if passphrase.is_empty() {
        Password::empty()
    } else {
        Password::from(passphrase)
    };

    // Verify primary key unlocks cleanly with `pw`.
    key.primary_key
        .unlock(&pw, |_, _| Ok(()))
        .map_err(|err| {
            CryptoMessageError::VerificationFailed(format!(
                "OpenPGP private key passphrase rejected: {err}"
            ))
        })?
        .map_err(|err| {
            CryptoMessageError::VerificationFailed(format!("OpenPGP key check failed: {err}"))
        })?;

    // Also verify encrypted secret subkeys unlock cleanly when present.
    for sub in &key.secret_subkeys {
        sub.key
            .unlock(&pw, |_, _| Ok(()))
            .map_err(|err| {
                CryptoMessageError::VerificationFailed(format!(
                    "OpenPGP secret subkey passphrase rejected: {err}"
                ))
            })?
            .map_err(|err| {
                CryptoMessageError::VerificationFailed(format!(
                    "OpenPGP subkey check failed: {err}"
                ))
            })?;
    }

    let fingerprint_hex = key.primary_key.fingerprint().to_string();
    let user_ids = extract_user_ids_from_details(&key.details);
    Ok(OpenPgpSecretKeyHandle {
        key,
        passphrase: Zeroizing::new(passphrase.to_vec()),
        fingerprint_hex,
        user_ids,
    })
}

/// Decrypts an ASCII-armored OpenPGP message (`-----BEGIN PGP MESSAGE-----`) using any matching
/// secret key in `secret_keys`, unwraps compressed layers safely within [`MAX_DECRYPTED_OPENPGP_BYTES`],
/// and verifies any embedded signature against `verify_pubkeys`.
///
/// # Errors
/// Returns [`CryptoMessageError`] if the message cannot be parsed, none of `secret_keys` can
/// decrypt the session key, decompression fails, or payload exceeds the 64 MiB safety limit.
pub fn decrypt_armored_message(
    armored: &str,
    secret_keys: &[OpenPgpSecretKeyHandle],
    verify_pubkeys: &[OpenPgpPublicKeyHandle],
) -> Result<DecryptedOpenPgpMessage, CryptoMessageError> {
    if secret_keys.is_empty() {
        return Err(CryptoMessageError::InvalidFormat(
            "no unlocked OpenPGP secret keys available for decryption".to_owned(),
        ));
    }

    let trimmed = armored.trim();
    let (msg, _headers) = Message::from_string(trimmed).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid OpenPGP message armor: {err}"))
    })?;

    decrypt_parsed_message(msg, secret_keys, verify_pubkeys)
}

/// Decrypts a raw binary OpenPGP packet stream (`PKESK... || SEIPD`) using any matching secret
/// key in `secret_keys` and verifies embedded signatures against `verify_pubkeys`.
///
/// # Errors
/// Returns [`CryptoMessageError`] if packet parsing, decryption, decompression, or size checks fail.
pub fn decrypt_binary_message(
    raw_packets: &[u8],
    secret_keys: &[OpenPgpSecretKeyHandle],
    verify_pubkeys: &[OpenPgpPublicKeyHandle],
) -> Result<DecryptedOpenPgpMessage, CryptoMessageError> {
    if secret_keys.is_empty() {
        return Err(CryptoMessageError::InvalidFormat(
            "no unlocked OpenPGP secret keys available for decryption".to_owned(),
        ));
    }
    let msg = Message::from_bytes(raw_packets).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid binary OpenPGP message: {err}"))
    })?;
    decrypt_parsed_message(msg, secret_keys, verify_pubkeys)
}

fn decrypt_parsed_message(
    msg: Message<'_>,
    secret_keys: &[OpenPgpSecretKeyHandle],
    verify_pubkeys: &[OpenPgpPublicKeyHandle],
) -> Result<DecryptedOpenPgpMessage, CryptoMessageError> {
    let mut current = if msg.is_encrypted() {
        let owned_passwords: Vec<Password> = secret_keys
            .iter()
            .map(OpenPgpSecretKeyHandle::pgp_password)
            .collect();
        let passwords: Vec<&Password> = owned_passwords.iter().collect();
        let keys: Vec<&SignedSecretKey> = secret_keys.iter().map(|h| &h.key).collect();
        msg.decrypt_with_keys(passwords, keys).map_err(|err| {
            CryptoMessageError::VerificationFailed(format!("OpenPGP decryption failed: {err}"))
        })?
    } else {
        msg
    };

    for _ in 0..MAX_COMPRESSION_DEPTH {
        if current.is_compressed() {
            current = current.decompress().map_err(|err| {
                CryptoMessageError::InvalidFormat(format!("OpenPGP decompression failed: {err}"))
            })?;
        } else {
            break;
        }
    }

    let was_signed = current.is_signed();

    // Bounded read (anti-zip-bomb guard): read at most MAX_DECRYPTED_OPENPGP_BYTES + 1 bytes.
    let mut plaintext = Vec::new();
    {
        let mut limited = (&mut current).take((MAX_DECRYPTED_OPENPGP_BYTES + 1) as u64);
        limited.read_to_end(&mut plaintext).map_err(|err| {
            CryptoMessageError::InvalidFormat(format!("OpenPGP plaintext read failed: {err}"))
        })?;
    }
    if plaintext.len() > MAX_DECRYPTED_OPENPGP_BYTES {
        return Err(CryptoMessageError::InvalidFormat(
            "decrypted OpenPGP message exceeded 64 MiB safety limit".to_owned(),
        ));
    }

    let mut verified_signer_fingerprint = None;
    let mut verified_signer_user_id = None;
    if was_signed && !verify_pubkeys.is_empty() {
        'outer: for pub_handle in verify_pubkeys {
            if current
                .verify(&pub_handle.key.primary_key as &dyn VerifyingKey)
                .is_ok()
            {
                verified_signer_fingerprint = Some(pub_handle.fingerprint_hex.clone());
                verified_signer_user_id = pub_handle.primary_user_id().map(str::to_owned);
                break 'outer;
            }
            for sub in &pub_handle.key.public_subkeys {
                if current.verify(&sub.key as &dyn VerifyingKey).is_ok() {
                    verified_signer_fingerprint = Some(pub_handle.fingerprint_hex.clone());
                    verified_signer_user_id = pub_handle.primary_user_id().map(str::to_owned);
                    break 'outer;
                }
            }
        }
    }

    Ok(DecryptedOpenPgpMessage {
        plaintext,
        was_signed,
        verified_signer_fingerprint,
        verified_signer_user_id,
    })
}

/// Verifies an ASCII-armored detached OpenPGP signature (`-----BEGIN PGP SIGNATURE-----`) over
/// `signed_bytes` against `verify_pubkeys`.
///
/// Returns `Ok(Some((fingerprint_hex, primary_user_id)))` when a key in `verify_pubkeys` verifies
/// the signature, `Ok(None)` if the signature is well-formed but no provided key verifies it, or
/// `Err` if the signature armor is malformed.
///
/// # Errors
/// Returns [`CryptoMessageError::InvalidFormat`] if `armored_sig` cannot be parsed.
pub fn verify_detached_signature_armored(
    signed_bytes: &[u8],
    armored_sig: &str,
    verify_pubkeys: &[OpenPgpPublicKeyHandle],
) -> Result<Option<(String, Option<String>)>, CryptoMessageError> {
    let (sig, _headers) = DetachedSignature::from_string(armored_sig.trim()).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid OpenPGP signature armor: {err}"))
    })?;

    // Check raw bytes first, then RFC 3156 CRLF-normalized bytes for text-mode signatures.
    let crlf_bytes = crate::pgp_smime::canonicalize_mime_crlf(signed_bytes);
    for candidate in [signed_bytes, crlf_bytes.as_slice()] {
        for pub_handle in verify_pubkeys {
            if sig.verify(&pub_handle.key.primary_key, candidate).is_ok() {
                return Ok(Some((
                    pub_handle.fingerprint_hex.clone(),
                    pub_handle.primary_user_id().map(str::to_owned),
                )));
            }
            for sub in &pub_handle.key.public_subkeys {
                if sig.verify(&sub.key, candidate).is_ok() {
                    return Ok(Some((
                        pub_handle.fingerprint_hex.clone(),
                        pub_handle.primary_user_id().map(str::to_owned),
                    )));
                }
            }
        }
    }

    Ok(None)
}

/// Parses and verifies an OpenPGP clearsigned message (`-----BEGIN PGP SIGNED MESSAGE-----`)
/// against `verify_pubkeys`, returning `(signed_text, Option<(fingerprint_hex, user_id)>)`.
///
/// # Errors
/// Returns [`CryptoMessageError::InvalidFormat`] if the clearsigned armor is malformed.
pub fn verify_clearsigned_message(
    armored: &str,
    verify_pubkeys: &[OpenPgpPublicKeyHandle],
) -> Result<(String, Option<(String, Option<String>)>), CryptoMessageError> {
    let (csf, _headers) = CleartextSignedMessage::from_string(armored.trim()).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("invalid OpenPGP clearsigned message: {err}"))
    })?;

    let signed_text = csf.signed_text();
    for pub_handle in verify_pubkeys {
        if csf.verify(&pub_handle.key.primary_key).is_ok() {
            return Ok((
                signed_text,
                Some((
                    pub_handle.fingerprint_hex.clone(),
                    pub_handle.primary_user_id().map(str::to_owned),
                )),
            ));
        }
        for sub in &pub_handle.key.public_subkeys {
            if csf.verify(&sub.key).is_ok() {
                return Ok((
                    signed_text,
                    Some((
                        pub_handle.fingerprint_hex.clone(),
                        pub_handle.primary_user_id().map(str::to_owned),
                    )),
                ));
            }
        }
    }

    Ok((signed_text, None))
}

/// Encrypts `plaintext` as an ASCII-armored OpenPGP SEIPDv1 AES-256 message for `recipients`
/// with optional embedded signature by `signer`.
///
/// # Errors
/// Returns [`CryptoMessageError`] if `recipients` is empty or encryption/signing fails.
pub fn encrypt_armored_message(
    plaintext: &[u8],
    recipients: &[OpenPgpPublicKeyHandle],
    signer: Option<&OpenPgpSecretKeyHandle>,
) -> Result<String, CryptoMessageError> {
    if recipients.is_empty() {
        return Err(CryptoMessageError::InvalidFormat(
            "at least one recipient OpenPGP public key is required".to_owned(),
        ));
    }
    let mut rng = rand::rngs::OsRng;
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder.compression(CompressionAlgorithm::ZLIB);

    if let Some(sig_key) = signer {
        builder.sign(
            &sig_key.key.primary_key,
            sig_key.pgp_password(),
            HashAlgorithm::Sha256,
        );
    }

    let mut encrypted_any = false;
    for rcpt in recipients {
        let mut rcpt_added = false;
        for sub in &rcpt.key.public_subkeys {
            if builder.encrypt_to_key(&mut rng, sub).is_ok() {
                rcpt_added = true;
                encrypted_any = true;
                break;
            }
        }
        if !rcpt_added
            && builder
                .encrypt_to_key(&mut rng, &rcpt.key.primary_key)
                .is_ok()
        {
            encrypted_any = true;
        }
    }
    if !encrypted_any {
        return Err(CryptoMessageError::InvalidFormat(
            "no recipient OpenPGP key supported encryption".to_owned(),
        ));
    }

    builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("OpenPGP encrypt failed: {err}")))
}

/// Encrypts `plaintext` into a standalone OpenPGP SEIPDv1 AES-256 data packet (with optional
/// embedded signature by `signer` and zero ESK headers) returning both the data packet and the
/// fresh 32-byte AES-256 session key for split-package transmission.
///
/// # Errors
/// Returns [`CryptoMessageError`] if session key binding or SEIPDv1 packet serialization fails.
pub fn encrypt_split_aes256_data_packet(
    plaintext: &[u8],
    signer: Option<&OpenPgpSecretKeyHandle>,
) -> Result<SplitEncryptedOpenPgp, CryptoMessageError> {
    let mut rng = rand::rngs::OsRng;
    let mut sk = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(sk.as_mut());

    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder
        .set_session_key(RawSessionKey::from(sk.as_slice()))
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("OpenPGP session key: {err}")))?;
    builder.compression(CompressionAlgorithm::ZLIB);
    if let Some(sig_key) = signer {
        builder.sign(
            &sig_key.key.primary_key,
            sig_key.pgp_password(),
            HashAlgorithm::Sha256,
        );
    }
    let data_packet = builder.to_vec(&mut rng).map_err(|err| {
        CryptoMessageError::InvalidFormat(format!("OpenPGP split encrypt failed: {err}"))
    })?;
    let data_packet_b64 = STANDARD.encode(&data_packet);
    let session_key_b64 = Zeroizing::new(STANDARD.encode(sk.as_slice()));
    Ok(SplitEncryptedOpenPgp {
        session_key: sk,
        session_key_b64,
        algorithm_name: "aes256",
        data_packet,
        data_packet_b64,
    })
}

/// Encrypts a 32-byte AES-256 session key into a serialized v3 OpenPGP Public-Key Encrypted
/// Session Key (PKESK, Tag 1) packet for `recipient` and returns its Base64 representation.
///
/// # Errors
/// Returns [`CryptoMessageError`] if `recipient` has no encryption-capable key or serialization fails.
pub fn encrypt_session_key_packet_b64(
    session_key: &[u8; 32],
    recipient: &OpenPgpPublicKeyHandle,
) -> Result<String, CryptoMessageError> {
    let mut rng = rand::rngs::OsRng;
    let raw_sk = RawSessionKey::from(session_key.as_slice());

    let mut pkesk_opt = None;
    for sub in &recipient.key.public_subkeys {
        if let Ok(pkesk) = PublicKeyEncryptedSessionKey::from_session_key_v3(
            &mut rng,
            &raw_sk,
            SymmetricKeyAlgorithm::AES256,
            sub,
            false,
        ) {
            pkesk_opt = Some(pkesk);
            break;
        }
    }
    let pkesk = match pkesk_opt {
        Some(p) => p,
        None => PublicKeyEncryptedSessionKey::from_session_key_v3(
            &mut rng,
            &raw_sk,
            SymmetricKeyAlgorithm::AES256,
            &recipient.key.primary_key,
            false,
        )
        .map_err(|err| {
            CryptoMessageError::InvalidFormat(format!("OpenPGP PKESK encrypt failed: {err}"))
        })?,
    };

    let mut packet_bytes = Vec::new();
    pkesk
        .to_writer_with_header(&mut packet_bytes)
        .map_err(|err| {
            CryptoMessageError::InvalidFormat(format!("OpenPGP PKESK serialize failed: {err}"))
        })?;
    Ok(STANDARD.encode(&packet_bytes))
}

/// Produces an ASCII-armored detached OpenPGP signature over `data` using `signer`.
///
/// # Errors
/// Returns [`CryptoMessageError`] if signing or armor serialization fails.
pub fn sign_detached_armored(
    data: &[u8],
    signer: &OpenPgpSecretKeyHandle,
) -> Result<String, CryptoMessageError> {
    let mut rng = rand::rngs::OsRng;
    let pw = signer.pgp_password();
    let sig = DetachedSignature::sign_binary_data(
        &mut rng,
        &signer.key.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        data,
    )
    .map_err(|err| CryptoMessageError::InvalidFormat(format!("OpenPGP sign failed: {err}")))?;
    sig.to_armored_string(ArmorOptions::default())
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("OpenPGP armor failed: {err}")))
}

/// Generates a Curve25519/Ed25519 OpenPGP v4 keypair protected by `passphrase`, returning
/// `(armored_secret_key, armored_public_key)` matching Proton Mail's standard Curve25519 keys.
///
/// # Errors
/// Returns [`CryptoMessageError`] if key generation or armor encoding fails.
pub fn generate_curve25519_keypair_armored(
    user_id: &str,
    passphrase: &str,
) -> Result<(String, String), CryptoMessageError> {
    let mut rng = rand::rngs::OsRng;
    let pw_opt = (!passphrase.is_empty()).then(|| passphrase.to_owned());

    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .passphrase(pw_opt.clone())
        .build()
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("subkey params: {err}")))?;

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.to_owned())
        .passphrase(pw_opt)
        .subkeys(vec![subkey]);

    let built = params
        .build()
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("secret key params: {err}")))?;
    let secret = built
        .generate(&mut rng)
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("OpenPGP keygen: {err}")))?;
    let public = secret.to_public_key();

    let sec_armor = secret
        .to_armored_string(ArmorOptions::default())
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("secret armor: {err}")))?;
    let pub_armor = public
        .to_armored_string(ArmorOptions::default())
        .map_err(|err| CryptoMessageError::InvalidFormat(format!("public armor: {err}")))?;

    Ok((sec_armor, pub_armor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve25519_key_unlock_encrypt_decrypt_and_signature_round_trip() {
        let (sec_armor, pub_armor) =
            generate_curve25519_keypair_armored("Alice <alice@proton.me>", "salted-pass-31chars")
                .expect("generate curve25519 keypair");

        // Wrong passphrase must fail closed.
        assert!(unlock_secret_key_armored(&sec_armor, b"wrong-pass").is_err());

        let unlocked =
            unlock_secret_key_armored(&sec_armor, b"salted-pass-31chars").expect("unlock key");
        let parsed_pub = parse_public_key_armored(&pub_armor).expect("parse pubkey");
        assert_eq!(unlocked.fingerprint_hex(), parsed_pub.fingerprint_hex());
        assert_eq!(
            parsed_pub.primary_user_id(),
            Some("Alice <alice@proton.me>")
        );

        let plaintext = b"<html><body><p>Hello decrypted Proton email!</p></body></html>";
        let encrypted = encrypt_armored_message(plaintext, &[parsed_pub.clone()], Some(&unlocked))
            .expect("encrypt and sign");
        assert!(encrypted.contains("-----BEGIN PGP MESSAGE-----"));

        let decrypted =
            decrypt_armored_message(&encrypted, &[unlocked.clone()], &[parsed_pub.clone()])
                .expect("decrypt and verify");
        assert_eq!(decrypted.plaintext, plaintext);
        assert!(decrypted.was_signed);
        assert_eq!(
            decrypted.verified_signer_fingerprint.as_deref(),
            Some(parsed_pub.fingerprint_hex())
        );

        // Detached signature verification (RFC 3156 multipart/signed + Proton key token sigs).
        let sig_armor =
            sign_detached_armored(b"proton-token-bytes-abc123", &unlocked).expect("sign detached");
        let matched = verify_detached_signature_armored(
            b"proton-token-bytes-abc123",
            &sig_armor,
            &[parsed_pub.clone()],
        )
        .expect("verify detached");
        assert_eq!(
            matched.as_ref().map(|(fp, _)| fp.as_str()),
            Some(unlocked.fingerprint_hex())
        );

        // Tampered payload must NOT verify.
        let tampered =
            verify_detached_signature_armored(b"tampered-bytes", &sig_armor, &[parsed_pub.clone()])
                .expect("verify tampered runs cleanly");
        assert!(tampered.is_none());

        // Split AES-256 SEIPDv1 + PKESK round-trip (Proton SendDraft wire format).
        let split = encrypt_split_aes256_data_packet(b"Split Proton Body", Some(&unlocked))
            .expect("split encrypt");
        let pkesk_b64 =
            encrypt_session_key_packet_b64(&split.session_key, &parsed_pub).expect("pkesk");
        let mut combined = STANDARD.decode(&pkesk_b64).expect("decode pkesk");
        combined.extend_from_slice(&split.data_packet);
        let split_dec = decrypt_binary_message(&combined, &[unlocked], &[parsed_pub.clone()])
            .expect("recipient decrypts recombined split packets");
        assert_eq!(split_dec.plaintext, b"Split Proton Body");
        assert!(split_dec.was_signed);
        assert_eq!(
            split_dec.verified_signer_fingerprint.as_deref(),
            Some(parsed_pub.fingerprint_hex())
        );
    }
}
