//! UI-facing cryptographic bridge wrapping [`ecclesiamail_crypto::pgp_smime`] and
//! [`ecclesiamail_crypto::pqc`].
//!
//! Provides:
//! - [`MessageCryptoStatus`], [`CryptoProtocol`], and [`MessageCryptoReport`] for rendering clear
//!   security badges on incoming messages.
//! - Autocrypt 1.1 header parsing and formatting (`Autocrypt: addr=...; prefer-encrypt=...;
//!   keydata=...`) plus Web Key Directory (WKD) endpoint computation.
//! - Raw RFC 5322 inspection for OpenPGP (`multipart/encrypted`, `multipart/signed`, inline
//!   `-----BEGIN PGP ...-----`), S/MIME (`multipart/signed` `application/pkcs7-signature`,
//!   `application/pkcs7-mime`), and EcclesiaMail Hybrid Post-Quantum (`ML-KEM-1024 + X25519`)
//!   envelopes.
//! - Public key import/export (OpenPGP ASCII armor with RFC 4880 CRC-24, S/MIME CMS/X.509, and
//!   EcclesiaMail Hybrid PQC keys) and outbound draft signing/encryption.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
pub use ecclesiamail_crypto::openpgp_engine::{
    OpenPgpPublicKeyHandle, OpenPgpSecretKeyHandle, decrypt_armored_message,
    parse_public_key_armored, unlock_secret_key_armored, verify_clearsigned_message,
    verify_detached_signature_armored,
};
use ecclesiamail_crypto::openpgp_engine::{
    OpenPgpPublicKeyHandle, OpenPgpSecretKeyHandle, decrypt_armored_message,
    parse_public_key_armored, unlock_secret_key_armored, verify_clearsigned_message,
    verify_detached_signature_armored,
};
use ecclesiamail_crypto::pgp_smime::{
    AutocryptHeader, AutocryptPreferEncrypt, CertificateTrustState, OpenPgpPacketSummary,
    SmimeAlgorithm, SmimeSignerInfo, WkdUris,
};
use ecclesiamail_crypto::pgp_smime::{
    CryptoMessageError, compute_wkd_uris, decode_cms_pem_or_der, format_autocrypt_header,
    inspect_openpgp_key_packets, parse_autocrypt_header, parse_cms_signed_data_der,
    sign_cms_detached_ed25519, sign_cms_detached_p256, verify_cms_detached_der,
};
use ecclesiamail_crypto::pqc::{
    HybridKemPublicKey, HybridKemSecretKey, PqcError, armor_hybrid_ciphertext, hybrid_open,
    hybrid_seal, unarmor_hybrid_ciphertext,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const PGP_PUBLIC_KEY_BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PGP_PUBLIC_KEY_END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const PGP_MESSAGE_BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
const PGP_MESSAGE_END: &str = "-----END PGP MESSAGE-----";
const PGP_SIGNED_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const PGP_SIGNATURE_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const PGP_SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";
const PQC_MESSAGE_BEGIN: &str = "-----BEGIN ECCLESIAMAIL PQC MESSAGE-----";
const PQC_MESSAGE_END: &str = "-----END ECCLESIAMAIL PQC MESSAGE-----";
const PQC_PUBKEY_BEGIN: &str = "-----BEGIN ECCLESIAMAIL PQC PUBLIC KEY-----";
const PQC_PUBKEY_END: &str = "-----END ECCLESIAMAIL PQC PUBLIC KEY-----";

const PQC_EMAIL_AAD: &[u8] = b"ecclesiamail:pqc-body:v1";

/// Errors returned by cryptographic inspection, key import/export, signing, or encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoBridgeError {
    /// Underlying OpenPGP, Autocrypt, WKD, or S/MIME error from `ecclesiamail-crypto`.
    Crypto(CryptoMessageError),
    /// Underlying hybrid post-quantum error from `ecclesiamail-crypto`.
    Pqc(PqcError),
    /// RFC 5322 message or MIME entity structure was invalid.
    InvalidMessage(String),
    /// ASCII armor, PEM framing, or CRC-24 checksum was invalid.
    InvalidArmor(String),
    /// Required public or secret key material was missing.
    MissingKey(String),
}

impl fmt::Display for CryptoBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "{err}"),
            Self::Pqc(err) => write!(f, "{err}"),
            Self::InvalidMessage(msg) => write!(f, "invalid MIME message: {msg}"),
            Self::InvalidArmor(msg) => write!(f, "invalid cryptographic armor: {msg}"),
            Self::MissingKey(msg) => write!(f, "missing cryptographic key: {msg}"),
        }
    }
}

impl std::error::Error for CryptoBridgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            Self::Pqc(err) => Some(err),
            Self::InvalidMessage(_) | Self::InvalidArmor(_) | Self::MissingKey(_) => None,
        }
    }
}

impl From<CryptoMessageError> for CryptoBridgeError {
    fn from(value: CryptoMessageError) -> Self {
        Self::Crypto(value)
    }
}

impl From<PqcError> for CryptoBridgeError {
    fn from(value: PqcError) -> Self {
        Self::Pqc(value)
    }
}

/// Cryptographic messaging protocol detected on or applied to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoProtocol {
    /// RFC 4880 / RFC 9580 OpenPGP (PGP/MIME or inline armor).
    OpenPgp,
    /// RFC 8551 / RFC 5652 S/MIME (CMS `SignedData` / `EnvelopedData`).
    Smime,
    /// EcclesiaMail hybrid post-quantum (`ML-KEM-1024 + X25519 + XChaCha20-Poly1305`).
    EcclesiaPqc,
}

impl CryptoProtocol {
    /// Localization key for the protocol label in `app/locales/{en,ar}.json`.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::OpenPgp => "crypto.protocol_openpgp",
            Self::Smime => "crypto.protocol_smime",
            Self::EcclesiaPqc => "crypto.protocol_ecclesia_pqc",
        }
    }

    /// Concise display name for diagnostics and non-localized badges.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::OpenPgp => "OpenPGP",
            Self::Smime => "S/MIME",
            Self::EcclesiaPqc => "Ecclesia PQC",
        }
    }
}

/// High-level cryptographic verification and encryption status projected to the message UI.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum MessageCryptoStatus {
    /// Message was encrypted and carries a verified trusted signature.
    VerifiedEncrypted,
    /// Message carries a cryptographically valid signature from a trusted key/certificate.
    VerifiedSigned,
    /// Message is encrypted (and decrypted cleanly when a local key was available) without a
    /// verified trusted signature.
    EncryptedOnly,
    /// Message carries a signature that is untrusted, expired, mismatched, revoked, or invalid.
    UntrustedSignature,
    /// Standard unencrypted, unsigned email message.
    #[default]
    Unsigned,
    /// Encrypted payload could not be decrypted or had corrupted framing.
    DecryptionFailed(String),
}

impl MessageCryptoStatus {
    /// Returns `true` when the message payload was end-to-end encrypted.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::VerifiedEncrypted | Self::EncryptedOnly)
    }

    /// Returns `true` when the sender's cryptographic signature passed full trust verification.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::VerifiedEncrypted | Self::VerifiedSigned)
    }

    /// Localization key describing this status in the reading pane security strip.
    #[must_use]
    pub const fn label_key(&self) -> &'static str {
        match self {
            Self::VerifiedEncrypted => "crypto.status_verified_encrypted",
            Self::VerifiedSigned => "crypto.status_verified_signed",
            Self::EncryptedOnly => "crypto.status_encrypted_only",
            Self::UntrustedSignature => "crypto.status_untrusted_signature",
            Self::Unsigned => "crypto.status_unsigned",
            Self::DecryptionFailed(_) => "crypto.status_decryption_failed",
        }
    }
}

/// Full verification and decryption report for one inspected RFC 5322 message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageCryptoReport {
    /// Overall status badge to display in the UI.
    pub status: MessageCryptoStatus,
    /// Detected cryptographic protocol, if any.
    pub protocol: Option<CryptoProtocol>,
    /// Lowercase hexadecimal fingerprint of the signer key or certificate, if identified.
    pub signer_fingerprint: Option<String>,
    /// Human-readable signer identity (certificate CN, UID, or email address), if identified.
    pub signer_identity: Option<String>,
    /// Detailed S/MIME certificate trust classification when S/MIME verification ran.
    pub trust_state: Option<CertificateTrustState>,
    /// Parsed `Autocrypt` 1.1 header advertised by the sender, if present and valid.
    pub autocrypt: Option<AutocryptHeader>,
    /// Recovered plaintext body when decryption succeeded (for example [`CryptoProtocol::EcclesiaPqc`]).
    pub decrypted_plaintext: Option<String>,
    /// Optional concise explanation for the security details panel.
    pub detail: Option<String>,
}

/// Local trust store and decryption keys supplied when inspecting an RFC 5322 message.
#[derive(Debug, Clone, Default)]
pub struct CryptoVerificationContext {
    /// SHA-256 fingerprints of trusted S/MIME signer certificates.
    pub trusted_smime_fingerprints: Vec<[u8; 32]>,
    /// SHA-256 fingerprints of locally revoked S/MIME certificates.
    pub revoked_smime_fingerprints: Vec<[u8; 32]>,
    /// Lowercase hex OpenPGP key fingerprints trusted locally.
    pub trusted_openpgp_fingerprints: Vec<String>,
    /// ASCII-armored trusted OpenPGP public keys used for real signature verification.
    pub trusted_openpgp_pubkeys_armored: Vec<String>,
    /// Optional local OpenPGP secret keys `(armored_private_key, passphrase)` for local decryption.
    pub own_openpgp_secret_keys: Vec<(String, String)>,
    /// Optional local recipient secret key for decrypting [`CryptoProtocol::EcclesiaPqc`] bodies.
    pub own_pqc_secret_key: Option<HybridKemSecretKey>,
    /// Current Unix timestamp in seconds used for certificate validity window checks.
    pub now_unix: i64,
}

/// Public key material parsed by [`import_public_key_material`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ImportedPublicKey {
    /// OpenPGP public key packets (RFC 4880 / RFC 9580).
    OpenPgp {
        /// Parsed primary key metadata, fingerprint, packet tags, and User IDs.
        summary: OpenPgpPacketSummary,
        /// Raw binary OpenPGP public key packet stream.
        raw_packets: Vec<u8>,
    },
    /// S/MIME X.509 certificate extracted from a CMS `SignedData` structure.
    SmimeCertificate {
        /// Lowercase hex SHA-256 certificate fingerprint.
        fingerprint_hex: String,
        /// Subject Common Name (`CN`).
        subject_cn: String,
        /// Bound email addresses from SAN `rfc822Name` and Subject `emailAddress`.
        subject_emails: Vec<String>,
        /// Issuer Common Name (`CN`).
        issuer_cn: String,
        /// Certificate `notBefore` Unix timestamp.
        not_before_unix: i64,
        /// Certificate `notAfter` Unix timestamp.
        not_after_unix: i64,
        /// Asymmetric algorithm of the certificate's public key.
        algorithm: SmimeAlgorithm,
        /// Raw DER-encoded X.509 certificate bytes.
        raw_der: Vec<u8>,
    },
    /// EcclesiaMail hybrid post-quantum (`ML-KEM-1024 + X25519`) public key.
    EcclesiaPqc {
        /// Lowercase hex SHA-256 fingerprint over serialized public key bytes.
        fingerprint_hex: String,
        /// Validated hybrid KEM public key.
        public_key: HybridKemPublicKey,
    },
}

/// Minimal outbound message draft used by S/MIME signing and hybrid PQC encryption builders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMimeDraft {
    /// Sender mailbox (`alice@example.org` or `"Alice" <alice@example.org>`).
    pub from: String,
    /// Recipient addresses.
    pub to: Vec<String>,
    /// Subject header value.
    pub subject: String,
    /// Plain-text UTF-8 message body.
    pub body_plain: String,
    /// Optional `Autocrypt` header to advertise on outbound messages.
    pub autocrypt: Option<AutocryptHeader>,
}

/// Signed RFC 8551 `multipart/signed` S/MIME message produced for outbound dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedOutboundMime {
    /// Top-level `Content-Type` header value (`multipart/signed; ...`).
    pub content_type: String,
    /// Complete RFC 5322 wire message ready for SMTP/JMAP submission.
    pub raw_rfc5322: Vec<u8>,
    /// Lowercase hex SHA-256 fingerprint of the embedded signer X.509 certificate.
    pub signer_fingerprint_hex: String,
}

/// Parses an Autocrypt 1.1 header (`addr=...; prefer-encrypt=mutual; keydata=...`).
///
/// Accepts either the raw header value or a full `Autocrypt: ...` header line.
///
/// # Errors
/// Returns [`CryptoBridgeError::Crypto`] when required `addr`/`keydata` attributes are missing,
/// duplicated, or invalid.
pub fn parse_autocrypt(raw_header: &str) -> Result<AutocryptHeader, CryptoBridgeError> {
    let trimmed = raw_header.trim();
    let value = trimmed
        .strip_prefix("Autocrypt:")
        .or_else(|| trimmed.strip_prefix("autocrypt:"))
        .map(str::trim)
        .unwrap_or(trimmed);
    Ok(parse_autocrypt_header(value)?)
}

/// Formats an [`AutocryptHeader`] into a complete folded RFC 5322 `Autocrypt:` header line.
#[must_use]
pub fn build_autocrypt_header_line(header: &AutocryptHeader) -> String {
    format!("Autocrypt: {}", format_autocrypt_header(header))
}

/// Builds a fresh [`AutocryptHeader`] after validating that `keydata` contains a valid OpenPGP
/// primary public-key packet.
///
/// # Errors
/// Returns [`CryptoBridgeError::Crypto`] when `addr` is invalid or `keydata` is not a valid
/// OpenPGP public key packet stream.
pub fn create_autocrypt_header(
    addr: &str,
    prefer_encrypt: AutocryptPreferEncrypt,
    keydata: Vec<u8>,
) -> Result<AutocryptHeader, CryptoBridgeError> {
    let clean_addr = addr.trim();
    if !clean_addr.contains('@') {
        return Err(CryptoBridgeError::Crypto(
            CryptoMessageError::InvalidEmailAddress(addr.to_owned()),
        ));
    }
    let _summary = inspect_openpgp_key_packets(&keydata)?;
    Ok(AutocryptHeader {
        addr: clean_addr.to_owned(),
        prefer_encrypt,
        keydata,
    })
}

/// Extracts and parses the first `Autocrypt` header from raw RFC 5322 message bytes, if present.
#[must_use]
pub fn extract_autocrypt_from_rfc5322(
    raw_rfc5322: &[u8],
) -> Option<Result<AutocryptHeader, CryptoBridgeError>> {
    let (headers, _) = split_rfc5322_headers_and_body(raw_rfc5322);
    let raw_val = find_header_value(&headers, "autocrypt")?;
    Some(parse_autocrypt(&raw_val))
}

/// Computes the standard Advanced and Direct OpenPGP Web Key Directory (WKD) HTTPS URIs for
/// `email`.
///
/// # Errors
/// Returns [`CryptoBridgeError::Crypto`] if `email` does not contain a valid `local@domain`.
pub fn lookup_wkd_endpoints(email: &str) -> Result<WkdUris, CryptoBridgeError> {
    Ok(compute_wkd_uris(email)?)
}

/// Imports OpenPGP (ASCII-armored or raw binary packets), S/MIME CMS/X.509 (PEM or DER), or
/// EcclesiaMail Hybrid PQC (armored or Base64) public key material.
///
/// # Errors
/// Returns [`CryptoBridgeError`] if the payload format is unrecognized or fails cryptographic
/// structure validation.
pub fn import_public_key_material(input: &[u8]) -> Result<ImportedPublicKey, CryptoBridgeError> {
    if input.is_empty() {
        return Err(CryptoBridgeError::InvalidArmor(
            "empty public key input".to_owned(),
        ));
    }

    if let Ok(text) = std::str::from_utf8(input) {
        let trimmed = text.trim();

        // 1. OpenPGP ASCII-armored public key block.
        if trimmed.contains(PGP_PUBLIC_KEY_BEGIN) {
            let packets = decode_openpgp_armor(trimmed, PGP_PUBLIC_KEY_BEGIN, PGP_PUBLIC_KEY_END)?;
            let summary = inspect_openpgp_key_packets(&packets)?;
            return Ok(ImportedPublicKey::OpenPgp {
                summary,
                raw_packets: packets,
            });
        }

        // 2. EcclesiaMail Hybrid PQC armored public key block.
        if trimmed.contains(PQC_PUBKEY_BEGIN) {
            let raw = decode_simple_armor(trimmed, PQC_PUBKEY_BEGIN, PQC_PUBKEY_END)?;
            let public_key = HybridKemPublicKey::from_bytes(&raw)?;
            let fingerprint_hex = sha256_hex(&public_key.to_bytes());
            return Ok(ImportedPublicKey::EcclesiaPqc {
                fingerprint_hex,
                public_key,
            });
        }

        // 3. PEM-armored PKCS7 / CMS carrying an S/MIME signer certificate.
        if trimmed.starts_with("-----BEGIN PKCS7-----")
            || trimmed.starts_with("-----BEGIN CMS-----")
        {
            let der = decode_cms_pem_or_der(trimmed.as_bytes())?;
            return import_smime_cert_from_cms_der(&der);
        }

        // 4. Raw Base64-encoded EcclesiaMail Hybrid PQC public key (copy/paste from Settings).
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(decoded) = BASE64_STANDARD.decode(compact.as_bytes()) {
            if let Ok(public_key) = HybridKemPublicKey::from_bytes(&decoded) {
                let fingerprint_hex = sha256_hex(&public_key.to_bytes());
                return Ok(ImportedPublicKey::EcclesiaPqc {
                    fingerprint_hex,
                    public_key,
                });
            }
            if let Ok(summary) = inspect_openpgp_key_packets(&decoded) {
                return Ok(ImportedPublicKey::OpenPgp {
                    summary,
                    raw_packets: decoded,
                });
            }
        }
    }

    // 5. Raw binary OpenPGP public key packets (RFC 4880 / 9580 MSB = 1).
    if (input[0] & 0x80) != 0
        && let Ok(summary) = inspect_openpgp_key_packets(input)
    {
        return Ok(ImportedPublicKey::OpenPgp {
            summary,
            raw_packets: input.to_vec(),
        });
    }

    // 6. Raw DER CMS SignedData carrying an embedded X.509 certificate.
    if input[0] == 0x30 {
        return import_smime_cert_from_cms_der(input);
    }

    // 7. Raw binary EcclesiaMail Hybrid PQC public key.
    if let Ok(public_key) = HybridKemPublicKey::from_bytes(input) {
        let fingerprint_hex = sha256_hex(&public_key.to_bytes());
        return Ok(ImportedPublicKey::EcclesiaPqc {
            fingerprint_hex,
            public_key,
        });
    }

    Err(CryptoBridgeError::InvalidArmor(
        "unrecognized OpenPGP, S/MIME CMS, or Ecclesia PQC public key format".to_owned(),
    ))
}

/// Exports raw OpenPGP public-key packet bytes as RFC 4880 ASCII armor with CRC-24 checksum.
///
/// # Errors
/// Returns [`CryptoBridgeError::Crypto`] if `raw_packets` does not contain a valid OpenPGP
/// primary public key packet.
pub fn export_openpgp_public_key_armor(raw_packets: &[u8]) -> Result<String, CryptoBridgeError> {
    let _summary = inspect_openpgp_key_packets(raw_packets)?;
    let encoded = BASE64_STANDARD.encode(raw_packets);
    let crc = openpgp_crc24(raw_packets);
    let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
    let crc_b64 = BASE64_STANDARD.encode(crc_bytes);

    let mut out = String::with_capacity(encoded.len() + 128);
    out.push_str(PGP_PUBLIC_KEY_BEGIN);
    out.push_str("\r\n\r\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push('=');
    out.push_str(&crc_b64);
    out.push_str("\r\n");
    out.push_str(PGP_PUBLIC_KEY_END);
    out.push_str("\r\n");
    Ok(out)
}

/// Exports an EcclesiaMail [`HybridKemPublicKey`] as an ASCII-armored PEM-style block.
#[must_use]
pub fn export_pqc_public_key_armor(public_key: &HybridKemPublicKey) -> String {
    let encoded = BASE64_STANDARD.encode(public_key.to_bytes());
    let mut out = String::with_capacity(encoded.len() + 128);
    out.push_str(PQC_PUBKEY_BEGIN);
    out.push('\n');
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(PQC_PUBKEY_END);
    out.push('\n');
    out
}

/// Inspects a raw RFC 5322 message for OpenPGP, S/MIME, and EcclesiaMail Hybrid PQC envelopes,
/// verifying detached S/MIME CMS signatures and decrypting hybrid PQC bodies when keys are present.
#[must_use]
pub fn inspect_and_verify_rfc5322(
    raw_rfc5322: &[u8],
    ctx: &CryptoVerificationContext,
) -> MessageCryptoReport {
    let (headers, body_bytes) = split_rfc5322_headers_and_body(raw_rfc5322);
    let sender_email = find_header_value(&headers, "from")
        .map(|v| extract_bare_email(&v))
        .unwrap_or_default();
    let content_type_raw = find_header_value(&headers, "content-type").unwrap_or_default();
    let content_type_lower = content_type_raw.to_ascii_lowercase();
    let autocrypt =
        find_header_value(&headers, "autocrypt").and_then(|raw| parse_autocrypt(&raw).ok());

    // 1. S/MIME multipart/signed (`protocol="application/pkcs7-signature"` or `x-pkcs7-signature`).
    if content_type_lower.starts_with("multipart/signed")
        && (content_type_lower.contains("pkcs7-signature")
            || content_type_lower.contains("x-pkcs7-signature"))
    {
        return verify_smime_multipart_signed(
            &content_type_raw,
            body_bytes,
            &sender_email,
            ctx,
            autocrypt,
        );
    }

    // 2. S/MIME opaque `application/pkcs7-mime` or `application/x-pkcs7-mime`.
    if content_type_lower.starts_with("application/pkcs7-mime")
        || content_type_lower.starts_with("application/x-pkcs7-mime")
    {
        return inspect_smime_pkcs7_mime(
            &content_type_lower,
            &headers,
            body_bytes,
            &sender_email,
            ctx,
            autocrypt,
        );
    }

    // 3. OpenPGP/MIME `multipart/encrypted` (`protocol="application/pgp-encrypted"`).
    if content_type_lower.starts_with("multipart/encrypted")
        && content_type_lower.contains("application/pgp-encrypted")
    {
        let body_text = String::from_utf8_lossy(body_bytes);
        return inspect_and_decrypt_openpgp_block(&body_text, ctx, autocrypt, true);
    }

    // 4. OpenPGP/MIME `multipart/signed` (`protocol="application/pgp-signature"`).
    if content_type_lower.starts_with("multipart/signed")
        && content_type_lower.contains("application/pgp-signature")
    {
        return verify_openpgp_multipart_signed(&content_type_raw, body_bytes, ctx, autocrypt);
    }

    let body_text = String::from_utf8_lossy(body_bytes);

    // 5. EcclesiaMail Hybrid Post-Quantum armored body (`ML-KEM-1024 + X25519`).
    if body_text.contains(PQC_MESSAGE_BEGIN) {
        return inspect_and_open_pqc_body(&body_text, ctx, autocrypt);
    }

    // 6. Inline OpenPGP encrypted message.
    if body_text.contains(PGP_MESSAGE_BEGIN) {
        return inspect_and_decrypt_openpgp_block(&body_text, ctx, autocrypt, false);
    }

    // 7. Inline OpenPGP clearsigned message.
    if body_text.contains(PGP_SIGNED_BEGIN) && body_text.contains(PGP_SIGNATURE_BEGIN) {
        return verify_openpgp_clearsigned_block(&body_text, ctx, autocrypt);
    }

    MessageCryptoReport {
        status: MessageCryptoStatus::Unsigned,
        protocol: None,
        signer_fingerprint: None,
        signer_identity: None,
        trust_state: None,
        autocrypt,
        decrypted_plaintext: None,
        detail: None,
    }
}

/// Signs an [`OutboundMimeDraft`] as a standards-compliant RFC 8551 S/MIME `multipart/signed`
/// message using Ed25519 (RFC 8419, SHA-512 `signedAttrs`) via
/// [`ecclesiamail_crypto::pgp_smime::sign_cms_detached_ed25519`].
///
/// # Errors
/// Returns [`CryptoBridgeError`] if draft fields contain invalid headers or CMS signing fails.
pub fn sign_outbound_smime_ed25519(
    draft: &OutboundMimeDraft,
    signing_key_seed: &[u8; 32],
    signer: &SmimeSignerInfo,
) -> Result<SignedOutboundMime, CryptoBridgeError> {
    let inner_entity = build_plain_mime_entity(&draft.body_plain);
    let cms_der = sign_cms_detached_ed25519(inner_entity.as_bytes(), signing_key_seed, signer)?;
    assemble_smime_multipart_signed(draft, &inner_entity, &cms_der, "sha-512")
}

/// Signs an [`OutboundMimeDraft`] as a standards-compliant RFC 8551 S/MIME `multipart/signed`
/// message using ECDSA P-256 / SHA-256 via
/// [`ecclesiamail_crypto::pgp_smime::sign_cms_detached_p256`].
///
/// # Errors
/// Returns [`CryptoBridgeError`] if `secret_scalar` is invalid or CMS signing fails.
pub fn sign_outbound_smime_p256(
    draft: &OutboundMimeDraft,
    secret_scalar: &[u8; 32],
    signer: &SmimeSignerInfo,
) -> Result<SignedOutboundMime, CryptoBridgeError> {
    let inner_entity = build_plain_mime_entity(&draft.body_plain);
    let cms_der = sign_cms_detached_p256(inner_entity.as_bytes(), secret_scalar, signer)?;
    assemble_smime_multipart_signed(draft, &inner_entity, &cms_der, "sha-256")
}

/// Encrypts a UTF-8 body using EcclesiaMail Hybrid Post-Quantum (`ML-KEM-1024 + X25519 +
/// XChaCha20-Poly1305`) and returns an ASCII-armored block safe for RFC 5322 bodies.
///
/// # Errors
/// Returns [`CryptoBridgeError::Pqc`] if `recipient_key` is invalid or AEAD sealing fails.
pub fn encrypt_outbound_pqc_body(
    plaintext: &str,
    recipient_key: &HybridKemPublicKey,
    recipient_hint: Option<&str>,
) -> Result<String, CryptoBridgeError> {
    let ct = hybrid_seal(recipient_key, plaintext.as_bytes(), PQC_EMAIL_AAD)?;
    Ok(armor_hybrid_ciphertext(&ct, recipient_hint))
}

/// Builds a complete RFC 5322 message whose body is encrypted with EcclesiaMail Hybrid PQC.
///
/// # Errors
/// Returns [`CryptoBridgeError`] if header fields are invalid or PQC sealing fails.
pub fn build_encrypted_pqc_rfc5322(
    draft: &OutboundMimeDraft,
    recipient_key: &HybridKemPublicKey,
) -> Result<Vec<u8>, CryptoBridgeError> {
    validate_header_line(&draft.from, "From")?;
    validate_header_line(&draft.subject, "Subject")?;
    let recipient_hint = draft.to.first().map(String::as_str);
    let armored = encrypt_outbound_pqc_body(&draft.body_plain, recipient_key, recipient_hint)?;

    let mut out = String::with_capacity(armored.len() + 256);
    out.push_str("From: ");
    out.push_str(draft.from.trim());
    out.push_str("\r\nTo: ");
    out.push_str(&draft.to.join(", "));
    out.push_str("\r\nSubject: ");
    out.push_str(draft.subject.trim());
    out.push_str("\r\nMIME-Version: 1.0\r\n");
    if let Some(ref ac) = draft.autocrypt {
        out.push_str(&build_autocrypt_header_line(ac));
        out.push_str("\r\n");
    }
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
    out.push_str(&armored.replace("\r\n", "\n").replace('\n', "\r\n"));
    out.push_str("\r\n");
    Ok(out.into_bytes())
}

fn assemble_smime_multipart_signed(
    draft: &OutboundMimeDraft,
    inner_entity: &str,
    cms_der: &[u8],
    micalg: &str,
) -> Result<SignedOutboundMime, CryptoBridgeError> {
    validate_header_line(&draft.from, "From")?;
    validate_header_line(&draft.subject, "Subject")?;
    let parsed_cms = parse_cms_signed_data_der(cms_der)?;
    let signer_fingerprint_hex = parsed_cms
        .certificates
        .first()
        .map(|cert| hex::encode(cert.fingerprint_sha256))
        .unwrap_or_default();

    let boundary = format!("ecclesiamail-smime-{}", &sha256_hex(cms_der)[..24]);
    let content_type = format!(
        "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=\"{micalg}\"; boundary=\"{boundary}\""
    );
    let sig_b64 = BASE64_STANDARD.encode(cms_der);

    let mut raw = String::with_capacity(inner_entity.len() + sig_b64.len() + 512);
    raw.push_str("From: ");
    raw.push_str(draft.from.trim());
    raw.push_str("\r\nTo: ");
    raw.push_str(&draft.to.join(", "));
    raw.push_str("\r\nSubject: ");
    raw.push_str(draft.subject.trim());
    raw.push_str("\r\nMIME-Version: 1.0\r\n");
    if let Some(ref ac) = draft.autocrypt {
        raw.push_str(&build_autocrypt_header_line(ac));
        raw.push_str("\r\n");
    }
    raw.push_str("Content-Type: ");
    raw.push_str(&content_type);
    raw.push_str("\r\n\r\n--");
    raw.push_str(&boundary);
    raw.push_str("\r\n");
    raw.push_str(inner_entity);
    raw.push_str("\r\n--");
    raw.push_str(&boundary);
    raw.push_str("\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n");
    raw.push_str("Content-Transfer-Encoding: base64\r\n");
    raw.push_str("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n");
    for chunk in sig_b64.as_bytes().chunks(76) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            raw.push_str(line);
            raw.push_str("\r\n");
        }
    }
    raw.push_str("--");
    raw.push_str(&boundary);
    raw.push_str("--\r\n");

    Ok(SignedOutboundMime {
        content_type,
        raw_rfc5322: raw.into_bytes(),
        signer_fingerprint_hex,
    })
}

fn verify_smime_multipart_signed(
    content_type_raw: &str,
    body_bytes: &[u8],
    sender_email: &str,
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
) -> MessageCryptoReport {
    let Some(boundary) = extract_mime_param(content_type_raw, "boundary") else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::Smime),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: Some(CertificateTrustState::InvalidSignature),
            autocrypt,
            decrypted_plaintext: None,
            detail: Some("S/MIME multipart/signed header missing boundary parameter".to_owned()),
        };
    };

    let parts = split_multipart_parts(body_bytes, &boundary);
    if parts.len() < 2 {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::Smime),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: Some(CertificateTrustState::InvalidSignature),
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "S/MIME multipart/signed body missing signed payload or signature part".to_owned(),
            ),
        };
    }

    let signed_entity = parts[0];
    let sig_part = parts[1];
    let (sig_headers, sig_body) = split_rfc5322_headers_and_body(sig_part);
    let transfer_enc = find_header_value(&sig_headers, "content-transfer-encoding")
        .unwrap_or_default()
        .to_ascii_lowercase();

    let cms_der = if transfer_enc.contains("base64") {
        let compact: String = String::from_utf8_lossy(sig_body)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        match BASE64_STANDARD.decode(compact.as_bytes()) {
            Ok(bytes) => bytes,
            Err(err) => {
                return MessageCryptoReport {
                    status: MessageCryptoStatus::UntrustedSignature,
                    protocol: Some(CryptoProtocol::Smime),
                    signer_fingerprint: None,
                    signer_identity: None,
                    trust_state: Some(CertificateTrustState::InvalidSignature),
                    autocrypt,
                    decrypted_plaintext: None,
                    detail: Some(format!("Invalid Base64 in S/MIME signature part: {err}")),
                };
            }
        }
    } else {
        match decode_cms_pem_or_der(sig_body) {
            Ok(bytes) => bytes,
            Err(err) => {
                return MessageCryptoReport {
                    status: MessageCryptoStatus::UntrustedSignature,
                    protocol: Some(CryptoProtocol::Smime),
                    signer_fingerprint: None,
                    signer_identity: None,
                    trust_state: Some(CertificateTrustState::InvalidSignature),
                    autocrypt,
                    decrypted_plaintext: None,
                    detail: Some(format!("Could not decode S/MIME CMS payload: {err}")),
                };
            }
        }
    };

    let signer_identity = parse_cms_signed_data_der(&cms_der).ok().and_then(|sd| {
        sd.certificates.first().map(|c| {
            if c.subject_cn.trim().is_empty() {
                c.subject_emails.first().cloned().unwrap_or_default()
            } else {
                c.subject_cn.clone()
            }
        })
    });

    match verify_cms_detached_der(
        signed_entity,
        &cms_der,
        sender_email,
        &ctx.trusted_smime_fingerprints,
        &ctx.revoked_smime_fingerprints,
        ctx.now_unix,
    ) {
        Ok(ver) => {
            let status = match ver.trust_state {
                CertificateTrustState::TrustedVerified if ver.signature_valid => {
                    MessageCryptoStatus::VerifiedSigned
                }
                _ => MessageCryptoStatus::UntrustedSignature,
            };
            let detail = Some(smime_trust_detail(ver.trust_state).to_owned());
            MessageCryptoReport {
                status,
                protocol: Some(CryptoProtocol::Smime),
                signer_fingerprint: Some(hex::encode(ver.signer_fingerprint_sha256)),
                signer_identity,
                trust_state: Some(ver.trust_state),
                autocrypt,
                decrypted_plaintext: None,
                detail,
            }
        }
        Err(err) => MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::Smime),
            signer_fingerprint: None,
            signer_identity,
            trust_state: Some(CertificateTrustState::InvalidSignature),
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!("S/MIME CMS verification failed: {err}")),
        },
    }
}

fn inspect_smime_pkcs7_mime(
    content_type_lower: &str,
    headers: &[(String, String)],
    body_bytes: &[u8],
    sender_email: &str,
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
) -> MessageCryptoReport {
    let transfer_enc = find_header_value(headers, "content-transfer-encoding")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let decoded = if transfer_enc.contains("base64") {
        let compact: String = String::from_utf8_lossy(body_bytes)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        BASE64_STANDARD.decode(compact.as_bytes()).ok()
    } else {
        decode_cms_pem_or_der(body_bytes).ok()
    };

    if content_type_lower.contains("smime-type=signed-data") {
        if let Some(der) = decoded
            && let Ok(cms) = parse_cms_signed_data_der(&der)
            && let Some(encap) = cms.encap_content.as_deref()
            && let Ok(ver) = verify_cms_detached_der(
                encap,
                &der,
                sender_email,
                &ctx.trusted_smime_fingerprints,
                &ctx.revoked_smime_fingerprints,
                ctx.now_unix,
            )
        {
            let status = if ver.signature_valid
                && ver.trust_state == CertificateTrustState::TrustedVerified
            {
                MessageCryptoStatus::VerifiedSigned
            } else {
                MessageCryptoStatus::UntrustedSignature
            };
            let identity = cms.certificates.first().map(|c| c.subject_cn.clone());
            return MessageCryptoReport {
                status,
                protocol: Some(CryptoProtocol::Smime),
                signer_fingerprint: Some(hex::encode(ver.signer_fingerprint_sha256)),
                signer_identity: identity,
                trust_state: Some(ver.trust_state),
                autocrypt,
                decrypted_plaintext: None,
                detail: Some(smime_trust_detail(ver.trust_state).to_owned()),
            };
        }
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::Smime),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: Some(CertificateTrustState::InvalidSignature),
            autocrypt,
            decrypted_plaintext: None,
            detail: Some("Opaque S/MIME signed-data payload could not be verified".to_owned()),
        };
    }

    let status = if decoded.as_deref().is_some_and(|b| !b.is_empty()) {
        MessageCryptoStatus::EncryptedOnly
    } else {
        MessageCryptoStatus::DecryptionFailed(
            "S/MIME pkcs7-mime envelope is empty or malformed".to_owned(),
        )
    };
    MessageCryptoReport {
        status,
        protocol: Some(CryptoProtocol::Smime),
        signer_fingerprint: None,
        signer_identity: None,
        trust_state: None,
        autocrypt,
        decrypted_plaintext: None,
        detail: Some("S/MIME enveloped-data encrypted payload detected".to_owned()),
    }
}

fn extract_armored_slice<'a>(text: &'a str, begin: &str, end: &str) -> Option<&'a str> {
    let start = text.find(begin)?;
    let tail = &text[start..];
    let end_rel = tail.find(end)?;
    Some(&tail[..end_rel + end.len()])
}

fn load_openpgp_verifiers(ctx: &CryptoVerificationContext) -> Vec<OpenPgpPublicKeyHandle> {
    ctx.trusted_openpgp_pubkeys_armored
        .iter()
        .filter_map(|armor| parse_public_key_armored(armor).ok())
        .collect()
}

fn load_openpgp_secret_keys(ctx: &CryptoVerificationContext) -> Vec<OpenPgpSecretKeyHandle> {
    ctx.own_openpgp_secret_keys
        .iter()
        .filter_map(|(armor, pass)| unlock_secret_key_armored(armor, pass.as_bytes()).ok())
        .collect()
}

fn inspect_and_decrypt_openpgp_block(
    body_text: &str,
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
    is_mime: bool,
) -> MessageCryptoReport {
    let label = if is_mime {
        "OpenPGP/MIME"
    } else {
        "Inline OpenPGP"
    };
    let Some(block) = extract_armored_slice(body_text, PGP_MESSAGE_BEGIN, PGP_MESSAGE_END) else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::DecryptionFailed(format!(
                "{label} encrypted container is missing a complete OpenPGP message block"
            )),
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!("{label} armor block is incomplete or truncated")),
        };
    };

    if let Err(err) = decode_openpgp_armor(block, PGP_MESSAGE_BEGIN, PGP_MESSAGE_END) {
        return MessageCryptoReport {
            status: MessageCryptoStatus::DecryptionFailed(err.to_string()),
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!("{label} armor failed CRC-24 or framing validation")),
        };
    }

    let secret_keys = load_openpgp_secret_keys(ctx);
    if secret_keys.is_empty() {
        return MessageCryptoReport {
            status: MessageCryptoStatus::EncryptedOnly,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!(
                "{label} encrypted payload detected; import your OpenPGP private key in Settings -> Privacy & Shield to decrypt locally"
            )),
        };
    }

    let verifiers = load_openpgp_verifiers(ctx);
    match decrypt_armored_message(block, &secret_keys, &verifiers) {
        Ok(dec) => {
            let plaintext = String::from_utf8_lossy(&dec.plaintext).into_owned();
            if let Some(fp) = dec.verified_signer_fingerprint {
                MessageCryptoReport {
                    status: MessageCryptoStatus::VerifiedEncrypted,
                    protocol: Some(CryptoProtocol::OpenPgp),
                    signer_fingerprint: Some(fp),
                    signer_identity: dec.verified_signer_user_id,
                    trust_state: None,
                    autocrypt,
                    decrypted_plaintext: Some(plaintext),
                    detail: Some(format!(
                        "Decrypted and verified {label} message locally with pure-Rust rPGP"
                    )),
                }
            } else {
                MessageCryptoReport {
                    status: MessageCryptoStatus::EncryptedOnly,
                    protocol: Some(CryptoProtocol::OpenPgp),
                    signer_fingerprint: None,
                    signer_identity: None,
                    trust_state: None,
                    autocrypt,
                    decrypted_plaintext: Some(plaintext),
                    detail: Some(format!(
                        "Decrypted {label} message locally with pure-Rust rPGP"
                    )),
                }
            }
        }
        Err(err) => MessageCryptoReport {
            status: MessageCryptoStatus::DecryptionFailed(err.to_string()),
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!(
                "Could not decrypt {label} payload with available local OpenPGP keys"
            )),
        },
    }
}

fn verify_openpgp_multipart_signed(
    content_type_raw: &str,
    body_bytes: &[u8],
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
) -> MessageCryptoReport {
    let body_text = String::from_utf8_lossy(body_bytes);
    let Some(sig_block) = extract_armored_slice(&body_text, PGP_SIGNATURE_BEGIN, PGP_SIGNATURE_END)
    else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "OpenPGP/MIME signed container is missing detached signature armor".to_owned(),
            ),
        };
    };

    let Some(boundary) = extract_mime_param(content_type_raw, "boundary") else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some("OpenPGP/MIME multipart/signed header missing boundary".to_owned()),
        };
    };
    let parts = split_multipart_parts(body_bytes, &boundary);
    if parts.len() < 2 {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some("OpenPGP/MIME multipart/signed body missing signed payload".to_owned()),
        };
    }

    let verifiers = load_openpgp_verifiers(ctx);
    match verify_detached_signature_armored(parts[0], sig_block, &verifiers) {
        Ok(Some((fp, uid))) => MessageCryptoReport {
            status: MessageCryptoStatus::VerifiedSigned,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: Some(fp),
            signer_identity: uid,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "OpenPGP/MIME detached signature cryptographically verified against trusted key"
                    .to_owned(),
            ),
        },
        Ok(None) => MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(if verifiers.is_empty() {
                "OpenPGP/MIME signature detected; import the sender's OpenPGP public key in Settings -> Privacy & Shield to verify"
                    .to_owned()
            } else {
                "OpenPGP/MIME signature did not match any trusted OpenPGP public key".to_owned()
            }),
        },
        Err(err) => MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!("OpenPGP/MIME signature armor invalid: {err}")),
        },
    }
}

fn verify_openpgp_clearsigned_block(
    body_text: &str,
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
) -> MessageCryptoReport {
    let Some(block) = extract_armored_slice(body_text, PGP_SIGNED_BEGIN, PGP_SIGNATURE_END) else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some("Inline OpenPGP clearsigned block is incomplete".to_owned()),
        };
    };
    let verifiers = load_openpgp_verifiers(ctx);
    match verify_clearsigned_message(block, &verifiers) {
        Ok((_, Some((fp, uid)))) => MessageCryptoReport {
            status: MessageCryptoStatus::VerifiedSigned,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: Some(fp),
            signer_identity: uid,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "Inline OpenPGP clearsigned message cryptographically verified against trusted key"
                    .to_owned(),
            ),
        },
        Ok((_, None)) => MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(if verifiers.is_empty() {
                "Inline OpenPGP clearsigned message detected; import the sender's OpenPGP public key in Settings -> Privacy & Shield to verify"
                    .to_owned()
            } else {
                "Inline OpenPGP clearsigned signature did not match any trusted OpenPGP public key"
                    .to_owned()
            }),
        },
        Err(err) => MessageCryptoReport {
            status: MessageCryptoStatus::UntrustedSignature,
            protocol: Some(CryptoProtocol::OpenPgp),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(format!("Inline OpenPGP clearsigned block invalid: {err}")),
        },
    }
}

fn inspect_and_open_pqc_body(
    body_text: &str,
    ctx: &CryptoVerificationContext,
    autocrypt: Option<AutocryptHeader>,
) -> MessageCryptoReport {
    let Some(start) = body_text.find(PQC_MESSAGE_BEGIN) else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::DecryptionFailed(
                "missing PQC armor begin marker".to_owned(),
            ),
            protocol: Some(CryptoProtocol::EcclesiaPqc),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: None,
        };
    };
    let end = body_text[start..]
        .find(PQC_MESSAGE_END)
        .map(|rel| start + rel + PQC_MESSAGE_END.len())
        .unwrap_or(body_text.len());
    let block = &body_text[start..end];

    let ct = match unarmor_hybrid_ciphertext(block) {
        Ok(c) => c,
        Err(err) => {
            return MessageCryptoReport {
                status: MessageCryptoStatus::DecryptionFailed(err.to_string()),
                protocol: Some(CryptoProtocol::EcclesiaPqc),
                signer_fingerprint: None,
                signer_identity: None,
                trust_state: None,
                autocrypt,
                decrypted_plaintext: None,
                detail: Some("Hybrid PQC ciphertext framing is invalid".to_owned()),
            };
        }
    };

    let Some(ref secret_key) = ctx.own_pqc_secret_key else {
        return MessageCryptoReport {
            status: MessageCryptoStatus::EncryptedOnly,
            protocol: Some(CryptoProtocol::EcclesiaPqc),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "Encrypted with ML-KEM-1024 + X25519; local secret key is required to decrypt"
                    .to_owned(),
            ),
        };
    };

    match hybrid_open(secret_key, &ct, PQC_EMAIL_AAD) {
        Ok(plain_bytes) => {
            let plaintext = String::from_utf8_lossy(plain_bytes.as_slice()).into_owned();
            MessageCryptoReport {
                status: MessageCryptoStatus::EncryptedOnly,
                protocol: Some(CryptoProtocol::EcclesiaPqc),
                signer_fingerprint: None,
                signer_identity: None,
                trust_state: None,
                autocrypt,
                decrypted_plaintext: Some(plaintext),
                detail: Some(
                    "Decrypted locally with hybrid ML-KEM-1024 + X25519 + XChaCha20-Poly1305"
                        .to_owned(),
                ),
            }
        }
        Err(err) => MessageCryptoReport {
            status: MessageCryptoStatus::DecryptionFailed(err.to_string()),
            protocol: Some(CryptoProtocol::EcclesiaPqc),
            signer_fingerprint: None,
            signer_identity: None,
            trust_state: None,
            autocrypt,
            decrypted_plaintext: None,
            detail: Some(
                "Could not decrypt ML-KEM-1024 + X25519 envelope with local key".to_owned(),
            ),
        },
    }
}

fn import_smime_cert_from_cms_der(der: &[u8]) -> Result<ImportedPublicKey, CryptoBridgeError> {
    let cms = parse_cms_signed_data_der(der)?;
    let cert = cms.certificates.into_iter().next().ok_or_else(|| {
        CryptoBridgeError::MissingKey(
            "CMS SignedData contains no embedded X.509 certificate".to_owned(),
        )
    })?;
    Ok(ImportedPublicKey::SmimeCertificate {
        fingerprint_hex: hex::encode(cert.fingerprint_sha256),
        subject_cn: cert.subject_cn,
        subject_emails: cert.subject_emails,
        issuer_cn: cert.issuer_cn,
        not_before_unix: cert.not_before_unix,
        not_after_unix: cert.not_after_unix,
        algorithm: cert.algorithm,
        raw_der: cert.raw_der,
    })
}

const fn smime_trust_detail(state: CertificateTrustState) -> &'static str {
    match state {
        CertificateTrustState::TrustedVerified => {
            "S/MIME signature verified against trusted signer certificate"
        }
        CertificateTrustState::UntrustedSelfSigned => {
            "S/MIME signature is cryptographically valid, but signer certificate is not yet trusted"
        }
        CertificateTrustState::Expired => "S/MIME signer certificate has expired",
        CertificateTrustState::NotYetValid => "S/MIME signer certificate is not yet valid",
        CertificateTrustState::EmailMismatch => {
            "S/MIME signer certificate does not match the message From address"
        }
        CertificateTrustState::Revoked => "S/MIME signer certificate has been revoked",
        CertificateTrustState::InvalidSignature => {
            "S/MIME cryptographic signature verification failed"
        }
    }
}

fn build_plain_mime_entity(body_plain: &str) -> String {
    let normalized = body_plain.replace("\r\n", "\n").replace('\n', "\r\n");
    format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{normalized}"
    )
}

fn validate_header_line(value: &str, name: &str) -> Result<(), CryptoBridgeError> {
    if value.contains('\r') || value.contains('\n') {
        return Err(CryptoBridgeError::InvalidMessage(format!(
            "{name} header contains forbidden line break"
        )));
    }
    Ok(())
}

fn split_rfc5322_headers_and_body(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let sep = find_header_body_separator(raw);
    let (head_bytes, body_bytes) = match sep {
        Some((idx, len)) => (&raw[..idx], &raw[idx + len..]),
        None => (raw, &[][..]),
    };

    let head_str = String::from_utf8_lossy(head_bytes);
    let mut unfolded_lines: Vec<String> = Vec::new();
    for raw_line in head_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(prev) = unfolded_lines.last_mut() {
                prev.push(' ');
                prev.push_str(line.trim());
            }
        } else if !line.is_empty() {
            unfolded_lines.push(line.to_owned());
        }
    }

    let mut headers = Vec::with_capacity(unfolded_lines.len());
    for line in unfolded_lines {
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), val.trim().to_owned()));
        }
    }
    (headers, body_bytes)
}

fn find_header_body_separator(raw: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if raw[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

fn find_header_value(headers: &[(String, String)], name_lower: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k == name_lower)
        .map(|(_, v)| v.clone())
}

fn extract_bare_email(raw_from: &str) -> String {
    if let Some(open) = raw_from.find('<')
        && let Some(close) = raw_from[open + 1..].find('>')
    {
        return raw_from[open + 1..open + 1 + close]
            .trim()
            .to_ascii_lowercase();
    }
    raw_from.trim().trim_matches('"').to_ascii_lowercase()
}

fn extract_mime_param(header_val: &str, param_name: &str) -> Option<String> {
    for segment in header_val.split(';').skip(1) {
        let trimmed = segment.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(param_name) {
            let cleaned = v.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn split_multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut positions = Vec::new();

    let mut pos = 0usize;
    while pos + delim_bytes.len() <= body.len() {
        if let Some(rel) = find_subslice(&body[pos..], delim_bytes) {
            let abs = pos + rel;
            let at_line_start = abs == 0 || body[abs - 1] == b'\n';
            if at_line_start {
                positions.push(abs);
            }
            pos = abs + delim_bytes.len();
        } else {
            break;
        }
    }

    let mut parts = Vec::new();
    for pair in positions.windows(2) {
        let start_marker = pair[0];
        let next_marker = pair[1];
        let after_delim = start_marker + delim_bytes.len();
        if body[after_delim..].starts_with(b"--") {
            break;
        }
        let part_start = if body[after_delim..].starts_with(b"\r\n") {
            after_delim + 2
        } else if body[after_delim..].starts_with(b"\n") {
            after_delim + 1
        } else {
            continue;
        };
        let mut part_end = next_marker;
        if part_end >= part_start + 2 && &body[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end >= part_start + 1 && body[part_end - 1] == b'\n' {
            part_end -= 1;
        }
        if part_end >= part_start {
            parts.push(&body[part_start..part_end]);
        }
    }
    parts
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_openpgp_armor(
    text: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Vec<u8>, CryptoBridgeError> {
    let start = text.find(begin_marker).ok_or_else(|| {
        CryptoBridgeError::InvalidArmor(format!("missing `{begin_marker}` marker"))
    })?;
    let after_begin = &text[start + begin_marker.len()..];
    let end = after_begin
        .find(end_marker)
        .ok_or_else(|| CryptoBridgeError::InvalidArmor(format!("missing `{end_marker}` marker")))?;
    let inner = &after_begin[..end];

    let mut b64 = String::with_capacity(inner.len());
    let mut expected_crc: Option<u32> = None;
    let mut in_headers = true;

    for raw_line in inner.lines() {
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
        if line.is_empty() {
            continue;
        }
        if let Some(crc_b64) = line.strip_prefix('=') {
            let crc_bytes = BASE64_STANDARD
                .decode(crc_b64.trim().as_bytes())
                .map_err(|err| {
                    CryptoBridgeError::InvalidArmor(format!("bad CRC24 base64: {err}"))
                })?;
            if crc_bytes.len() != 3 {
                return Err(CryptoBridgeError::InvalidArmor(
                    "invalid OpenPGP CRC24 length".to_owned(),
                ));
            }
            expected_crc = Some(
                (u32::from(crc_bytes[0]) << 16)
                    | (u32::from(crc_bytes[1]) << 8)
                    | u32::from(crc_bytes[2]),
            );
            break;
        }
        b64.push_str(line);
    }

    if b64.is_empty() {
        return Err(CryptoBridgeError::InvalidArmor(
            "empty OpenPGP armored payload".to_owned(),
        ));
    }

    let decoded = BASE64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|err| CryptoBridgeError::InvalidArmor(format!("invalid base64: {err}")))?;

    if let Some(crc) = expected_crc {
        let actual = openpgp_crc24(&decoded);
        if actual != crc {
            return Err(CryptoBridgeError::InvalidArmor(format!(
                "OpenPGP armor CRC24 mismatch (expected 0x{crc:06x}, computed 0x{actual:06x})"
            )));
        }
    }

    Ok(decoded)
}

fn decode_simple_armor(
    text: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Vec<u8>, CryptoBridgeError> {
    let start = text.find(begin_marker).ok_or_else(|| {
        CryptoBridgeError::InvalidArmor(format!("missing `{begin_marker}` marker"))
    })?;
    let after_begin = &text[start + begin_marker.len()..];
    let end = after_begin
        .find(end_marker)
        .ok_or_else(|| CryptoBridgeError::InvalidArmor(format!("missing `{end_marker}` marker")))?;
    let compact: String = after_begin[..end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains(':'))
        .collect();
    BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| CryptoBridgeError::InvalidArmor(format!("invalid armor base64: {err}")))
}

/// Computes the standard RFC 4880 §6.1 CRC-24 checksum over `data`.
fn openpgp_crc24(data: &[u8]) -> u32 {
    const INIT: u32 = 0x00B7_04CE;
    const POLY: u32 = 0x0186_4CFB;

    let mut crc = INIT;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use ecclesiamail_crypto::pqc::HybridKemKeypair;

    use super::*;

    fn sample_openpgp_v4_key_packets() -> Vec<u8> {
        // Minimal valid RFC 4880 new-format tag 6 (public key v4) + tag 13 (User ID).
        let mut pk_body = Vec::new();
        pk_body.push(4); // version 4
        pk_body.extend_from_slice(&1_735_603_200_u32.to_be_bytes()); // creation timestamp
        pk_body.push(22); // EdDSA legacy algorithm id
        pk_body.extend_from_slice(&[0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]);
        pk_body.extend_from_slice(&[0x01, 0x07, 0x40]);
        pk_body.extend_from_slice(&[0x42; 32]);

        let uid = b"Alice Example <alice@example.org>";

        let mut packets = Vec::new();
        packets.push(0xc0 | 6); // new format tag 6
        packets.push(pk_body.len() as u8);
        packets.extend_from_slice(&pk_body);
        packets.push(0xc0 | 13); // new format tag 13 (User ID)
        packets.push(uid.len() as u8);
        packets.extend_from_slice(uid);
        packets
    }

    fn sample_smime_signer(email: &str) -> SmimeSignerInfo {
        SmimeSignerInfo {
            subject_cn: "Alice Example".to_owned(),
            subject_emails: vec![email.to_owned()],
            issuer_cn: "EcclesiaMail Test CA".to_owned(),
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_900_000_000,
            signing_time_unix: 1_760_000_000,
        }
    }

    #[test]
    fn autocrypt_header_round_trips_and_extracts_from_rfc5322() {
        let key_packets = sample_openpgp_v4_key_packets();
        let header = create_autocrypt_header(
            "alice@example.org",
            AutocryptPreferEncrypt::Mutual,
            key_packets.clone(),
        )
        .expect("create autocrypt header");

        let line = build_autocrypt_header_line(&header);
        assert!(line.starts_with("Autocrypt: addr=alice@example.org; prefer-encrypt=mutual;"));

        let reparsed = parse_autocrypt(&line).expect("parse full autocrypt line");
        assert_eq!(reparsed, header);

        let raw_msg = format!(
            "From: alice@example.org\r\nTo: bob@example.org\r\n{line}\r\nSubject: Hi\r\n\r\nHello"
        );
        let extracted = extract_autocrypt_from_rfc5322(raw_msg.as_bytes())
            .expect("autocrypt header present")
            .expect("autocrypt header valid");
        assert_eq!(extracted.addr, "alice@example.org");
        assert_eq!(extracted.prefer_encrypt, AutocryptPreferEncrypt::Mutual);
        assert_eq!(extracted.keydata, key_packets);

        let wkd = lookup_wkd_endpoints("alice@example.org").expect("wkd uris");
        assert!(wkd.advanced_uri.contains("openpgpkey.example.org"));
        assert!(
            wkd.direct_uri
                .contains("example.org/.well-known/openpgpkey/hu/")
        );
    }

    #[test]
    fn smime_ed25519_and_p256_sign_and_verify_round_trip() {
        let draft = OutboundMimeDraft {
            from: "Alice Example <alice@example.org>".to_owned(),
            to: vec!["bob@example.org".to_owned()],
            subject: "Signed contract".to_owned(),
            body_plain: "Confirmed terms for Q4.".to_owned(),
            autocrypt: None,
        };
        let signer = sample_smime_signer("alice@example.org");
        let seed = [0x17u8; 32];

        let signed_ed =
            sign_outbound_smime_ed25519(&draft, &seed, &signer).expect("ed25519 sign succeeds");
        let fp_bytes = hex::decode(&signed_ed.signer_fingerprint_hex).expect("hex fp");
        let fp_arr: [u8; 32] = fp_bytes.try_into().expect("32-byte fp");

        let trusted_ctx = CryptoVerificationContext {
            trusted_smime_fingerprints: vec![fp_arr],
            revoked_smime_fingerprints: Vec::new(),
            trusted_openpgp_fingerprints: Vec::new(),
            trusted_openpgp_pubkeys_armored: Vec::new(),
            own_openpgp_secret_keys: Vec::new(),
            own_pqc_secret_key: None,
            now_unix: 1_760_000_050,
        };
        let report = inspect_and_verify_rfc5322(&signed_ed.raw_rfc5322, &trusted_ctx);
        assert_eq!(report.status, MessageCryptoStatus::VerifiedSigned);
        assert_eq!(report.protocol, Some(CryptoProtocol::Smime));
        assert_eq!(
            report.trust_state,
            Some(CertificateTrustState::TrustedVerified)
        );
        assert_eq!(report.signer_identity.as_deref(), Some("Alice Example"));

        // Untrusted certificate yields UntrustedSignature with UntrustedSelfSigned.
        let untrusted_ctx = CryptoVerificationContext {
            now_unix: 1_760_000_050,
            ..CryptoVerificationContext::default()
        };
        let untrusted_report = inspect_and_verify_rfc5322(&signed_ed.raw_rfc5322, &untrusted_ctx);
        assert_eq!(
            untrusted_report.status,
            MessageCryptoStatus::UntrustedSignature
        );
        assert_eq!(
            untrusted_report.trust_state,
            Some(CertificateTrustState::UntrustedSelfSigned)
        );

        // Tampering with the body breaks cryptographic verification.
        let mut tampered = String::from_utf8(signed_ed.raw_rfc5322.clone()).expect("utf8");
        tampered = tampered.replace("Confirmed terms for Q4.", "Tampered terms for Q4.");
        let tampered_report = inspect_and_verify_rfc5322(tampered.as_bytes(), &trusted_ctx);
        assert_eq!(
            tampered_report.status,
            MessageCryptoStatus::UntrustedSignature
        );
        assert_eq!(
            tampered_report.trust_state,
            Some(CertificateTrustState::InvalidSignature)
        );

        // ECDSA P-256 round-trip.
        let p256_scalar = [0x29u8; 32];
        let signed_p256 =
            sign_outbound_smime_p256(&draft, &p256_scalar, &signer).expect("p256 sign succeeds");
        let p256_fp: [u8; 32] = hex::decode(&signed_p256.signer_fingerprint_hex)
            .expect("p256 hex fp")
            .try_into()
            .expect("32-byte p256 fp");
        let p256_ctx = CryptoVerificationContext {
            trusted_smime_fingerprints: vec![p256_fp],
            now_unix: 1_760_000_050,
            ..CryptoVerificationContext::default()
        };
        let p256_report = inspect_and_verify_rfc5322(&signed_p256.raw_rfc5322, &p256_ctx);
        assert_eq!(p256_report.status, MessageCryptoStatus::VerifiedSigned);
        assert_eq!(p256_report.protocol, Some(CryptoProtocol::Smime));
    }

    #[test]
    fn hybrid_pqc_encrypt_and_decrypt_round_trip() {
        let recipient = HybridKemKeypair::generate().expect("generate pqc keypair");
        let wrong = HybridKemKeypair::generate().expect("generate wrong keypair");
        let draft = OutboundMimeDraft {
            from: "alice@example.org".to_owned(),
            to: vec!["bob@example.org".to_owned()],
            subject: "Quantum-safe note".to_owned(),
            body_plain: "Post-quantum secret payload.".to_owned(),
            autocrypt: None,
        };

        let raw = build_encrypted_pqc_rfc5322(&draft, recipient.public_key())
            .expect("encrypt pqc rfc5322");

        let ok_ctx = CryptoVerificationContext {
            own_pqc_secret_key: Some(recipient.secret_key().clone()),
            ..CryptoVerificationContext::default()
        };
        let report = inspect_and_verify_rfc5322(&raw, &ok_ctx);
        assert_eq!(report.status, MessageCryptoStatus::EncryptedOnly);
        assert_eq!(report.protocol, Some(CryptoProtocol::EcclesiaPqc));
        assert_eq!(
            report.decrypted_plaintext.as_deref(),
            Some("Post-quantum secret payload.")
        );

        let wrong_ctx = CryptoVerificationContext {
            own_pqc_secret_key: Some(wrong.secret_key().clone()),
            ..CryptoVerificationContext::default()
        };
        let failed = inspect_and_verify_rfc5322(&raw, &wrong_ctx);
        assert!(matches!(
            failed.status,
            MessageCryptoStatus::DecryptionFailed(_)
        ));
    }

    #[test]
    fn detects_openpgp_and_smime_enveloped_messages() {
        let ctx = CryptoVerificationContext::default();

        let pgp_mime = concat!(
            "From: alice@example.org\r\n",
            "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n",
            "--b1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n",
            "--b1\r\nContent-Type: application/octet-stream\r\n\r\n",
            "-----BEGIN PGP MESSAGE-----\r\n\r\nwV4DAAAA\r\n-----END PGP MESSAGE-----\r\n--b1--\r\n"
        );
        let pgp_rep = inspect_and_verify_rfc5322(pgp_mime.as_bytes(), &ctx);
        assert_eq!(pgp_rep.status, MessageCryptoStatus::EncryptedOnly);
        assert_eq!(pgp_rep.protocol, Some(CryptoProtocol::OpenPgp));

        let smime_env = concat!(
            "From: alice@example.org\r\n",
            "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\r\n"
        );
        let smime_rep = inspect_and_verify_rfc5322(smime_env.as_bytes(), &ctx);
        assert_eq!(smime_rep.status, MessageCryptoStatus::EncryptedOnly);
        assert_eq!(smime_rep.protocol, Some(CryptoProtocol::Smime));
    }

    #[test]
    fn openpgp_mime_decrypt_and_multipart_signed_verify_round_trip() {
        let (sec_armor, pub_armor) = ecclesiamail_crypto::generate_curve25519_keypair_armored(
            "Ada Lovelace <ada@example.org>",
            "test-pgp-pass",
        )
        .expect("keygen");
        let unlocked = ecclesiamail_crypto::unlock_secret_key_armored(&sec_armor, b"test-pgp-pass")
            .expect("unlock");
        let pub_handle =
            ecclesiamail_crypto::parse_public_key_armored(&pub_armor).expect("parse pub");

        // 1. OpenPGP/MIME multipart/encrypted with embedded signature -> VerifiedEncrypted + plaintext!
        let encrypted_armor = ecclesiamail_crypto::encrypt_armored_message(
            b"Confidential pure-Rust rPGP body.",
            &[pub_handle],
            Some(&unlocked),
        )
        .expect("encrypt");
        let pgp_mime_enc = format!(
            "From: Ada Lovelace <ada@example.org>\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc1\"\r\n\r\n\
             --enc1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
             --enc1\r\nContent-Type: application/octet-stream\r\n\r\n{encrypted_armor}\r\n--enc1--\r\n"
        );
        let ctx = CryptoVerificationContext {
            trusted_openpgp_pubkeys_armored: vec![pub_armor.clone()],
            own_openpgp_secret_keys: vec![(sec_armor, "test-pgp-pass".to_owned())],
            ..CryptoVerificationContext::default()
        };
        let enc_rep = inspect_and_verify_rfc5322(pgp_mime_enc.as_bytes(), &ctx);
        assert_eq!(enc_rep.status, MessageCryptoStatus::VerifiedEncrypted);
        assert_eq!(enc_rep.protocol, Some(CryptoProtocol::OpenPgp));
        assert_eq!(
            enc_rep.decrypted_plaintext.as_deref(),
            Some("Confidential pure-Rust rPGP body.")
        );
        assert_eq!(
            enc_rep.signer_fingerprint.as_deref(),
            Some(unlocked.fingerprint_hex())
        );

        // 2. OpenPGP/MIME multipart/signed detached signature -> VerifiedSigned (and rejects tampered body!).
        let inner_entity = "Content-Type: text/plain; charset=utf-8\r\n\r\nSigned OpenPGP note.";
        let sig_armor =
            ecclesiamail_crypto::sign_detached_armored(inner_entity.as_bytes(), &unlocked)
                .expect("sign detached");
        let pgp_mime_signed = format!(
            "From: Ada Lovelace <ada@example.org>\r\n\
             Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"sig1\"\r\n\r\n\
             --sig1\r\n{inner_entity}\r\n\
             --sig1\r\nContent-Type: application/pgp-signature\r\n\r\n{sig_armor}\r\n--sig1--\r\n"
        );
        let sig_rep = inspect_and_verify_rfc5322(pgp_mime_signed.as_bytes(), &ctx);
        assert_eq!(sig_rep.status, MessageCryptoStatus::VerifiedSigned);
        assert_eq!(
            sig_rep.signer_fingerprint.as_deref(),
            Some(unlocked.fingerprint_hex())
        );

        let tampered_signed = pgp_mime_signed.replace("Signed OpenPGP note.", "Tampered note.");
        let tampered_rep = inspect_and_verify_rfc5322(tampered_signed.as_bytes(), &ctx);
        assert_eq!(tampered_rep.status, MessageCryptoStatus::UntrustedSignature);
    }

    #[test]
    fn exports_and_imports_openpgp_and_pqc_public_keys_with_crc24() {
        let packets = sample_openpgp_v4_key_packets();
        let armored =
            export_openpgp_public_key_armor(&packets).expect("export openpgp public key armor");
        assert!(armored.contains(PGP_PUBLIC_KEY_BEGIN));
        assert!(armored.contains(PGP_PUBLIC_KEY_END));

        let imported =
            import_public_key_material(armored.as_bytes()).expect("import armored openpgp key");
        match imported {
            ImportedPublicKey::OpenPgp {
                summary,
                raw_packets,
            } => {
                assert_eq!(summary.primary_key_version, 4);
                assert_eq!(
                    summary.user_ids,
                    vec!["Alice Example <alice@example.org>".to_owned()]
                );
                assert_eq!(raw_packets, packets);
            }
            other => panic!("expected OpenPgp key, got {other:?}"),
        }

        let kp = HybridKemKeypair::generate().expect("pqc keypair");
        let pqc_armor = export_pqc_public_key_armor(kp.public_key());
        let imported_pqc =
            import_public_key_material(pqc_armor.as_bytes()).expect("import pqc armor");
        match imported_pqc {
            ImportedPublicKey::EcclesiaPqc { public_key, .. } => {
                assert_eq!(&public_key, kp.public_key());
            }
            other => panic!("expected EcclesiaPqc key, got {other:?}"),
        }
    }
}
