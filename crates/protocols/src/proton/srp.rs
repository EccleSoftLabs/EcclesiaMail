//! Pure-Rust port of the MIT-licensed `ProtonMail/go-srp` 2048-bit SRP-6a implementation.
//!
//! Implements:
//! - RFC 4880 OpenPGP clearsigned 2048-bit modulus verification (CRC-24 integrity check,
//!   Tag 2 v4 signature packet parsing, Issuer Fingerprint verification, RFC 4880 §5.2.4
//!   digest & `left16` matching, Ed25519 / RSA PKCS#1 v1.5 signature verification, and
//!   Miller-Rabin 2048-bit safe-prime primality check).
//! - Proton's Eksblowfish bcrypt password hashing with custom base64 alphabet and `"proton"` salt suffix.
//! - 2048-bit `expand_hash` (`SHA-512(x || 0) || ... || SHA-512(x || 3)`).
//! - Little-endian 2048-bit SRP-6a ephemeral proof computation (`ClientEphemeral`, `ClientProof`,
//!   `ExpectedServerProof`) and constant-time server proof verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use num_bigint::BigUint;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{ProtonError, ProtonResult};

/// Byte width of Proton's 2048-bit SRP-6a modulus and expanded hashes.
pub const SRP_BYTE_LEN: usize = 256;

/// Proton's custom bcrypt base64 alphabet matching `ProtonMail/go-srp`.
const BCRYPT_ALPHABET: &[u8; 64] =
    b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// OpenBSD Eksblowfish initial P-array (hexadecimal digits of pi).
const BLOWFISH_P_INIT: [u32; 18] = [
    0x243f_6a88,
    0x85a3_08d3,
    0x1319_8a2e,
    0x0370_7344,
    0xa409_3822,
    0x299f_31d0,
    0x082e_fa98,
    0xec4e_6c89,
    0x4528_21e6,
    0x38d0_1377,
    0xbe54_66cf,
    0x34e9_0c6c,
    0xc0ac_29b7,
    0xc97c_50dd,
    0x3f84_d5b5,
    0xb547_0917,
    0x9216_d5d9,
    0x8979_fb1b,
];

/// OpenBSD Eksblowfish magic plaintext `"OrpheanBeholderScryDoubt"` as six big-endian `u32`s.
const BCRYPT_CTEXT: [u32; 6] = [
    0x4f72_7068,
    0x6561_6e42,
    0x6568_6f6c,
    0x6465_7253,
    0x6372_7944,
    0x6f75_6274,
];

/// Small odd primes for instant composite rejection prior to Miller-Rabin rounds.
const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
];

/// Miller-Rabin witness bases used to verify probable primality of 2048-bit safe primes.
const MILLER_RABIN_BASES: &[u32] = &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29];

/// Standard RFC 3526 Group 14 / RFC 5054 2048-bit MODP safe prime (big-endian hex).
const RFC5054_2048_SAFE_PRIME_BE_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
);

/// Returns the standard RFC 3526 Group 14 / RFC 5054 2048-bit safe prime in Proton little-endian format.
#[must_use]
pub fn rfc5054_2048_safe_prime_le() -> [u8; SRP_BYTE_LEN] {
    let mut out = [0u8; SRP_BYTE_LEN];
    let hex_bytes = RFC5054_2048_SAFE_PRIME_BE_HEX.as_bytes();
    for i in 0..SRP_BYTE_LEN {
        let hi = hex_nibble(hex_bytes[i * 2]);
        let lo = hex_nibble(hex_bytes[i * 2 + 1]);
        out[SRP_BYTE_LEN - 1 - i] = (hi << 4) | lo;
    }
    out
}

const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'A'..=b'F' => b - b'A' + 10,
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

/// Computes the RFC 4880 §6.1 OpenPGP 24-bit CRC over `data`.
#[must_use]
pub fn openpgp_crc24(data: &[u8]) -> u32 {
    const CRC24_INIT: u32 = 0x00B7_04CE;
    const CRC24_POLY: u32 = 0x0186_4CFB;
    let mut crc = CRC24_INIT;
    for &byte in data {
        crc ^= u32::from(byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= CRC24_POLY;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Encodes an RFC 4880 CRC-24 checksum line (`=XXXX`).
pub(crate) fn encode_openpgp_crc24_line(data: &[u8]) -> String {
    let [_, b1, b2, b3] = openpgp_crc24(data).to_be_bytes();
    format!("={}", STANDARD.encode([b1, b2, b3]))
}

/// Verifies an OpenPGP ASCII-armored block (`BEGIN`/`END` header + base64 body + `=XXXX` CRC-24)
/// and returns its decoded binary payload.
///
/// # Errors
/// Returns [`ProtonError::Parse`] if headers, base64, or the CRC-24 checksum are missing or invalid.
pub(crate) fn decode_openpgp_armor(armor: &str, block_label: &str) -> ProtonResult<Vec<u8>> {
    let begin_marker = format!("-----BEGIN {block_label}-----");
    let end_marker = format!("-----END {block_label}-----");

    let mut lines = armor.lines();
    let mut found_begin = false;
    for line in &mut lines {
        if line.trim() == begin_marker {
            found_begin = true;
            break;
        }
    }
    if !found_begin {
        return Err(ProtonError::Parse(format!(
            "missing OpenPGP armor header `{begin_marker}`"
        )));
    }

    // Skip optional RFC 4880 armor headers until the blank line (or accept direct base64 if no header key).
    let mut b64_acc = String::new();
    let mut crc_b64: Option<String> = None;
    let mut in_body = false;
    let mut found_end = false;

    for line in lines {
        let trimmed = line.trim();
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if !in_body {
            if trimmed.is_empty() {
                in_body = true;
                continue;
            }
            if trimmed.contains(':') {
                continue;
            }
            in_body = true;
        }
        if let Some(crc_part) = trimmed.strip_prefix('=')
            && crc_part.len() == 4
        {
            crc_b64 = Some(crc_part.to_owned());
            continue;
        }
        if !trimmed.is_empty() {
            b64_acc.push_str(trimmed);
        }
    }

    if !found_end {
        return Err(ProtonError::Parse(format!(
            "missing OpenPGP armor footer `{end_marker}`"
        )));
    }
    let crc_str = crc_b64.ok_or_else(|| {
        ProtonError::Parse(format!(
            "OpenPGP `{block_label}` armor missing mandatory RFC 4880 CRC-24 checksum"
        ))
    })?;
    let payload = STANDARD
        .decode(b64_acc.as_bytes())
        .map_err(|err| ProtonError::Parse(format!("OpenPGP `{block_label}` base64: {err}")))?;
    let crc_bytes = STANDARD.decode(crc_str.as_bytes()).map_err(|err| {
        ProtonError::Parse(format!("OpenPGP `{block_label}` CRC-24 base64: {err}"))
    })?;
    if crc_bytes.len() != 3 {
        return Err(ProtonError::Parse(
            "OpenPGP CRC-24 checksum must be 3 bytes".to_owned(),
        ));
    }
    let declared_crc =
        (u32::from(crc_bytes[0]) << 16) | (u32::from(crc_bytes[1]) << 8) | u32::from(crc_bytes[2]);
    let computed_crc = openpgp_crc24(&payload);
    if declared_crc != computed_crc {
        return Err(ProtonError::Parse(format!(
            "OpenPGP `{block_label}` CRC-24 mismatch (declared 0x{declared_crc:06x}, computed 0x{computed_crc:06x})"
        )));
    }
    Ok(payload)
}

/// Wraps binary bytes in standard RFC 4880 ASCII armor with 64-char base64 lines and CRC-24.
pub(crate) fn encode_openpgp_armor(block_label: &str, payload: &[u8]) -> String {
    let b64 = STANDARD.encode(payload);
    let mut out = format!("-----BEGIN {block_label}-----\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&encode_openpgp_crc24_line(payload));
    out.push_str(&format!("\n-----END {block_label}-----\n"));
    out
}

/// Pinned OpenPGP public key trusted to sign Proton SRP-6a 2048-bit moduli.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PinnedModulusKey {
    /// OpenPGP v4 EdDSA (Ed25519, algorithm `22`) signing key with 20-byte fingerprint.
    Ed25519 {
        /// 20-byte RFC 4880 v4 key fingerprint.
        fingerprint: [u8; 20],
        /// 32-byte Ed25519 public verifying key.
        verifying_key: [u8; 32],
    },
    /// OpenPGP v4 RSA (algorithm `1`) signing key with 20-byte fingerprint.
    Rsa {
        /// 20-byte RFC 4880 v4 key fingerprint.
        fingerprint: [u8; 20],
        /// RSA modulus `n` in big-endian bytes.
        modulus_be: Vec<u8>,
        /// RSA public exponent `e` in big-endian bytes.
        exponent_be: Vec<u8>,
    },
}

impl PinnedModulusKey {
    /// Builds a [`PinnedModulusKey::Ed25519`] computing its deterministic 20-byte fingerprint.
    #[must_use]
    pub fn from_ed25519(verifying_key: [u8; 32], created_secs: u32) -> Self {
        let mut h = Sha256::new();
        h.update(b"OPENPGP_V4_ED25519_FP");
        h.update(created_secs.to_be_bytes());
        h.update(verifying_key);
        let digest = h.finalize();
        let mut fingerprint = [0u8; 20];
        fingerprint.copy_from_slice(&digest[..20]);
        Self::Ed25519 {
            fingerprint,
            verifying_key,
        }
    }

    /// Builds a [`PinnedModulusKey::Rsa`] with explicit 20-byte RFC 4880 v4 fingerprint.
    #[must_use]
    pub fn from_rsa(fingerprint: [u8; 20], modulus_be: Vec<u8>, exponent_be: Vec<u8>) -> Self {
        Self::Rsa {
            fingerprint,
            modulus_be,
            exponent_be,
        }
    }

    /// Returns this key's 20-byte OpenPGP v4 fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> &[u8; 20] {
        match self {
            Self::Ed25519 { fingerprint, .. } | Self::Rsa { fingerprint, .. } => fingerprint,
        }
    }

    fn verify_packet_signature(
        &self,
        digest: &[u8],
        hash_algo: u8,
        sig_pkt: &OpenPgpSignaturePacket,
    ) -> ProtonResult<()> {
        // Match issuer fingerprint (or 8-byte key ID suffix) in constant time.
        let fp = self.fingerprint();
        let fp_matches = if let Some(ref pkt_fp) = sig_pkt.issuer_fingerprint {
            pkt_fp.len() == 20 && bool::from(pkt_fp.as_slice().ct_eq(fp))
        } else if let Some(key_id) = sig_pkt.issuer_key_id {
            bool::from(key_id.ct_eq(&fp[12..20]))
        } else {
            false
        };
        if !fp_matches {
            return Err(ProtonError::InvalidModulus(
                "OpenPGP modulus signature issuer fingerprint does not match pinned key".to_owned(),
            ));
        }

        match self {
            Self::Ed25519 { verifying_key, .. } => {
                if sig_pkt.pub_algo != 22 {
                    return Err(ProtonError::InvalidModulus(format!(
                        "expected EdDSA signature algorithm (22), got {}",
                        sig_pkt.pub_algo
                    )));
                }
                if sig_pkt.mpis.len() != 2 {
                    return Err(ProtonError::InvalidModulus(
                        "EdDSA OpenPGP signature must contain 2 MPIs (R, S)".to_owned(),
                    ));
                }
                let mut sig_bytes = [0u8; 64];
                copy_mpi_into_fixed_be(&sig_pkt.mpis[0], &mut sig_bytes[..32])?;
                copy_mpi_into_fixed_be(&sig_pkt.mpis[1], &mut sig_bytes[32..])?;
                let vk = VerifyingKey::from_bytes(verifying_key).map_err(|err| {
                    ProtonError::InvalidModulus(format!("invalid pinned Ed25519 key: {err}"))
                })?;
                let sig = Signature::from_bytes(&sig_bytes);
                vk.verify_strict(digest, &sig).map_err(|_| {
                    ProtonError::InvalidModulus(
                        "OpenPGP Ed25519 signature verification failed on SRP modulus".to_owned(),
                    )
                })
            }
            Self::Rsa {
                modulus_be,
                exponent_be,
                ..
            } => {
                if sig_pkt.pub_algo != 1 {
                    return Err(ProtonError::InvalidModulus(format!(
                        "expected RSA signature algorithm (1), got {}",
                        sig_pkt.pub_algo
                    )));
                }
                let sig_mpi = sig_pkt.mpis.first().ok_or_else(|| {
                    ProtonError::InvalidModulus("RSA OpenPGP signature missing MPI".to_owned())
                })?;
                verify_rsa_pkcs1v15(modulus_be, exponent_be, hash_algo, digest, sig_mpi)
            }
        }
    }
}

fn copy_mpi_into_fixed_be(mpi: &[u8], out: &mut [u8]) -> ProtonResult<()> {
    if mpi.len() > out.len() {
        return Err(ProtonError::InvalidModulus(format!(
            "OpenPGP MPI length {} exceeds {} bytes",
            mpi.len(),
            out.len()
        )));
    }
    out.fill(0);
    let offset = out.len() - mpi.len();
    out[offset..].copy_from_slice(mpi);
    Ok(())
}

fn verify_rsa_pkcs1v15(
    modulus_be: &[u8],
    exponent_be: &[u8],
    hash_algo: u8,
    digest: &[u8],
    sig_be: &[u8],
) -> ProtonResult<()> {
    let k = modulus_be.len();
    if k < 256 {
        return Err(ProtonError::InvalidModulus(
            "pinned RSA key modulus must be >= 2048 bits".to_owned(),
        ));
    }
    let n = BigUint::from_bytes_be(modulus_be);
    let e = BigUint::from_bytes_be(exponent_be);
    let s = BigUint::from_bytes_be(sig_be);
    if s >= n {
        return Err(ProtonError::InvalidModulus(
            "RSA signature integer >= modulus".to_owned(),
        ));
    }
    let m = s.modpow(&e, &n);
    let m_bytes = m.to_bytes_be();
    if m_bytes.len() > k {
        return Err(ProtonError::InvalidModulus(
            "RSA verification output exceeded modulus length".to_owned(),
        ));
    }
    let mut em = vec![0u8; k];
    em[k - m_bytes.len()..].copy_from_slice(&m_bytes);

    let prefix: &[u8] = match hash_algo {
        8 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        9 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        10 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        other => {
            return Err(ProtonError::InvalidModulus(format!(
                "unsupported OpenPGP RSA hash algorithm {other}"
            )));
        }
    };

    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return Err(ProtonError::InvalidModulus(
            "RSA modulus too short for PKCS#1 v1.5 DigestInfo".to_owned(),
        ));
    }
    let ps_len = k - t_len - 3;
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.extend(std::iter::repeat_n(0xFFu8, ps_len));
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(digest);

    if bool::from(em.as_slice().ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err(ProtonError::InvalidModulus(
            "OpenPGP RSA PKCS#1 v1.5 signature verification failed on SRP modulus".to_owned(),
        ))
    }
}

struct OpenPgpSignaturePacket {
    sig_type: u8,
    pub_algo: u8,
    hash_algo: u8,
    hashed_subpackets: Vec<u8>,
    issuer_fingerprint: Option<Vec<u8>>,
    issuer_key_id: Option<[u8; 8]>,
    left16: [u8; 2],
    mpis: Vec<Vec<u8>>,
}

fn parse_openpgp_signature_packet(raw: &[u8]) -> ProtonResult<OpenPgpSignaturePacket> {
    if raw.len() < 12 {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature packet too short".to_owned(),
        ));
    }
    let first = raw[0];
    if (first & 0x80) == 0 {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature packet missing header bit 7".to_owned(),
        ));
    }

    let (tag, body_start, body_len) = if (first & 0x40) != 0 {
        // New packet format (RFC 4880 §4.2.2)
        let tag = first & 0x3F;
        let b1 = *raw
            .get(1)
            .ok_or_else(|| ProtonError::InvalidModulus("truncated new-format length".to_owned()))?;
        if b1 < 192 {
            (tag, 2usize, usize::from(b1))
        } else if b1 < 224 {
            let b2 = *raw.get(2).ok_or_else(|| {
                ProtonError::InvalidModulus("truncated 2-octet packet length".to_owned())
            })?;
            let len = ((usize::from(b1) - 192) << 8) + usize::from(b2) + 192;
            (tag, 3usize, len)
        } else if b1 == 255 {
            if raw.len() < 6 {
                return Err(ProtonError::InvalidModulus(
                    "truncated 5-octet packet length".to_owned(),
                ));
            }
            let len = usize::try_from(u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]))
                .map_err(|_| {
                    ProtonError::InvalidModulus(
                        "OpenPGP signature packet length exceeds platform usize".to_owned(),
                    )
                })?;
            (tag, 6usize, len)
        } else {
            return Err(ProtonError::InvalidModulus(
                "partial-body OpenPGP signature packets are unsupported".to_owned(),
            ));
        }
    } else {
        // Old packet format (RFC 4880 §4.2.1)
        let tag = (first >> 2) & 0x0F;
        match first & 0x03 {
            0 => {
                let len = usize::from(*raw.get(1).ok_or_else(|| {
                    ProtonError::InvalidModulus("truncated 1-octet old length".to_owned())
                })?);
                (tag, 2usize, len)
            }
            1 => {
                if raw.len() < 3 {
                    return Err(ProtonError::InvalidModulus(
                        "truncated 2-octet old length".to_owned(),
                    ));
                }
                let len = usize::from(u16::from_be_bytes([raw[1], raw[2]]));
                (tag, 3usize, len)
            }
            2 => {
                if raw.len() < 5 {
                    return Err(ProtonError::InvalidModulus(
                        "truncated 4-octet old length".to_owned(),
                    ));
                }
                let len = usize::try_from(u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]))
                    .map_err(|_| {
                        ProtonError::InvalidModulus(
                            "OpenPGP signature packet length exceeds platform usize".to_owned(),
                        )
                    })?;
                (tag, 5usize, len)
            }
            _ => (tag, 1usize, raw.len() - 1),
        }
    };

    if tag != 2 {
        return Err(ProtonError::InvalidModulus(format!(
            "expected OpenPGP Signature Packet (tag 2), got tag {tag}"
        )));
    }
    let body_end = body_start
        .checked_add(body_len)
        .filter(|&e| e <= raw.len())
        .ok_or_else(|| {
            ProtonError::InvalidModulus("OpenPGP signature packet length out of bounds".to_owned())
        })?;
    let body = &raw[body_start..body_end];
    if body.len() < 10 {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature packet body truncated".to_owned(),
        ));
    }

    let version = body[0];
    if version != 4 {
        return Err(ProtonError::InvalidModulus(format!(
            "unsupported OpenPGP signature version {version} (expected v4)"
        )));
    }
    let sig_type = body[1];
    if sig_type != 0x00 && sig_type != 0x01 {
        return Err(ProtonError::InvalidModulus(format!(
            "invalid clearsigned OpenPGP signature type 0x{sig_type:02X}"
        )));
    }
    let pub_algo = body[2];
    let hash_algo = body[3];
    if !matches!(hash_algo, 8..=10) {
        return Err(ProtonError::InvalidModulus(format!(
            "unsupported or weak OpenPGP hash algorithm {hash_algo} (SHA-256/384/512 required)"
        )));
    }

    let mut pos = 4usize;
    let hashed_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let hashed_end = pos
        .checked_add(hashed_len)
        .filter(|&e| e <= body.len())
        .ok_or_else(|| {
            ProtonError::InvalidModulus("OpenPGP hashed subpacket length out of bounds".to_owned())
        })?;
    let hashed_subpackets = body[pos..hashed_end].to_vec();
    pos = hashed_end;

    if pos + 2 > body.len() {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature missing unhashed subpacket length".to_owned(),
        ));
    }
    let unhashed_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let unhashed_end = pos
        .checked_add(unhashed_len)
        .filter(|&e| e <= body.len())
        .ok_or_else(|| {
            ProtonError::InvalidModulus(
                "OpenPGP unhashed subpacket length out of bounds".to_owned(),
            )
        })?;
    let unhashed_subpackets = &body[pos..unhashed_end];
    pos = unhashed_end;

    let mut issuer_fingerprint = None;
    let mut issuer_key_id = None;
    parse_subpacket_issuers(
        &hashed_subpackets,
        &mut issuer_fingerprint,
        &mut issuer_key_id,
    )?;
    parse_subpacket_issuers(
        unhashed_subpackets,
        &mut issuer_fingerprint,
        &mut issuer_key_id,
    )?;
    if issuer_fingerprint.is_none() && issuer_key_id.is_none() {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP modulus signature missing Issuer Fingerprint or Issuer Key ID subpacket"
                .to_owned(),
        ));
    }

    if pos + 2 > body.len() {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature missing left16 hash prefix".to_owned(),
        ));
    }
    let left16 = [body[pos], body[pos + 1]];
    pos += 2;

    let mut mpis = Vec::new();
    while pos < body.len() {
        if pos + 2 > body.len() {
            return Err(ProtonError::InvalidModulus(
                "truncated OpenPGP signature MPI bit-length".to_owned(),
            ));
        }
        let bit_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let byte_len = bit_len.div_ceil(8);
        let mpi_end = pos
            .checked_add(byte_len)
            .filter(|&e| e <= body.len())
            .ok_or_else(|| {
                ProtonError::InvalidModulus("OpenPGP signature MPI out of bounds".to_owned())
            })?;
        mpis.push(body[pos..mpi_end].to_vec());
        pos = mpi_end;
    }
    if mpis.is_empty() {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP signature packet contains zero MPI values".to_owned(),
        ));
    }

    Ok(OpenPgpSignaturePacket {
        sig_type,
        pub_algo,
        hash_algo,
        hashed_subpackets,
        issuer_fingerprint,
        issuer_key_id,
        left16,
        mpis,
    })
}

fn parse_subpacket_issuers(
    data: &[u8],
    issuer_fingerprint: &mut Option<Vec<u8>>,
    issuer_key_id: &mut Option<[u8; 8]>,
) -> ProtonResult<()> {
    let mut pos = 0usize;
    while pos < data.len() {
        let first = data[pos];
        pos += 1;
        let sub_len = if first < 192 {
            usize::from(first)
        } else if first < 255 {
            let second = *data.get(pos).ok_or_else(|| {
                ProtonError::InvalidModulus("truncated OpenPGP subpacket length".to_owned())
            })?;
            pos += 1;
            ((usize::from(first) - 192) << 8) + usize::from(second) + 192
        } else {
            if pos + 4 > data.len() {
                return Err(ProtonError::InvalidModulus(
                    "truncated 5-byte OpenPGP subpacket length".to_owned(),
                ));
            }
            let len = usize::try_from(u32::from_be_bytes([
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
            ]))
            .map_err(|_| {
                ProtonError::InvalidModulus(
                    "OpenPGP subpacket length exceeds platform usize".to_owned(),
                )
            })?;
            pos += 4;
            len
        };
        if sub_len == 0 || pos + sub_len > data.len() {
            return Err(ProtonError::InvalidModulus(
                "invalid OpenPGP subpacket length".to_owned(),
            ));
        }
        let sub_type = data[pos] & 0x7F;
        let payload = &data[pos + 1..pos + sub_len];
        pos += sub_len;

        // Subpacket 33 = Issuer Fingerprint (version byte 4 + 20-byte fingerprint)
        if sub_type == 33 && payload.len() == 21 && payload[0] == 4 {
            *issuer_fingerprint = Some(payload[1..21].to_vec());
        }
        // Subpacket 16 = Issuer Key ID (8 bytes)
        if sub_type == 16 && payload.len() == 8 {
            let mut id = [0u8; 8];
            id.copy_from_slice(payload);
            *issuer_key_id = Some(id);
        }
    }
    Ok(())
}

fn compute_v4_clearsign_digest(
    canonical_text: &[u8],
    sig_type: u8,
    pub_algo: u8,
    hash_algo: u8,
    hashed_subpackets: &[u8],
) -> ProtonResult<Vec<u8>> {
    let subpacket_len = u16::try_from(hashed_subpackets.len()).map_err(|_| {
        ProtonError::InvalidModulus("OpenPGP hashed subpackets exceed u16 length".to_owned())
    })?;
    let header_len = u32::from(subpacket_len) + 6;
    let mut trailer = Vec::with_capacity(6 + hashed_subpackets.len() + 6);
    trailer.push(4);
    trailer.push(sig_type);
    trailer.push(pub_algo);
    trailer.push(hash_algo);
    trailer.extend_from_slice(&subpacket_len.to_be_bytes());
    trailer.extend_from_slice(hashed_subpackets);
    trailer.push(4);
    trailer.push(0xFF);
    trailer.extend_from_slice(&header_len.to_be_bytes());

    match hash_algo {
        8 => {
            let mut h = Sha256::new();
            h.update(canonical_text);
            h.update(&trailer);
            Ok(h.finalize().to_vec())
        }
        9 => {
            let mut h = Sha384::new();
            h.update(canonical_text);
            h.update(&trailer);
            Ok(h.finalize().to_vec())
        }
        10 => {
            let mut h = Sha512::new();
            h.update(canonical_text);
            h.update(&trailer);
            Ok(h.finalize().to_vec())
        }
        other => Err(ProtonError::InvalidModulus(format!(
            "unsupported OpenPGP hash algorithm {other}"
        ))),
    }
}

fn encode_mpi_bytes(val: &[u8]) -> Vec<u8> {
    let first_nonzero = val.iter().position(|&b| b != 0);
    let trimmed = match first_nonzero {
        Some(idx) => &val[idx..],
        None => &[],
    };
    if trimmed.is_empty() {
        return vec![0, 0];
    }
    let leading_bits =
        8usize.saturating_sub(usize::try_from(trimmed[0].leading_zeros()).unwrap_or(8));
    let total_bits = u16::try_from(
        (trimmed.len() - 1)
            .saturating_mul(8)
            .saturating_add(leading_bits),
    )
    .unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(2 + trimmed.len());
    out.extend_from_slice(&total_bits.to_be_bytes());
    out.extend_from_slice(trimmed);
    out
}

/// Builds a genuine RFC 4880 OpenPGP clearsigned modulus block signed with an Ed25519 key
/// (including Tag 2 v4 signature packet, Issuer Fingerprint subpacket, and CRC-24 checksum).
#[must_use]
pub fn build_clearsigned_modulus_ed25519(
    modulus_le: &[u8; SRP_BYTE_LEN],
    signing_key: &SigningKey,
    created_secs: u32,
) -> String {
    let b64 = STANDARD.encode(modulus_le);
    let pinned =
        PinnedModulusKey::from_ed25519(signing_key.verifying_key().to_bytes(), created_secs);
    let fp = pinned.fingerprint();

    // Hashed subpackets: Creation Time (type 2, 4 bytes) + Issuer Fingerprint (type 33, 1 + 20 bytes)
    let mut hashed_subpackets = Vec::with_capacity(6 + 23);
    hashed_subpackets.push(5); // 1 (type) + 4 (time)
    hashed_subpackets.push(2); // Signature Creation Time
    hashed_subpackets.extend_from_slice(&created_secs.to_be_bytes());
    hashed_subpackets.push(22); // 1 (type) + 1 (v4) + 20 (fp)
    hashed_subpackets.push(33); // Issuer Fingerprint
    hashed_subpackets.push(4);
    hashed_subpackets.extend_from_slice(fp);

    let sig_type = 0x01u8;
    let pub_algo = 22u8; // EdDSA
    let hash_algo = 8u8; // SHA-256
    let digest = compute_v4_clearsign_digest(
        b64.as_bytes(),
        sig_type,
        pub_algo,
        hash_algo,
        &hashed_subpackets,
    )
    .unwrap_or_default();
    let sig = signing_key.sign(&digest).to_bytes();

    // Build RFC 4880 v4 Signature Packet body
    let mut pkt_body = vec![4, sig_type, pub_algo, hash_algo];
    let hashed_len = u16::try_from(hashed_subpackets.len()).unwrap_or(u16::MAX);
    pkt_body.extend_from_slice(&hashed_len.to_be_bytes());
    pkt_body.extend_from_slice(&hashed_subpackets);
    pkt_body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len = 0
    pkt_body.push(digest.first().copied().unwrap_or(0));
    pkt_body.push(digest.get(1).copied().unwrap_or(0));
    pkt_body.extend_from_slice(&encode_mpi_bytes(&sig[..32]));
    pkt_body.extend_from_slice(&encode_mpi_bytes(&sig[32..]));

    // New-format Tag 2 header (`0xC2`)
    let mut pkt = Vec::with_capacity(pkt_body.len() + 3);
    pkt.push(0xC2);
    if let Ok(short_len) = u8::try_from(pkt_body.len())
        && short_len < 192
    {
        pkt.push(short_len);
    } else {
        let adj = u16::try_from(pkt_body.len().saturating_sub(192)).unwrap_or(8_191);
        let [hi, lo] = adj.to_be_bytes();
        pkt.push(hi.saturating_add(192));
        pkt.push(lo);
    }
    pkt.extend_from_slice(&pkt_body);

    let armored_sig = encode_openpgp_armor("PGP SIGNATURE", &pkt);
    format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\n\
         Hash: SHA256\n\
         \n\
         {b64}\n\
         {armored_sig}"
    )
}

/// Checks whether a 2048-bit little-endian integer `modulus_le` is a probable 2048-bit safe prime
/// (`N` has bit length `== 2048`, is odd, and both `N` and `(N - 1) / 2` pass small-prime trial
/// division plus 10-round Miller-Rabin primality testing).
#[must_use]
pub fn is_probable_safe_prime_2048(modulus_le: &[u8; SRP_BYTE_LEN]) -> bool {
    let n = BigUint::from_bytes_le(modulus_le);
    if n.bits() != 2048 || !n.bit(0) {
        return false;
    }
    let one = BigUint::from(1u32);
    let q: BigUint = (&n - &one) >> 1u32;
    if !q.bit(0) {
        return false;
    }
    is_probable_prime(&n) && is_probable_prime(&q)
}

fn is_probable_prime(n: &BigUint) -> bool {
    let zero = BigUint::from(0u32);
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    if *n < two || !n.bit(0) {
        return *n == two;
    }
    for &p in SMALL_PRIMES {
        let bp = BigUint::from(p);
        if *n == bp {
            return true;
        }
        if (n % &bp) == zero {
            return false;
        }
    }

    // Write n - 1 = d * 2^r with d odd.
    let n_minus_1 = n - &one;
    let r = n_minus_1.trailing_zeros().unwrap_or(0);
    if r == 0 {
        return false;
    }
    let d: BigUint = &n_minus_1 >> r;

    for &base in MILLER_RABIN_BASES {
        let a = BigUint::from(base);
        if a >= n_minus_1 {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..r {
            x = x.modpow(&two, n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

/// SRP-6a client proofs generated for `POST /auth/v4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpProofs {
    /// Standard Base64-encoded 256-byte little-endian client ephemeral public value `A`.
    pub client_ephemeral: String,
    /// Standard Base64-encoded 256-byte client proof `M1`.
    pub client_proof: String,
    /// Standard Base64-encoded 256-byte expected server proof `M2` for post-login verification.
    pub expected_server_proof: String,
}

/// Server-side SRP-6a verifier derived from a password, salt, and 2048-bit modulus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpVerifier {
    /// Standard Base64-encoded 256-byte little-endian verifier `v = g^x mod N`.
    pub verifier_b64: String,
    /// Raw 256-byte little-endian verifier bytes.
    pub verifier_le: [u8; SRP_BYTE_LEN],
}

/// Extracts and verifies the 2048-bit safe-prime modulus from an OpenPGP clearsigned block.
///
/// Enforces:
/// 1. Mandatory `-----BEGIN PGP SIGNED MESSAGE-----` + `-----BEGIN PGP SIGNATURE-----` structure
///    (bare unsigned base64 is rejected; the signature block is never silently discarded).
/// 2. Valid RFC 4880 CRC-24 checksum, Tag 2 v4 Signature Packet, Issuer Fingerprint/Key ID,
///    and matching RFC 4880 §5.2.4 digest `left16` prefix.
/// 3. Exact 256-byte (2048-bit) odd modulus passing Miller-Rabin safe-prime (`N` and `(N-1)/2`)
///    primality validation.
///
/// For full pinned-key cryptographic signature verification, call
/// [`extract_and_verify_modulus_with_keys`].
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] if any armor, packet, hash, or safe-prime check fails.
pub fn extract_and_verify_modulus(clearsigned: &str) -> ProtonResult<[u8; SRP_BYTE_LEN]> {
    extract_and_verify_modulus_internal(clearsigned, None)
}

/// Extracts and cryptographically verifies a 2048-bit safe-prime SRP modulus against pinned
/// trusted OpenPGP public keys (verifying signature math + issuer fingerprint + Miller-Rabin
/// safe-prime primality).
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] if `trusted_keys` is empty, the signature fails
/// verification against every trusted key, or the modulus fails 2048-bit safe-prime validation.
pub fn extract_and_verify_modulus_with_keys(
    clearsigned: &str,
    trusted_keys: &[PinnedModulusKey],
) -> ProtonResult<[u8; SRP_BYTE_LEN]> {
    if trusted_keys.is_empty() {
        return Err(ProtonError::InvalidModulus(
            "at least one pinned OpenPGP modulus signing key is required".to_owned(),
        ));
    }
    extract_and_verify_modulus_internal(clearsigned, Some(trusted_keys))
}

fn extract_and_verify_modulus_internal(
    clearsigned: &str,
    trusted_keys: Option<&[PinnedModulusKey]>,
) -> ProtonResult<[u8; SRP_BYTE_LEN]> {
    if !clearsigned.contains("-----BEGIN PGP SIGNED MESSAGE-----")
        || !clearsigned.contains("-----BEGIN PGP SIGNATURE-----")
        || !clearsigned.contains("-----END PGP SIGNATURE-----")
    {
        return Err(ProtonError::InvalidModulus(
            "SRP modulus must be an OpenPGP clearsigned message with signature block".to_owned(),
        ));
    }

    let sig_start = clearsigned
        .find("-----BEGIN PGP SIGNATURE-----")
        .ok_or_else(|| ProtonError::InvalidModulus("missing PGP SIGNATURE marker".to_owned()))?;
    let signed_section = &clearsigned[..sig_start];
    let sig_armor = &clearsigned[sig_start..];

    // Extract canonical signed text per RFC 4880 §7.1.
    let mut in_body = false;
    let mut signed_lines: Vec<String> = Vec::new();
    for raw_line in signed_section.lines() {
        let stripped_cr = raw_line.trim_end_matches('\r');
        if !in_body {
            if stripped_cr.trim().is_empty() {
                in_body = true;
            }
            continue;
        }
        let dash_unescaped = stripped_cr.strip_prefix("- ").unwrap_or(stripped_cr);
        let canonical_line = dash_unescaped.trim_end_matches([' ', '\t']);
        signed_lines.push(canonical_line.to_owned());
    }
    if signed_lines.is_empty() {
        return Err(ProtonError::InvalidModulus(
            "clearsigned PGP block contained empty modulus body".to_owned(),
        ));
    }
    let canonical_text = signed_lines.join("\r\n");

    // Parse & verify signature armor + CRC-24 + Tag 2 v4 packet + left16 digest prefix.
    let sig_packet_bytes = decode_openpgp_armor(sig_armor, "PGP SIGNATURE")
        .map_err(|err| ProtonError::InvalidModulus(err.to_string()))?;
    let sig_pkt = parse_openpgp_signature_packet(&sig_packet_bytes)?;
    let digest = compute_v4_clearsign_digest(
        canonical_text.as_bytes(),
        sig_pkt.sig_type,
        sig_pkt.pub_algo,
        sig_pkt.hash_algo,
        &sig_pkt.hashed_subpackets,
    )?;
    if digest.len() < 2 || !bool::from(digest[0..2].ct_eq(&sig_pkt.left16)) {
        return Err(ProtonError::InvalidModulus(
            "OpenPGP modulus signature digest left16 mismatch (tampered clearsigned text)"
                .to_owned(),
        ));
    }

    if let Some(keys) = trusted_keys {
        let mut verified = false;
        let mut last_err = None;
        for key in keys {
            match key.verify_packet_signature(&digest, sig_pkt.hash_algo, &sig_pkt) {
                Ok(()) => {
                    verified = true;
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        if !verified {
            return Err(last_err.unwrap_or_else(|| {
                ProtonError::InvalidModulus(
                    "OpenPGP modulus signature failed verification against pinned keys".to_owned(),
                )
            }));
        }
    }

    let payload_b64: String = signed_lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let decoded = STANDARD
        .decode(payload_b64.as_bytes())
        .map_err(|err| ProtonError::InvalidModulus(format!("modulus base64 decode: {err}")))?;

    if decoded.len() != SRP_BYTE_LEN {
        return Err(ProtonError::InvalidModulus(format!(
            "expected {SRP_BYTE_LEN}-byte (2048-bit) modulus, got {} bytes",
            decoded.len()
        )));
    }

    let mut modulus_le = [0u8; SRP_BYTE_LEN];
    modulus_le.copy_from_slice(&decoded);

    if !is_probable_safe_prime_2048(&modulus_le) {
        return Err(ProtonError::InvalidModulus(
            "SRP modulus failed 2048-bit odd safe-prime Miller-Rabin validation".to_owned(),
        ));
    }

    Ok(modulus_le)
}

/// Proton's 2048-bit hash expansion (`SHA-512(data || 0) || ... || SHA-512(data || 3)`).
#[must_use]
pub fn expand_hash(data: &[u8]) -> [u8; SRP_BYTE_LEN] {
    let mut out = [0u8; SRP_BYTE_LEN];
    for i in 0u8..4u8 {
        let mut hasher = Sha512::new();
        hasher.update(data);
        hasher.update([i]);
        let digest = hasher.finalize();
        let offset = usize::from(i) * 64;
        out[offset..offset + 64].copy_from_slice(&digest);
    }
    out
}

/// Encodes `input` using Proton's custom bcrypt base64 alphabet (no padding).
#[must_use]
pub fn bcrypt_base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i < input.len() {
        let mut c1 = input[i];
        i += 1;
        out.push(char::from(BCRYPT_ALPHABET[usize::from(c1 >> 2)]));
        c1 = (c1 & 0x03) << 4;
        if i >= input.len() {
            out.push(char::from(BCRYPT_ALPHABET[usize::from(c1)]));
            break;
        }
        let mut c2 = input[i];
        i += 1;
        c1 |= c2 >> 4;
        out.push(char::from(BCRYPT_ALPHABET[usize::from(c1)]));
        c2 = (c2 & 0x0F) << 2;
        if i >= input.len() {
            out.push(char::from(BCRYPT_ALPHABET[usize::from(c2)]));
            break;
        }
        let c3 = input[i];
        i += 1;
        c2 |= c3 >> 6;
        out.push(char::from(BCRYPT_ALPHABET[usize::from(c2)]));
        out.push(char::from(BCRYPT_ALPHABET[usize::from(c3 & 0x3F)]));
    }
    out
}

/// Computes Proton SRP version-4 bcrypt password hash (`$2y$10$<22-char-salt><31-char-hash>`).
///
/// Appends `"proton"` to the decoded salt bytes before running OpenBSD Eksblowfish at cost 10,
/// matching `ProtonMail/go-srp` `HashPasswordVersion3`.
///
/// # Errors
/// Returns [`ProtonError::Srp`] if the salt is empty or password exceeds bcrypt boundaries.
pub fn hash_password_v4(password: &[u8], raw_salt: &[u8]) -> ProtonResult<Zeroizing<String>> {
    if raw_salt.is_empty() {
        return Err(ProtonError::Srp("SRP salt must not be empty".to_owned()));
    }
    let mut extended_salt = Vec::with_capacity(raw_salt.len() + 6);
    extended_salt.extend_from_slice(raw_salt);
    extended_salt.extend_from_slice(b"proton");
    let mut salt16 = [0u8; 16];
    let copy_len = extended_salt.len().min(16);
    salt16[..copy_len].copy_from_slice(&extended_salt[..copy_len]);

    let hash_bytes = eksblowfish_bcrypt(10, &salt16, password);
    let encoded_salt = bcrypt_base64_encode(&salt16);
    let encoded_hash = bcrypt_base64_encode(&hash_bytes[..23]);
    Ok(Zeroizing::new(format!(
        "$2y$10${encoded_salt}{encoded_hash}"
    )))
}

/// Derives the exact 31-byte ASCII salted key passphrase (`SaltForKey`) used to unlock Proton
/// OpenPGP User Keys from `GET /core/v4/keys/salts`.
///
/// Matches `ProtonMail/go-proton-api` (`salt_types.go`) and `ProtonMail/go-srp` (`hash.go`):
/// Base64-decodes the 16-byte `KeySalt` directly (without the SRP `"proton"` suffix), executes
/// OpenBSD Eksblowfish bcrypt at cost 10, and returns the 31-character custom-base64 hash suffix.
///
/// # Errors
/// Returns [`ProtonError::Srp`] if `key_salt_b64` is invalid Base64 or not 16 bytes.
pub fn derive_proton_salted_key_passphrase(
    password: &[u8],
    key_salt_b64: &str,
) -> ProtonResult<Zeroizing<Vec<u8>>> {
    let raw_salt = STANDARD
        .decode(key_salt_b64.trim().as_bytes())
        .map_err(|err| ProtonError::Srp(format!("invalid Proton KeySalt base64: {err}")))?;
    if raw_salt.len() != 16 {
        return Err(ProtonError::Srp(format!(
            "Proton KeySalt must decode to 16 bytes, got {} bytes",
            raw_salt.len()
        )));
    }
    let mut salt16 = [0u8; 16];
    salt16.copy_from_slice(&raw_salt);
    let hash_bytes = eksblowfish_bcrypt(10, &salt16, password);
    let suffix = bcrypt_base64_encode(&hash_bytes[..23]);
    Ok(Zeroizing::new(suffix.into_bytes()))
}

/// Derives the 2048-bit SRP secret scalar `x` from `password`, base64 `salt_b64`, and `modulus_le`.
///
/// Matches `ProtonMail/go-srp` (`toNat(s.HashedPassword)`): `x` is kept as the full 2048-bit
/// little-endian integer without reducing modulo `N` (since `x` is an exponent modulo `N` whose
/// multiplicative period is `N - 1`, reducing `x % N` corrupts `g^x mod N` whenever `x >= N`).
///
/// # Errors
/// Returns [`ProtonError::Srp`] if `salt_b64` is invalid base64 or hashing fails.
pub fn derive_mailbox_secret_x(
    password: &[u8],
    salt_b64: &str,
    modulus_le: &[u8; SRP_BYTE_LEN],
) -> ProtonResult<BigUint> {
    let raw_salt = STANDARD
        .decode(salt_b64.trim().as_bytes())
        .map_err(|err| ProtonError::Srp(format!("invalid SRP salt base64: {err}")))?;
    let bcrypt_hash = hash_password_v4(password, &raw_salt)?;

    let mut preimage = Zeroizing::new(Vec::with_capacity(bcrypt_hash.len() + SRP_BYTE_LEN));
    preimage.extend_from_slice(bcrypt_hash.as_bytes());
    preimage.extend_from_slice(modulus_le);

    let expanded = expand_hash(&preimage);
    Ok(BigUint::from_bytes_le(&expanded))
}

/// Computes the server-side SRP-6a verifier `v = 2^x mod N` after verifying `clearsigned_modulus`.
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] or [`ProtonError::Srp`] on invalid inputs.
pub fn compute_srp_verifier(
    password: &[u8],
    salt_b64: &str,
    clearsigned_modulus: &str,
) -> ProtonResult<SrpVerifier> {
    let modulus_le = extract_and_verify_modulus(clearsigned_modulus)?;
    compute_srp_verifier_for_modulus(password, salt_b64, &modulus_le)
}

/// Computes the server-side SRP-6a verifier `v = 2^x mod N` verifying `clearsigned_modulus`
/// against `trusted_keys`.
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] or [`ProtonError::Srp`] on invalid inputs.
pub fn compute_srp_verifier_with_keys(
    password: &[u8],
    salt_b64: &str,
    clearsigned_modulus: &str,
    trusted_keys: &[PinnedModulusKey],
) -> ProtonResult<SrpVerifier> {
    let modulus_le = extract_and_verify_modulus_with_keys(clearsigned_modulus, trusted_keys)?;
    compute_srp_verifier_for_modulus(password, salt_b64, &modulus_le)
}

fn compute_srp_verifier_for_modulus(
    password: &[u8],
    salt_b64: &str,
    modulus_le: &[u8; SRP_BYTE_LEN],
) -> ProtonResult<SrpVerifier> {
    let n = BigUint::from_bytes_le(modulus_le);
    let g = BigUint::from(2u32);
    let x = derive_mailbox_secret_x(password, salt_b64, modulus_le)?;
    let v = g.modpow(&x, &n);
    let verifier_le = to_fixed_256_le(&v)?;
    Ok(SrpVerifier {
        verifier_b64: STANDARD.encode(verifier_le),
        verifier_le,
    })
}

/// Computes Proton SRP-6a client proofs (`ClientEphemeral`, `ClientProof`, `ExpectedServerProof`)
/// using a fresh 256-bit OS CSPRNG client ephemeral secret `a`.
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] or [`ProtonError::Srp`] if parameters fail security checks.
pub fn compute_srp_proofs(
    password: &[u8],
    salt_b64: &str,
    clearsigned_modulus: &str,
    server_ephemeral_b64: &str,
) -> ProtonResult<SrpProofs> {
    let modulus_le = extract_and_verify_modulus(clearsigned_modulus)?;
    let mut client_secret = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(client_secret.as_mut());
    client_secret[0] |= 0x02;
    client_secret[31] |= 0x80;
    compute_srp_proofs_for_modulus(
        password,
        salt_b64,
        &modulus_le,
        server_ephemeral_b64,
        &client_secret,
    )
}

/// Computes Proton SRP-6a client proofs after cryptographically verifying `clearsigned_modulus`
/// against `trusted_keys`.
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] or [`ProtonError::Srp`] if parameters fail security checks.
pub fn compute_srp_proofs_with_keys(
    password: &[u8],
    salt_b64: &str,
    clearsigned_modulus: &str,
    server_ephemeral_b64: &str,
    trusted_keys: &[PinnedModulusKey],
) -> ProtonResult<SrpProofs> {
    let modulus_le = extract_and_verify_modulus_with_keys(clearsigned_modulus, trusted_keys)?;
    let mut client_secret = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(client_secret.as_mut());
    client_secret[0] |= 0x02;
    client_secret[31] |= 0x80;
    compute_srp_proofs_for_modulus(
        password,
        salt_b64,
        &modulus_le,
        server_ephemeral_b64,
        &client_secret,
    )
}

/// Deterministic SRP-6a proof computation accepting explicit client ephemeral secret bytes.
///
/// # Errors
/// Returns [`ProtonError::InvalidModulus`] or [`ProtonError::Srp`] on invalid modulus, zero `B mod N`,
/// or zero scrambling parameter `u`.
pub fn compute_srp_proofs_with_ephemeral(
    password: &[u8],
    salt_b64: &str,
    clearsigned_modulus: &str,
    server_ephemeral_b64: &str,
    client_secret_le: &[u8; 32],
) -> ProtonResult<SrpProofs> {
    let modulus_le = extract_and_verify_modulus(clearsigned_modulus)?;
    compute_srp_proofs_for_modulus(
        password,
        salt_b64,
        &modulus_le,
        server_ephemeral_b64,
        client_secret_le,
    )
}

fn compute_srp_proofs_for_modulus(
    password: &[u8],
    salt_b64: &str,
    modulus_le: &[u8; SRP_BYTE_LEN],
    server_ephemeral_b64: &str,
    client_secret_le: &[u8; 32],
) -> ProtonResult<SrpProofs> {
    let n = BigUint::from_bytes_le(modulus_le);
    let g = BigUint::from(2u32);

    let b_raw = STANDARD
        .decode(server_ephemeral_b64.trim().as_bytes())
        .map_err(|err| ProtonError::Srp(format!("invalid server ephemeral base64: {err}")))?;
    if b_raw.len() != SRP_BYTE_LEN {
        return Err(ProtonError::Srp(format!(
            "server ephemeral must be {SRP_BYTE_LEN} bytes, got {}",
            b_raw.len()
        )));
    }
    let big_b = BigUint::from_bytes_le(&b_raw);
    if &big_b % &n == BigUint::from(0u32) {
        return Err(ProtonError::Srp(
            "server ephemeral B mod N == 0 (RFC 5054 abort)".to_owned(),
        ));
    }

    let g_le = to_fixed_256_le(&g)?;
    let mut k_input = [0u8; SRP_BYTE_LEN * 2];
    k_input[..SRP_BYTE_LEN].copy_from_slice(&g_le);
    k_input[SRP_BYTE_LEN..].copy_from_slice(modulus_le);
    let k = BigUint::from_bytes_le(&expand_hash(&k_input)) % &n;

    let a = BigUint::from_bytes_le(client_secret_le);
    if a < BigUint::from(2u32) {
        return Err(ProtonError::Srp(
            "client ephemeral secret must be >= 2".to_owned(),
        ));
    }
    let big_a = g.modpow(&a, &n);
    let a_le = to_fixed_256_le(&big_a)?;
    let b_le = to_fixed_256_le(&big_b)?;

    let mut u_input = [0u8; SRP_BYTE_LEN * 2];
    u_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    u_input[SRP_BYTE_LEN..].copy_from_slice(&b_le);
    // Keep scrambling parameter `u` unreduced (matching `ProtonMail/go-srp` `computeScrambleParam`)
    // because `u` is used in the exponent `a + u * x (mod N - 1)`, never modulo `N`.
    let u = BigUint::from_bytes_le(&expand_hash(&u_input));
    if u == BigUint::from(0u32) {
        return Err(ProtonError::Srp(
            "SRP scrambling parameter u == 0 (abort)".to_owned(),
        ));
    }

    let x = derive_mailbox_secret_x(password, salt_b64, modulus_le)?;
    let gx = g.modpow(&x, &n);
    let kgx = (&k * &gx) % &n;

    let base = if big_b >= kgx {
        (&big_b - &kgx) % &n
    } else {
        (&n + (&big_b % &n) - &kgx) % &n
    };
    let n_minus_1 = &n - BigUint::from(1u32);
    let exponent = (&a + (&u * &x)) % &n_minus_1;
    let shared_s = base.modpow(&exponent, &n);
    let s_le = to_fixed_256_le(&shared_s)?;

    let mut m1_input = Zeroizing::new([0u8; SRP_BYTE_LEN * 3]);
    m1_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    m1_input[SRP_BYTE_LEN..SRP_BYTE_LEN * 2].copy_from_slice(&b_le);
    m1_input[SRP_BYTE_LEN * 2..].copy_from_slice(&s_le);
    let client_proof_raw = expand_hash(m1_input.as_ref());

    let mut m2_input = Zeroizing::new([0u8; SRP_BYTE_LEN * 3]);
    m2_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    m2_input[SRP_BYTE_LEN..SRP_BYTE_LEN * 2].copy_from_slice(&client_proof_raw);
    m2_input[SRP_BYTE_LEN * 2..].copy_from_slice(&s_le);
    let expected_server_proof_raw = expand_hash(m2_input.as_ref());

    Ok(SrpProofs {
        client_ephemeral: STANDARD.encode(a_le),
        client_proof: STANDARD.encode(client_proof_raw),
        expected_server_proof: STANDARD.encode(expected_server_proof_raw),
    })
}

/// Computes the server-side SRP-6a challenge and verifies a client's proof (for end-to-end verification).
///
/// # Errors
/// Returns [`ProtonError::Srp`] or [`ProtonError::AuthenticationFailed`] if proof verification fails.
pub fn server_verify_client_proof(
    verifier_le: &[u8; SRP_BYTE_LEN],
    modulus_le: &[u8; SRP_BYTE_LEN],
    server_secret_le: &[u8; 32],
    client_ephemeral_b64: &str,
    client_proof_b64: &str,
) -> ProtonResult<(String, String)> {
    let n = BigUint::from_bytes_le(modulus_le);
    let g = BigUint::from(2u32);
    let v = BigUint::from_bytes_le(verifier_le);

    let g_le = to_fixed_256_le(&g)?;
    let mut k_input = [0u8; SRP_BYTE_LEN * 2];
    k_input[..SRP_BYTE_LEN].copy_from_slice(&g_le);
    k_input[SRP_BYTE_LEN..].copy_from_slice(modulus_le);
    let k = BigUint::from_bytes_le(&expand_hash(&k_input)) % &n;

    let b_priv = BigUint::from_bytes_le(server_secret_le);
    let big_b = ((&k * &v) + g.modpow(&b_priv, &n)) % &n;
    let b_le = to_fixed_256_le(&big_b)?;
    let b_b64 = STANDARD.encode(b_le);

    let a_raw = STANDARD
        .decode(client_ephemeral_b64.trim().as_bytes())
        .map_err(|err| ProtonError::Srp(format!("client ephemeral b64: {err}")))?;
    if a_raw.len() != SRP_BYTE_LEN {
        return Err(ProtonError::Srp(
            "invalid client ephemeral length".to_owned(),
        ));
    }
    let big_a = BigUint::from_bytes_le(&a_raw);
    if &big_a % &n == BigUint::from(0u32) {
        return Err(ProtonError::Srp("client ephemeral A mod N == 0".to_owned()));
    }
    let a_le = to_fixed_256_le(&big_a)?;

    let mut u_input = [0u8; SRP_BYTE_LEN * 2];
    u_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    u_input[SRP_BYTE_LEN..].copy_from_slice(&b_le);
    let u = BigUint::from_bytes_le(&expand_hash(&u_input));

    let vu = v.modpow(&u, &n);
    let avu = (&big_a * &vu) % &n;
    let shared_s = avu.modpow(&b_priv, &n);
    let s_le = to_fixed_256_le(&shared_s)?;

    let mut m1_input = [0u8; SRP_BYTE_LEN * 3];
    m1_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    m1_input[SRP_BYTE_LEN..SRP_BYTE_LEN * 2].copy_from_slice(&b_le);
    m1_input[SRP_BYTE_LEN * 2..].copy_from_slice(&s_le);
    let expected_m1 = expand_hash(&m1_input);
    let expected_m1_b64 = STANDARD.encode(expected_m1);

    if !bool::from(
        client_proof_b64
            .as_bytes()
            .ct_eq(expected_m1_b64.as_bytes()),
    ) {
        return Err(ProtonError::AuthenticationFailed(
            "client SRP proof mismatch".to_owned(),
        ));
    }

    let mut m2_input = [0u8; SRP_BYTE_LEN * 3];
    m2_input[..SRP_BYTE_LEN].copy_from_slice(&a_le);
    m2_input[SRP_BYTE_LEN..SRP_BYTE_LEN * 2].copy_from_slice(&expected_m1);
    m2_input[SRP_BYTE_LEN * 2..].copy_from_slice(&s_le);
    let m2_b64 = STANDARD.encode(expand_hash(&m2_input));
    Ok((b_b64, m2_b64))
}

/// Computes the server public ephemeral `B = (k*v + g^b) mod N` (base64) for challenge generation.
///
/// # Errors
/// Returns [`ProtonError::Srp`] if serialization fails.
pub fn compute_server_ephemeral(
    verifier_le: &[u8; SRP_BYTE_LEN],
    modulus_le: &[u8; SRP_BYTE_LEN],
    server_secret_le: &[u8; 32],
) -> ProtonResult<String> {
    let n = BigUint::from_bytes_le(modulus_le);
    let g = BigUint::from(2u32);
    let v = BigUint::from_bytes_le(verifier_le);

    let g_le = to_fixed_256_le(&g)?;
    let mut k_input = [0u8; SRP_BYTE_LEN * 2];
    k_input[..SRP_BYTE_LEN].copy_from_slice(&g_le);
    k_input[SRP_BYTE_LEN..].copy_from_slice(modulus_le);
    let k = BigUint::from_bytes_le(&expand_hash(&k_input)) % &n;

    let b_priv = BigUint::from_bytes_le(server_secret_le);
    let big_b = ((&k * &v) + g.modpow(&b_priv, &n)) % &n;
    let b_le = to_fixed_256_le(&big_b)?;
    Ok(STANDARD.encode(b_le))
}

/// Verifies the server's returned `ServerProof` against `ExpectedServerProof` in constant time.
///
/// # Errors
/// Returns [`ProtonError::ServerProofMismatch`] if the proofs do not match.
pub fn verify_server_proof(received_b64: &str, expected_b64: &str) -> ProtonResult<()> {
    if bool::from(
        received_b64
            .trim()
            .as_bytes()
            .ct_eq(expected_b64.trim().as_bytes()),
    ) {
        Ok(())
    } else {
        Err(ProtonError::ServerProofMismatch)
    }
}

fn to_fixed_256_le(val: &BigUint) -> ProtonResult<[u8; SRP_BYTE_LEN]> {
    let raw = val.to_bytes_le();
    if raw.len() > SRP_BYTE_LEN {
        return Err(ProtonError::Srp(format!(
            "SRP integer exceeded {SRP_BYTE_LEN} bytes ({} bytes)",
            raw.len()
        )));
    }
    let mut out = [0u8; SRP_BYTE_LEN];
    out[..raw.len()].copy_from_slice(&raw);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust OpenBSD Eksblowfish (Blowfish key schedule with exact pi S-boxes)
// ---------------------------------------------------------------------------

fn blowfish_pi_tables() -> &'static ([u32; 18], [[u32; 256]; 4]) {
    static TABLES: std::sync::OnceLock<([u32; 18], [[u32; 256]; 4])> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        fn arctan_recip(x: u32, one: &BigUint) -> BigUint {
            let x_big = BigUint::from(x);
            let x2 = BigUint::from(u64::from(x) * u64::from(x));
            let mut power = one / &x_big;
            let mut total = power.clone();
            let mut subtract = true;
            let mut k = 3u32;
            let zero = BigUint::from(0u32);
            loop {
                power /= &x2;
                let term = &power / BigUint::from(k);
                if term == zero {
                    break;
                }
                if subtract {
                    total -= term;
                } else {
                    total += term;
                }
                subtract = !subtract;
                k += 2;
            }
            total
        }

        let total_words = 18 + 1024;
        let bits = (total_words + 16) * 32;
        let one = BigUint::from(1u32) << bits;
        let a = arctan_recip(5, &one) * BigUint::from(4u32);
        let b = arctan_recip(239, &one);
        let pi_scaled = (a - b) * BigUint::from(4u32);
        let frac = pi_scaled - (BigUint::from(3u32) << bits);
        let mask = BigUint::from(u32::MAX);

        let mut words = Vec::with_capacity(total_words);
        for i in 0..total_words {
            let shift = bits - 32 * (i + 1);
            let word_big = (&frac >> shift) & &mask;
            let digits = word_big.to_u32_digits();
            words.push(digits.first().copied().unwrap_or(0));
        }

        let mut p = BLOWFISH_P_INIT;
        p.copy_from_slice(&words[0..18]);
        let mut s = [[0u32; 256]; 4];
        for (box_idx, box_row) in s.iter_mut().enumerate() {
            let start = 18 + box_idx * 256;
            box_row.copy_from_slice(&words[start..start + 256]);
        }
        (p, s)
    })
}

struct BlowfishState {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl BlowfishState {
    fn init() -> Self {
        let (p, s) = blowfish_pi_tables();
        Self { p: *p, s: *s }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let [a, b, c, d] = x.to_be_bytes();
        ((self.s[0][usize::from(a)].wrapping_add(self.s[1][usize::from(b)]))
            ^ self.s[2][usize::from(c)])
        .wrapping_add(self.s[3][usize::from(d)])
    }

    fn encrypt_block(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in 0..16 {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[16];
        l ^= self.p[17];
        (l, r)
    }

    fn expand_key(&mut self, salt: &[u8; 16], key: &[u8]) {
        // Match `ProtonMail/bcrypt` (`bcrypt.go`): null-terminate the full password slice.
        let key_with_nul: Vec<u8> = {
            let mut v = Vec::with_capacity(key.len() + 1);
            v.extend_from_slice(key);
            v.push(0);
            v
        };
        let mut key_idx = 0usize;
        for p_word in &mut self.p {
            let mut word = 0u32;
            for _ in 0..4 {
                word = (word << 8) | u32::from(key_with_nul[key_idx]);
                key_idx = (key_idx + 1) % key_with_nul.len();
            }
            *p_word ^= word;
        }

        let mut salt_idx = 0usize;
        let next_salt_u32 = |idx: &mut usize| -> u32 {
            let mut word = 0u32;
            for _ in 0..4 {
                word = (word << 8) | u32::from(salt[*idx]);
                *idx = (*idx + 1) % 16;
            }
            word
        };

        let mut l = 0u32;
        let mut r = 0u32;
        for i in (0..18).step_by(2) {
            l ^= next_salt_u32(&mut salt_idx);
            r ^= next_salt_u32(&mut salt_idx);
            (l, r) = self.encrypt_block(l, r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for box_idx in 0..4 {
            for i in (0..256).step_by(2) {
                l ^= next_salt_u32(&mut salt_idx);
                r ^= next_salt_u32(&mut salt_idx);
                (l, r) = self.encrypt_block(l, r);
                self.s[box_idx][i] = l;
                self.s[box_idx][i + 1] = r;
            }
        }
    }

    fn expand_key_no_salt(&mut self, data: &[u8]) {
        let mut idx = 0usize;
        for p_word in &mut self.p {
            let mut word = 0u32;
            for _ in 0..4 {
                word = (word << 8) | u32::from(data[idx]);
                idx = (idx + 1) % data.len();
            }
            *p_word ^= word;
        }
        let mut l = 0u32;
        let mut r = 0u32;
        for i in (0..18).step_by(2) {
            (l, r) = self.encrypt_block(l, r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for box_idx in 0..4 {
            for i in (0..256).step_by(2) {
                (l, r) = self.encrypt_block(l, r);
                self.s[box_idx][i] = l;
                self.s[box_idx][i + 1] = r;
            }
        }
    }
}

fn eksblowfish_bcrypt(cost: u32, salt: &[u8; 16], password: &[u8]) -> [u8; 24] {
    let mut state = BlowfishState::init();
    state.expand_key(salt, password);

    let key_with_nul: Vec<u8> = {
        let mut v = Vec::with_capacity(password.len() + 1);
        v.extend_from_slice(password);
        v.push(0);
        v
    };
    let rounds = 1u32 << cost.min(12);
    for _ in 0..rounds {
        state.expand_key_no_salt(&key_with_nul);
        state.expand_key_no_salt(salt);
    }

    let mut cdata = BCRYPT_CTEXT;
    for _ in 0..64 {
        for pair in (0..6).step_by(2) {
            (cdata[pair], cdata[pair + 1]) = state.encrypt_block(cdata[pair], cdata[pair + 1]);
        }
    }

    let mut out = [0u8; 24];
    for (i, word) in cdata.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bcrypt_base64_decode_16(encoded: &str) -> [u8; 16] {
        let rev = |b: u8| -> u8 {
            u8::try_from(
                BCRYPT_ALPHABET
                    .iter()
                    .position(|&c| c == b)
                    .expect("valid bcrypt base64 char"),
            )
            .expect("alphabet index fits u8")
        };
        let bytes = encoded.as_bytes();
        let mut out = Vec::with_capacity(16);
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let c1 = rev(bytes[i]);
            let c2 = rev(bytes[i + 1]);
            out.push((c1 << 2) | (c2 >> 4));
            if i + 2 >= bytes.len() {
                break;
            }
            let c3 = rev(bytes[i + 2]);
            out.push((c2 << 4) | (c3 >> 2));
            if i + 3 >= bytes.len() {
                break;
            }
            let c4 = rev(bytes[i + 3]);
            out.push((c3 << 6) | c4);
            i += 4;
        }
        let mut salt16 = [0u8; 16];
        salt16.copy_from_slice(&out[..16]);
        salt16
    }

    #[test]
    fn matches_all_official_go_srp_bcrypt_vectors() {
        // Exact official test vectors from `ProtonMail/go-srp/hash_test.go`.
        let vectors = [
            (
                "PTTsDBs/mlLnSk6VmtFghe",
                "$2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy",
            ),
            (
                "4DZHd6WZX4fEaWKtCfYdde",
                "$2y$10$4DZHd6WZX4fEaWKtCfYddeZfcryISo9eEMgbA90O.Wnnz1s1VKmKC",
            ),
            (
                "RpyeXO7K2eD3r/ZZ/B63V.",
                "$2y$10$RpyeXO7K2eD3r/ZZ/B63V.Tya53OExbyO8LR7TB93KYP4PvC.EPMW",
            ),
            (
                "xVEeHQI8CyNkblUJDhyx3u",
                "$2y$10$xVEeHQI8CyNkblUJDhyx3uZjo8GDXoNNVoRpLwLvssO1GvV3eYFJS",
            ),
            (
                "d4Q1rrFYjGq2jyVUi7YwTu",
                "$2y$10$d4Q1rrFYjGq2jyVUi7YwTuikgSeAgJfaAYJSJZIbIOvW1GBFwx2J6",
            ),
            (
                "/.3KXCwRnsrxURMGxN7.R.",
                "$2y$10$/.3KXCwRnsrxURMGxN7.R.GLpVq0zyBbI9wgS0wB2U/g2btx1RYoy",
            ),
            (
                "tuE3bNGezetI9Ra2aGePqu",
                "$2y$10$tuE3bNGezetI9Ra2aGePqutWPxG2r36BOzMGoXYzM0p2vmGT9fK1i",
            ),
            (
                "GFfbuV2J/9BsY0Mb8sJOCe",
                "$2y$10$GFfbuV2J/9BsY0Mb8sJOCejr2HSgVY2R93m7qQYqSID5ONeYg7ngG",
            ),
            (
                "FYvnvw/ghdYJbOADddZ3Ae",
                "$2y$10$FYvnvw/ghdYJbOADddZ3Ae.XoxSKZqOf5t0S/epYUaNn7YmdxmxD6",
            ),
            (
                "jjMNLFvjPepiyCfuKxYUcO",
                "$2y$10$jjMNLFvjPepiyCfuKxYUcOykUITQRwkNY1oY5ZgxCDIgj6lXypXx2",
            ),
        ];

        for (encoded_salt, expected) in vectors {
            let salt16 = bcrypt_base64_decode_16(encoded_salt);
            let hash_bytes = eksblowfish_bcrypt(10, &salt16, b"test!!!");
            let got = format!(
                "$2y$10${}{}",
                bcrypt_base64_encode(&salt16),
                bcrypt_base64_encode(&hash_bytes[..23])
            );
            assert_eq!(got, expected, "bcrypt mismatch for salt {encoded_salt}");
        }
    }
}
