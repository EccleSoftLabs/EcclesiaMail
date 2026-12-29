//! Standalone Aster Mail transport pack: hybrid `X3DH + Double Ratchet + ML-KEM-768`.
//!
//! Runs exclusively out-of-process inside `ecclesiamail_platform::sandbox::SandboxedChild` via
//! framed length-prefixed JSON-RPC pipes (`ecclesiamail-pack-aster`), keeping copyleft transport
//! code isolated from the core `ecclesiamail` binary and eliminating any localhost TCP bridge port.
//!
//! Cryptographic design:
//! - Identity authentication: Ed25519 (`ed25519-dalek` strict verification) signing both the
//!   X25519 signed prekey and the FIPS 203 `ML-KEM-768` post-quantum prekey.
//! - Initial key agreement (PQXDH): `DH1(IK_A, SPK_B) || DH2(EK_A, IK_B) || DH3(EK_A, SPK_B)
//!   || [DH4(EK_A, OPK_B)] || ML-KEM-768-SS`, bound with a SHA-256 transcript hash via HKDF-SHA256.
//! - Ongoing forward secrecy & post-compromise security: X25519 Double Ratchet with symmetric
//!   HMAC-SHA256 chain keys, ChaCha20-Poly1305 AEAD binding session associated data + ratchet
//!   header, bounded out-of-order skipped-message key storage, and transactional state commits so
//!   forged packets cannot desynchronize a live session.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips203::ml_kem_768::{
    self, CT_LEN as MLKEM768_CT_LEN, DK_LEN as MLKEM768_DK_LEN, EK_LEN as MLKEM768_EK_LEN,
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
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, IpcError, IpcRequest, IpcRpcError,
    serve_framed_loop,
};

type HmacSha256 = Hmac<Sha256>;
type Key32 = Zeroizing<[u8; 32]>;

/// Maximum number of messages skipped in a single receive chain step (anti-DoS bound).
pub const MAX_SKIP_PER_CHAIN: u32 = 256;

/// Maximum total skipped-message keys retained across all chains in one session.
pub const MAX_TOTAL_SKIPPED_KEYS: usize = 1024;

const X3DH_INFO: &[u8] = b"ecclesiamail:aster:pqxdh-mlkem768:v1";
const ROOT_KDF_INFO: &[u8] = b"ecclesiamail:aster:ratchet-rk:v1";
const MSG_KDF_INFO: &[u8] = b"ecclesiamail:aster:ratchet-msg:v1";

/// Errors returned during Aster identity setup, PQXDH handshake, or Double Ratchet operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AsterError {
    /// NIST FIPS 203 ML-KEM-768 operation failed.
    #[error("ml-kem-768 error: {0}")]
    MlKem(String),
    /// Ed25519 prekey signature verification failed.
    #[error("invalid prekey bundle signature")]
    InvalidBundleSignature,
    /// DH output was an invalid low-order all-zero shared secret.
    #[error("low-order X25519 shared secret rejected")]
    LowOrderDhSecret,
    /// Responder did not hold the signed, post-quantum, or one-time prekey referenced by init.
    #[error("unknown or already-consumed prekey id: {0}")]
    UnknownPreKey(String),
    /// Key derivation failed.
    #[error("key derivation error")]
    KeyDerivation,
    /// Authenticated encryption or decryption failed (tampered header, nonce, or ciphertext).
    #[error("authenticated encryption failed")]
    AeadFailed,
    /// Received message skipped too many chain indices (potential DoS).
    #[error("skipped message count exceeds safety ceiling")]
    TooManySkippedMessages,
    /// Session cannot encrypt before an initial send chain or peer ratchet key exists.
    #[error("ratchet session has no active send chain")]
    MissingSendChain,
    /// Invalid key or ciphertext byte length.
    #[error("invalid cryptographic field length: {0}")]
    InvalidLength(String),
}

/// Public prekey bundle published by an Aster peer for asynchronous PQXDH session setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterPreKeyBundle {
    /// Peer Ed25519 long-term identity signing public key (32 bytes).
    pub identity_signing_pk: [u8; 32],
    /// Peer X25519 long-term identity DH public key (32 bytes).
    pub identity_dh_pk: [u8; 32],
    /// Identifier of the active X25519 signed prekey.
    pub signed_prekey_id: u32,
    /// Active X25519 signed prekey public key (32 bytes).
    pub signed_prekey_pk: [u8; 32],
    /// Ed25519 signature authenticating `(signed_prekey_id, signed_prekey_pk)`.
    pub signed_prekey_sig: Vec<u8>,
    /// Optional one-time X25519 prekey identifier.
    pub one_time_prekey_id: Option<u32>,
    /// Optional one-time X25519 prekey public key (32 bytes).
    pub one_time_prekey_pk: Option<[u8; 32]>,
    /// Identifier of the active FIPS 203 `ML-KEM-768` prekey.
    pub pq_prekey_id: u32,
    /// Serialized FIPS 203 `ML-KEM-768` encapsulation key (1184 bytes).
    pub pq_prekey_ek: Vec<u8>,
    /// Ed25519 signature authenticating `(pq_prekey_id, Sha256(pq_prekey_ek))`.
    pub pq_prekey_sig: Vec<u8>,
}

impl AsterPreKeyBundle {
    /// Strictly verifies both Ed25519 prekey signatures and validates the ML-KEM-768 public key.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError::InvalidBundleSignature`] or [`AsterError::MlKem`] on invalid keys.
    pub fn verify(&self) -> Result<(), AsterError> {
        let vk = VerifyingKey::from_bytes(&self.identity_signing_pk)
            .map_err(|_| AsterError::InvalidBundleSignature)?;

        let spk_sig = Signature::from_slice(&self.signed_prekey_sig)
            .map_err(|_| AsterError::InvalidBundleSignature)?;
        let spk_msg = spk_signing_payload(self.signed_prekey_id, &self.signed_prekey_pk);
        vk.verify_strict(&spk_msg, &spk_sig)
            .map_err(|_| AsterError::InvalidBundleSignature)?;

        let ek_arr: [u8; MLKEM768_EK_LEN] =
            self.pq_prekey_ek.as_slice().try_into().map_err(|_| {
                AsterError::InvalidLength("ml-kem-768 ek must be 1184 bytes".to_owned())
            })?;
        let _ = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;

        let pq_sig = Signature::from_slice(&self.pq_prekey_sig)
            .map_err(|_| AsterError::InvalidBundleSignature)?;
        let pq_msg = pq_signing_payload(self.pq_prekey_id, &self.pq_prekey_ek);
        vk.verify_strict(&pq_msg, &pq_sig)
            .map_err(|_| AsterError::InvalidBundleSignature)?;

        Ok(())
    }
}

/// Private identity and prekey material held inside the sandboxed Aster worker.
pub struct AsterIdentity {
    identity_signing_sk: Zeroizing<[u8; 32]>,
    identity_signing_pk: [u8; 32],
    identity_dh_sk: Zeroizing<[u8; 32]>,
    identity_dh_pk: [u8; 32],
    signed_prekey_id: u32,
    signed_prekey_sk: Zeroizing<[u8; 32]>,
    signed_prekey_pk: [u8; 32],
    signed_prekey_sig: [u8; 64],
    one_time_prekeys: BTreeMap<u32, (Zeroizing<[u8; 32]>, [u8; 32])>,
    pq_prekey_id: u32,
    pq_prekey_dk: Zeroizing<Vec<u8>>,
    pq_prekey_ek: Vec<u8>,
    pq_prekey_sig: [u8; 64],
}

impl fmt::Debug for AsterIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterIdentity")
            .field(
                "identity_signing_pk",
                &hex::encode(self.identity_signing_pk),
            )
            .field("signed_prekey_id", &self.signed_prekey_id)
            .field("pq_prekey_id", &self.pq_prekey_id)
            .field("one_time_prekey_count", &self.one_time_prekeys.len())
            .finish_non_exhaustive()
    }
}

impl AsterIdentity {
    /// Generates a fresh Aster identity, signed X25519 prekey, one-time prekey pool, and
    /// signed FIPS 203 `ML-KEM-768` post-quantum prekey using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError::MlKem`] if FIPS 203 key generation fails.
    pub fn generate(one_time_prekey_count: u32) -> Result<Self, AsterError> {
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(signing_seed.as_mut());
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let identity_signing_pk = signing_key.verifying_key().to_bytes();

        let (identity_dh_sk, identity_dh_pk) = random_x25519_keypair();
        let signed_prekey_id = 1u32;
        let (signed_prekey_sk, signed_prekey_pk) = random_x25519_keypair();
        let spk_payload = spk_signing_payload(signed_prekey_id, &signed_prekey_pk);
        let signed_prekey_sig = signing_key.sign(&spk_payload).to_bytes();

        let mut one_time_prekeys = BTreeMap::new();
        for opk_id in 1..=one_time_prekey_count {
            one_time_prekeys.insert(opk_id, random_x25519_keypair());
        }

        let pq_prekey_id = 1u32;
        let (ek, dk) =
            ml_kem_768::KG::try_keygen().map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let pq_prekey_ek = ek.into_bytes().to_vec();
        let pq_prekey_dk = Zeroizing::new(dk.into_bytes().to_vec());
        let pq_payload = pq_signing_payload(pq_prekey_id, &pq_prekey_ek);
        let pq_prekey_sig = signing_key.sign(&pq_payload).to_bytes();

        Ok(Self {
            identity_signing_sk: signing_seed,
            identity_signing_pk,
            identity_dh_sk,
            identity_dh_pk,
            signed_prekey_id,
            signed_prekey_sk,
            signed_prekey_pk,
            signed_prekey_sig,
            one_time_prekeys,
            pq_prekey_id,
            pq_prekey_dk,
            pq_prekey_ek,
            pq_prekey_sig,
        })
    }

    /// Exports the public [`AsterPreKeyBundle`] including one available one-time prekey if present.
    #[must_use]
    pub fn prekey_bundle(&self) -> AsterPreKeyBundle {
        let first_opk = self.one_time_prekeys.iter().next();
        AsterPreKeyBundle {
            identity_signing_pk: self.identity_signing_pk,
            identity_dh_pk: self.identity_dh_pk,
            signed_prekey_id: self.signed_prekey_id,
            signed_prekey_pk: self.signed_prekey_pk,
            signed_prekey_sig: self.signed_prekey_sig.to_vec(),
            one_time_prekey_id: first_opk.map(|(&id, _)| id),
            one_time_prekey_pk: first_opk.map(|(_, (_, pk))| *pk),
            pq_prekey_id: self.pq_prekey_id,
            pq_prekey_ek: self.pq_prekey_ek.clone(),
            pq_prekey_sig: self.pq_prekey_sig.to_vec(),
        }
    }

    /// Returns the public Ed25519 identity key.
    #[must_use]
    pub const fn identity_signing_pk(&self) -> &[u8; 32] {
        &self.identity_signing_pk
    }

    /// Returns the public X25519 identity key.
    #[must_use]
    pub const fn identity_dh_pk(&self) -> &[u8; 32] {
        &self.identity_dh_pk
    }

    /// Ensures the signing seed remains referenced for zeroization hygiene.
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.identity_signing_sk)
    }
}

/// Handshake initiation envelope sent from initiator to responder alongside the first message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterInitMessage {
    /// Initiator's Ed25519 public identity key.
    pub initiator_signing_pk: [u8; 32],
    /// Initiator's X25519 public identity key.
    pub initiator_dh_pk: [u8; 32],
    /// Initiator's X25519 ephemeral public key for X3DH.
    pub ephemeral_x25519_pk: [u8; 32],
    /// FIPS 203 `ML-KEM-768` ciphertext encapsulated to responder's PQ prekey (1088 bytes).
    pub pq_ciphertext: Vec<u8>,
    /// Responder's signed prekey ID used in the handshake.
    pub signed_prekey_id: u32,
    /// Optional responder one-time prekey ID consumed by the handshake.
    pub one_time_prekey_id: Option<u32>,
    /// Responder's ML-KEM-768 prekey ID used in the handshake.
    pub pq_prekey_id: u32,
}

/// Cleartext ratchet header authenticated as AEAD associated data on every message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    /// Sender's current X25519 Double Ratchet public key.
    pub dh_public: [u8; 32],
    /// Number of messages sent on the sender's previous sending chain.
    pub prev_chain_len: u32,
    /// Message index within the current sending chain.
    pub msg_num: u32,
}

impl RatchetHeader {
    fn to_aad_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..32].copy_from_slice(&self.dh_public);
        out[32..36].copy_from_slice(&self.prev_chain_len.to_be_bytes());
        out[36..40].copy_from_slice(&self.msg_num.to_be_bytes());
        out
    }
}

/// Single ChaCha20-Poly1305 encrypted Double Ratchet message frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsterEncryptedMessage {
    /// Authenticated Double Ratchet header.
    pub header: RatchetHeader,
    /// 96-bit ChaCha20-Poly1305 nonce derived uniquely per message key.
    pub nonce: [u8; 12],
    /// Authenticated ciphertext plus 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
}

/// Active hybrid `X3DH + Double Ratchet + ML-KEM-768` end-to-end session state.
#[derive(Clone)]
pub struct AsterSession {
    associated_data: [u8; 32],
    root_key: Zeroizing<[u8; 32]>,
    dh_send_sk: Zeroizing<[u8; 32]>,
    dh_send_pk: [u8; 32],
    dh_recv_pk: Option<[u8; 32]>,
    send_chain_key: Option<Zeroizing<[u8; 32]>>,
    recv_chain_key: Option<Zeroizing<[u8; 32]>>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
    skipped_keys: HashMap<([u8; 32], u32), Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for AsterSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsterSession")
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("skipped_key_count", &self.skipped_keys.len())
            .finish_non_exhaustive()
    }
}

impl AsterSession {
    /// Initiates a hybrid `X3DH + ML-KEM-768` session toward `peer_bundle`.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError`] if `peer_bundle` signatures fail, ML-KEM-768 encapsulation fails,
    /// or any X25519 output is a low-order zero point.
    pub fn initiate(
        local: &AsterIdentity,
        peer_bundle: &AsterPreKeyBundle,
    ) -> Result<(Self, AsterInitMessage), AsterError> {
        peer_bundle.verify()?;

        let (eph_sk, eph_pk) = random_x25519_keypair();
        let ek_arr: [u8; MLKEM768_EK_LEN] = peer_bundle
            .pq_prekey_ek
            .as_slice()
            .try_into()
            .map_err(|_| AsterError::InvalidLength("ml-kem-768 ek length".to_owned()))?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let (pq_ss, pq_ct) = ek
            .try_encaps()
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());
        let pq_ct_bytes = pq_ct.into_bytes().to_vec();

        let dh1 = checked_x25519(&local.identity_dh_sk, &peer_bundle.signed_prekey_pk)?;
        let dh2 = checked_x25519(&eph_sk, &peer_bundle.identity_dh_pk)?;
        let dh3 = checked_x25519(&eph_sk, &peer_bundle.signed_prekey_pk)?;
        let dh4 = match peer_bundle.one_time_prekey_pk {
            Some(opk) => Some(checked_x25519(&eph_sk, &opk)?),
            None => None,
        };

        let (initial_rk, associated_data) = derive_pqxdh_secrets(
            &local.identity_dh_pk,
            &peer_bundle.identity_dh_pk,
            &eph_pk,
            &peer_bundle.signed_prekey_pk,
            &pq_ct_bytes,
            &dh1,
            &dh2,
            &dh3,
            dh4.as_ref(),
            &pq_ss_bytes,
        )?;

        // Initiator generates initial ratchet DH keypair and performs first DH ratchet against SPK_B.
        let (dh_send_sk, dh_send_pk) = random_x25519_keypair();
        let dh_init = checked_x25519(&dh_send_sk, &peer_bundle.signed_prekey_pk)?;
        let (root_key, send_chain_key) = kdf_rk(&initial_rk, &dh_init)?;

        let session = Self {
            associated_data,
            root_key,
            dh_send_sk,
            dh_send_pk,
            dh_recv_pk: Some(peer_bundle.signed_prekey_pk),
            send_chain_key: Some(send_chain_key),
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: HashMap::new(),
        };

        let init = AsterInitMessage {
            initiator_signing_pk: local.identity_signing_pk,
            initiator_dh_pk: local.identity_dh_pk,
            ephemeral_x25519_pk: eph_pk,
            pq_ciphertext: pq_ct_bytes,
            signed_prekey_id: peer_bundle.signed_prekey_id,
            one_time_prekey_id: peer_bundle.one_time_prekey_id,
            pq_prekey_id: peer_bundle.pq_prekey_id,
        };
        Ok((session, init))
    }

    /// Accepts an incoming [`AsterInitMessage`], consuming any referenced one-time prekey so it
    /// cannot be replayed.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError`] if referenced prekeys are unknown/consumed or decapsulation fails.
    pub fn accept(local: &mut AsterIdentity, init: &AsterInitMessage) -> Result<Self, AsterError> {
        if init.signed_prekey_id != local.signed_prekey_id {
            return Err(AsterError::UnknownPreKey(format!(
                "signed_prekey_id {}",
                init.signed_prekey_id
            )));
        }
        if init.pq_prekey_id != local.pq_prekey_id {
            return Err(AsterError::UnknownPreKey(format!(
                "pq_prekey_id {}",
                init.pq_prekey_id
            )));
        }

        let dk_arr: [u8; MLKEM768_DK_LEN] = local
            .pq_prekey_dk
            .as_slice()
            .try_into()
            .map_err(|_| AsterError::InvalidLength("ml-kem-768 dk length".to_owned()))?;
        let ct_arr: [u8; MLKEM768_CT_LEN] = init
            .pq_ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| AsterError::InvalidLength("ml-kem-768 ct length".to_owned()))?;

        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let pq_ss = dk
            .try_decaps(&ct)
            .map_err(|err| AsterError::MlKem(format!("{err:?}")))?;
        let pq_ss_bytes = Zeroizing::new(pq_ss.into_bytes());

        let dh1 = checked_x25519(&local.signed_prekey_sk, &init.initiator_dh_pk)?;
        let dh2 = checked_x25519(&local.identity_dh_sk, &init.ephemeral_x25519_pk)?;
        let dh3 = checked_x25519(&local.signed_prekey_sk, &init.ephemeral_x25519_pk)?;
        let dh4 = match init.one_time_prekey_id {
            Some(opk_id) => {
                let (opk_sk, _) = local.one_time_prekeys.remove(&opk_id).ok_or_else(|| {
                    AsterError::UnknownPreKey(format!("one_time_prekey {opk_id}"))
                })?;
                Some(checked_x25519(&opk_sk, &init.ephemeral_x25519_pk)?)
            }
            None => None,
        };

        let (root_key, associated_data) = derive_pqxdh_secrets(
            &init.initiator_dh_pk,
            &local.identity_dh_pk,
            &init.ephemeral_x25519_pk,
            &local.signed_prekey_pk,
            &init.pq_ciphertext,
            &dh1,
            &dh2,
            &dh3,
            dh4.as_ref(),
            &pq_ss_bytes,
        )?;

        Ok(Self {
            associated_data,
            root_key,
            dh_send_sk: local.signed_prekey_sk.clone(),
            dh_send_pk: local.signed_prekey_pk,
            dh_recv_pk: None,
            send_chain_key: None,
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: HashMap::new(),
        })
    }

    /// Encrypts `plaintext` with the next sending chain message key and binds the ratchet header.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError::MissingSendChain`] if the responder has not yet received a message,
    /// or [`AsterError::AeadFailed`] on cipher failure.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<AsterEncryptedMessage, AsterError> {
        let current_ck = self
            .send_chain_key
            .as_ref()
            .ok_or(AsterError::MissingSendChain)?;
        let (next_ck, msg_key) = kdf_ck(current_ck)?;

        let header = RatchetHeader {
            dh_public: self.dh_send_pk,
            prev_chain_len: self.prev_send_count,
            msg_num: self.send_count,
        };
        let (aead_key, nonce) = expand_message_key(&msg_key, &header)?;
        let aad = build_message_aad(&self.associated_data, &header);

        let cipher = ChaCha20Poly1305::new_from_slice(aead_key.as_ref())
            .map_err(|_| AsterError::AeadFailed)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| AsterError::AeadFailed)?;

        self.send_chain_key = Some(next_ck);
        self.send_count = self.send_count.saturating_add(1);

        Ok(AsterEncryptedMessage {
            header,
            nonce,
            ciphertext,
        })
    }

    /// Decrypts an incoming [`AsterEncryptedMessage`], transparently handling DH ratchet steps
    /// and out-of-order skipped-message delivery without corrupting session state on forged input.
    ///
    /// # Errors
    ///
    /// Returns [`AsterError`] if AEAD authentication fails or skipped-message limits are exceeded.
    pub fn decrypt(
        &mut self,
        msg: &AsterEncryptedMessage,
    ) -> Result<Zeroizing<Vec<u8>>, AsterError> {
        // 1. Check previously cached skipped-message keys first (out-of-order delivery).
        let skip_key_id = (msg.header.dh_public, msg.header.msg_num);
        if let Some(mk) = self.skipped_keys.get(&skip_key_id) {
            let pt = decrypt_with_message_key(mk, &self.associated_data, msg)?;
            let _ = self.skipped_keys.remove(&skip_key_id);
            return Ok(pt);
        }

        // 2. Stage state advancement on a candidate copy so forged packets never desynchronize self.
        let mut candidate = self.clone();
        if candidate.dh_recv_pk != Some(msg.header.dh_public) {
            candidate.skip_message_keys(msg.header.prev_chain_len)?;
            candidate.dh_ratchet_step(msg.header.dh_public)?;
        }
        candidate.skip_message_keys(msg.header.msg_num)?;

        let current_recv_ck = candidate
            .recv_chain_key
            .as_ref()
            .ok_or(AsterError::AeadFailed)?;
        let (next_recv_ck, msg_key) = kdf_ck(current_recv_ck)?;
        let plaintext = decrypt_with_message_key(&msg_key, &candidate.associated_data, msg)?;

        candidate.recv_chain_key = Some(next_recv_ck);
        candidate.recv_count = candidate.recv_count.saturating_add(1);
        *self = candidate;
        Ok(plaintext)
    }

    /// Returns the count of currently buffered out-of-order skipped-message keys.
    #[must_use]
    pub fn skipped_key_count(&self) -> usize {
        self.skipped_keys.len()
    }

    /// Returns the 32-byte session transcript associated data digest.
    #[must_use]
    pub const fn associated_data(&self) -> &[u8; 32] {
        &self.associated_data
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), AsterError> {
        let Some(dh_recv) = self.dh_recv_pk else {
            return Ok(());
        };
        if self.recv_count > until {
            return Ok(());
        }
        if until - self.recv_count > MAX_SKIP_PER_CHAIN {
            return Err(AsterError::TooManySkippedMessages);
        }
        while self.recv_count < until {
            if self.skipped_keys.len() >= MAX_TOTAL_SKIPPED_KEYS {
                return Err(AsterError::TooManySkippedMessages);
            }
            let Some(ck) = self.recv_chain_key.as_ref() else {
                break;
            };
            let (next_ck, mk) = kdf_ck(ck)?;
            self.skipped_keys.insert((dh_recv, self.recv_count), mk);
            self.recv_chain_key = Some(next_ck);
            self.recv_count = self.recv_count.saturating_add(1);
        }
        Ok(())
    }

    fn dh_ratchet_step(&mut self, remote_dh_pk: [u8; 32]) -> Result<(), AsterError> {
        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_recv_pk = Some(remote_dh_pk);

        let dh_recv = checked_x25519(&self.dh_send_sk, &remote_dh_pk)?;
        let (rk1, recv_ck) = kdf_rk(&self.root_key, &dh_recv)?;
        self.root_key = rk1;
        self.recv_chain_key = Some(recv_ck);

        let (new_send_sk, new_send_pk) = random_x25519_keypair();
        let dh_send = checked_x25519(&new_send_sk, &remote_dh_pk)?;
        let (rk2, send_ck) = kdf_rk(&self.root_key, &dh_send)?;
        self.root_key = rk2;
        self.dh_send_sk = new_send_sk;
        self.dh_send_pk = new_send_pk;
        self.send_chain_key = Some(send_ck);
        Ok(())
    }
}

fn decrypt_with_message_key(
    msg_key: &[u8; 32],
    associated_data: &[u8; 32],
    msg: &AsterEncryptedMessage,
) -> Result<Zeroizing<Vec<u8>>, AsterError> {
    let (aead_key, expected_nonce) = expand_message_key(msg_key, &msg.header)?;
    if !bool::from(msg.nonce.ct_eq(&expected_nonce)) {
        return Err(AsterError::AeadFailed);
    }
    let aad = build_message_aad(associated_data, &msg.header);
    let cipher =
        ChaCha20Poly1305::new_from_slice(aead_key.as_ref()).map_err(|_| AsterError::AeadFailed)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&msg.nonce),
            Payload {
                msg: &msg.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| AsterError::AeadFailed)?;
    Ok(Zeroizing::new(plaintext))
}

fn random_x25519_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut sk_raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(sk_raw.as_mut());
    let sk = X25519StaticSecret::from(*sk_raw);
    let pk = X25519PublicKey::from(&sk).to_bytes();
    (sk_raw, pk)
}

fn checked_x25519(
    sk_raw: &[u8; 32],
    peer_pk: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AsterError> {
    let sk = X25519StaticSecret::from(*sk_raw);
    let pk = X25519PublicKey::from(*peer_pk);
    let shared = Zeroizing::new(sk.diffie_hellman(&pk).to_bytes());
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(AsterError::LowOrderDhSecret);
    }
    Ok(shared)
}

fn spk_signing_payload(spk_id: u32, spk_pk: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(12 + 4 + 32);
    msg.extend_from_slice(b"aster:spk:v1");
    msg.extend_from_slice(&spk_id.to_be_bytes());
    msg.extend_from_slice(spk_pk);
    msg
}

fn pq_signing_payload(pq_id: u32, pq_ek: &[u8]) -> Vec<u8> {
    let ek_hash = Sha256::digest(pq_ek);
    let mut msg = Vec::with_capacity(13 + 4 + 32);
    msg.extend_from_slice(b"aster:pqpk:v1");
    msg.extend_from_slice(&pq_id.to_be_bytes());
    msg.extend_from_slice(&ek_hash);
    msg
}

#[expect(
    clippy::too_many_arguments,
    reason = "PQXDH transcript combines distinct public keys and DH/ML-KEM shared secrets"
)]
fn derive_pqxdh_secrets(
    initiator_dh_pk: &[u8; 32],
    responder_dh_pk: &[u8; 32],
    ephemeral_pk: &[u8; 32],
    responder_spk_pk: &[u8; 32],
    pq_ct: &[u8],
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&Zeroizing<[u8; 32]>>,
    pq_ss: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), AsterError> {
    let mut transcript = Sha256::new();
    transcript.update(b"ecclesiamail:aster:transcript:v1\0");
    transcript.update(initiator_dh_pk);
    transcript.update(responder_dh_pk);
    transcript.update(ephemeral_pk);
    transcript.update(responder_spk_pk);
    transcript.update(pq_ct);
    let salt = transcript.finalize();

    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 6));
    ikm.extend_from_slice(&[0xffu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(dh4_bytes) = dh4 {
        ikm.extend_from_slice(dh4_bytes.as_ref());
    }
    ikm.extend_from_slice(pq_ss);

    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_slice());
    let mut root_key = Zeroizing::new([0u8; 32]);
    hk.expand(X3DH_INFO, root_key.as_mut())
        .map_err(|_| AsterError::KeyDerivation)?;

    let mut ad_hasher = Sha256::new();
    ad_hasher.update(b"ecclesiamail:aster:ad:v1\0");
    ad_hasher.update(initiator_dh_pk);
    ad_hasher.update(responder_dh_pk);
    ad_hasher.update(pq_ct);
    let ad_digest = ad_hasher.finalize();
    let mut ad = [0u8; 32];
    ad.copy_from_slice(&ad_digest);

    Ok((root_key, ad))
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> Result<(Key32, Key32), AsterError> {
    let hk = Hkdf::<Sha256>::new(Some(root_key), dh_out);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(ROOT_KDF_INFO, okm.as_mut())
        .map_err(|_| AsterError::KeyDerivation)?;
    let mut next_rk = Zeroizing::new([0u8; 32]);
    let mut chain_key = Zeroizing::new([0u8; 32]);
    next_rk.copy_from_slice(&okm[..32]);
    chain_key.copy_from_slice(&okm[32..]);
    Ok((next_rk, chain_key))
}

fn kdf_ck(chain_key: &[u8; 32]) -> Result<(Key32, Key32), AsterError> {
    let mut mac_msg =
        <HmacSha256 as Mac>::new_from_slice(chain_key).map_err(|_| AsterError::KeyDerivation)?;
    mac_msg.update(&[0x01]);
    let msg_bytes = mac_msg.finalize().into_bytes();

    let mut mac_next =
        <HmacSha256 as Mac>::new_from_slice(chain_key).map_err(|_| AsterError::KeyDerivation)?;
    mac_next.update(&[0x02]);
    let next_bytes = mac_next.finalize().into_bytes();

    let mut next_ck = Zeroizing::new([0u8; 32]);
    let mut msg_key = Zeroizing::new([0u8; 32]);
    next_ck.copy_from_slice(&next_bytes);
    msg_key.copy_from_slice(&msg_bytes);
    Ok((next_ck, msg_key))
}

fn expand_message_key(
    msg_key: &[u8; 32],
    header: &RatchetHeader,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12]), AsterError> {
    let header_bytes = header.to_aad_bytes();
    let hk = Hkdf::<Sha256>::new(Some(&header_bytes), msg_key);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(MSG_KDF_INFO, okm.as_mut())
        .map_err(|_| AsterError::KeyDerivation)?;
    let mut aead_key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    aead_key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..44]);
    Ok((aead_key, nonce))
}

fn build_message_aad(associated_data: &[u8; 32], header: &RatchetHeader) -> [u8; 72] {
    let mut aad = [0u8; 72];
    aad[..32].copy_from_slice(associated_data);
    aad[32..72].copy_from_slice(&header.to_aad_bytes());
    aad
}

/// Stateful JSON-RPC 2.0 request handler for the out-of-process Aster transport pack.
#[derive(Debug, Default)]
pub struct AsterIpcHandler {
    identities: BTreeMap<String, AsterIdentity>,
    sessions: BTreeMap<String, AsterSession>,
    counter: u64,
}

impl AsterIpcHandler {
    /// Creates an empty Aster IPC worker handler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn next_handle(&mut self, prefix: &str) -> String {
        self.counter = self.counter.saturating_add(1);
        format!("{prefix}-{}", self.counter)
    }

    /// Dispatches one framed JSON-RPC request for the Aster pack protocol.
    ///
    /// Supported methods:
    /// - `"aster.create_identity"` -> returns `{ identity_id, bundle }`
    /// - `"aster.initiate_session"` -> takes `{ identity_id, peer_bundle }`, returns `{ session_id, init }`
    /// - `"aster.accept_session"` -> takes `{ identity_id, init }`, returns `{ session_id }`
    /// - `"aster.encrypt"` -> takes `{ session_id, plaintext_b64 }`, returns `{ message }`
    /// - `"aster.decrypt"` -> takes `{ session_id, message }`, returns `{ plaintext_b64 }`
    ///
    /// # Errors
    ///
    /// Returns [`IpcRpcError`] on unknown methods, malformed parameters, or cryptographic failure.
    pub fn handle_request(&mut self, req: &IpcRequest) -> Result<Value, IpcRpcError> {
        match req.method.as_str() {
            "aster.create_identity" => {
                let opk_count = req
                    .params
                    .get("one_time_prekey_count")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(4);
                let identity = AsterIdentity::generate(opk_count)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                let bundle = identity.prekey_bundle();
                let id = self.next_handle("id");
                self.identities.insert(id.clone(), identity);
                let bundle_val = serde_json::to_value(&bundle)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                Ok(json!({ "identity_id": id, "bundle": bundle_val }))
            }
            "aster.initiate_session" => {
                let identity_id = req
                    .params
                    .get("identity_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing identity_id"))?;
                let peer_bundle_val =
                    req.params.get("peer_bundle").cloned().ok_or_else(|| {
                        IpcRpcError::new(ERR_INVALID_PARAMS, "missing peer_bundle")
                    })?;
                let peer_bundle: AsterPreKeyBundle = serde_json::from_value(peer_bundle_val)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                let identity = self
                    .identities
                    .get(identity_id)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "unknown identity_id"))?;
                let (session, init) = AsterSession::initiate(identity, &peer_bundle)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                let session_id = self.next_handle("sess");
                self.sessions.insert(session_id.clone(), session);
                let init_val = serde_json::to_value(&init)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                Ok(json!({ "session_id": session_id, "init": init_val }))
            }
            "aster.accept_session" => {
                let identity_id = req
                    .params
                    .get("identity_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing identity_id"))?;
                let init_val = req
                    .params
                    .get("init")
                    .cloned()
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing init"))?;
                let init: AsterInitMessage = serde_json::from_value(init_val)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                let identity = self
                    .identities
                    .get_mut(identity_id)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "unknown identity_id"))?;
                let session = AsterSession::accept(identity, &init)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                let session_id = self.next_handle("sess");
                self.sessions.insert(session_id.clone(), session);
                Ok(json!({ "session_id": session_id }))
            }
            "aster.encrypt" => {
                let session_id = req
                    .params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing session_id"))?;
                let pt_b64 = req
                    .params
                    .get("plaintext_b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing plaintext_b64"))?;
                let plaintext = BASE64
                    .decode(pt_b64)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                let session = self
                    .sessions
                    .get_mut(session_id)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "unknown session_id"))?;
                let message = session
                    .encrypt(&plaintext)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                let msg_val = serde_json::to_value(&message)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                Ok(json!({ "message": msg_val }))
            }
            "aster.decrypt" => {
                let session_id = req
                    .params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing session_id"))?;
                let msg_val = req
                    .params
                    .get("message")
                    .cloned()
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "missing message"))?;
                let message: AsterEncryptedMessage = serde_json::from_value(msg_val)
                    .map_err(|err| IpcRpcError::new(ERR_INVALID_PARAMS, err.to_string()))?;
                let session = self
                    .sessions
                    .get_mut(session_id)
                    .ok_or_else(|| IpcRpcError::new(ERR_INVALID_PARAMS, "unknown session_id"))?;
                let plaintext = session
                    .decrypt(&message)
                    .map_err(|err| IpcRpcError::new(ERR_INTERNAL, err.to_string()))?;
                Ok(json!({ "plaintext_b64": BASE64.encode(plaintext.as_slice()) }))
            }
            other => Err(IpcRpcError::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown aster pack method `{other}`"),
            )),
        }
    }
}

/// Runs the standalone Aster pack worker serving framed JSON-RPC over process stdin/stdout pipes.
///
/// # Errors
///
/// Returns [`IpcError`] on unrecoverable stdin/stdout framing failures.
pub fn run_stdio_worker() -> Result<(), IpcError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut handler = AsterIpcHandler::new();
    serve_framed_loop(&mut reader, &mut writer, |req| handler.handle_request(req))
}
