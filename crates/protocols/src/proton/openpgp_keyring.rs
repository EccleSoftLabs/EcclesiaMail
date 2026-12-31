//! Real Proton Mail OpenPGP User Key & Address Key unlocking (`GET /core/v4/users`,
//! `GET /core/v4/keys/salts`, `GET /core/v4/addresses`), message body decryption, RFC 5322
//! reconstruction, and split-package encrypted sending (`POST /mail/v4/messages/{id}`) backed by
//! pure-Rust [`ecclesiamail_crypto::openpgp_engine`] (rPGP).

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use ecclesiamail_crypto::{
    DecryptedOpenPgpMessage, OpenPgpPublicKeyHandle, OpenPgpSecretKeyHandle,
    decrypt_armored_message, encrypt_armored_message, encrypt_session_key_packet_b64,
    encrypt_split_aes256_data_packet, parse_public_key_armored, unlock_secret_key_armored,
    verify_detached_signature_armored,
};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::auth::inspect_proton_response_code;
use super::srp::derive_proton_salted_key_passphrase;
use super::{ProtonError, ProtonResult};

/// One OpenPGP key record returned inside `GET /core/v4/users` or `GET /core/v4/addresses`.
#[derive(Clone)]
pub struct ProtonApiKey {
    /// Key ID string matching `KeySalts[].ID`.
    pub id: String,
    /// ASCII-armored `-----BEGIN PGP PRIVATE KEY BLOCK-----`.
    pub private_key: String,
    /// Optional OpenPGP-encrypted address key passphrase token (`-----BEGIN PGP MESSAGE-----`).
    pub token: Option<String>,
    /// Optional detached OpenPGP signature over the decrypted `token` (`-----BEGIN PGP SIGNATURE-----`).
    pub signature: Option<String>,
    /// Whether this key is primary (`Primary == 1` or `true`).
    pub primary: bool,
    /// Whether this key is active (`Active == 1` or `true`).
    pub active: bool,
    /// Proton key capability bitmask (`1` verify, `2` encrypt, `3` both).
    pub flags: u32,
}

impl fmt::Debug for ProtonApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtonApiKey")
            .field("id", &self.id)
            .field("private_key", &"[REDACTED]")
            .field("has_token", &self.token.is_some())
            .field("has_signature", &self.signature.is_some())
            .field("primary", &self.primary)
            .field("active", &self.active)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// One key salt entry returned by `GET /core/v4/keys/salts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtonApiKeySalt {
    /// Key ID matching [`ProtonApiKey::id`].
    pub id: String,
    /// Base64-encoded 16-byte `KeySalt` (empty string for keys without a salt).
    pub key_salt: String,
}

/// One address record returned by `GET /core/v4/addresses`.
#[derive(Debug, Clone)]
pub struct ProtonApiAddress {
    /// Proton `AddressID`.
    pub id: String,
    /// Email address string.
    pub email: String,
    /// Display name configured on the address.
    pub display_name: String,
    /// Sort order (`1` = primary account address).
    pub order: i64,
    /// Address status (`1` = enabled).
    pub status: u32,
    /// Address OpenPGP keys.
    pub keys: Vec<ProtonApiKey>,
}

/// Parsed recipient public-key lookup result from `GET /core/v4/keys?Email=...`.
#[derive(Debug, Clone)]
pub struct ProtonRecipientKeyLookup {
    /// Whether Proton classifies this recipient as an internal Proton Mail user (`RecipientType == 1`).
    pub is_internal: bool,
    /// Primary active encryption public key if the recipient is an internal Proton user (or WKD/pinned key).
    pub encryption_key: Option<OpenPgpPublicKeyHandle>,
}

/// Unlocked Proton address holding its decrypted OpenPGP secret keys in memory.
#[derive(Clone)]
pub struct UnlockedProtonAddress {
    /// Proton `AddressID`.
    pub address_id: String,
    /// Lowercase normalized email address.
    pub email: String,
    /// Display name configured on Proton.
    pub display_name: String,
    /// Unlocked OpenPGP secret keys (primary key first).
    pub keys: Vec<OpenPgpSecretKeyHandle>,
    /// Primary key's public certificate handle.
    pub primary_public_key: OpenPgpPublicKeyHandle,
}

impl fmt::Debug for UnlockedProtonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedProtonAddress")
            .field("address_id", &self.address_id)
            .field("email", &self.email)
            .field("key_count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// Live in-memory OpenPGP keyring unlocked from Proton's `/core/v4/users`, `/core/v4/keys/salts`,
/// and `/core/v4/addresses` endpoints.
#[derive(Clone)]
pub struct ProtonOpenPgpKeyring {
    user_keys: Vec<OpenPgpSecretKeyHandle>,
    user_pubkeys: Vec<OpenPgpPublicKeyHandle>,
    addresses: Vec<UnlockedProtonAddress>,
}

impl fmt::Debug for ProtonOpenPgpKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtonOpenPgpKeyring")
            .field("user_keys", &self.user_keys.len())
            .field("addresses", &self.addresses.len())
            .finish_non_exhaustive()
    }
}

fn json_truthy(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n != 0) || v.as_bool().unwrap_or(false)
}

fn parse_api_key_obj(obj: &Value) -> Option<ProtonApiKey> {
    let id = obj["ID"].as_str()?.to_owned();
    let private_key = obj["PrivateKey"].as_str()?.to_owned();
    let token = obj["Token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let signature = obj["Signature"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let primary = json_truthy(&obj["Primary"]);
    let active = if obj["Active"].is_null() {
        true
    } else {
        json_truthy(&obj["Active"])
    };
    let flags = u32::try_from(obj["Flags"].as_u64().unwrap_or(3)).unwrap_or(3);
    Some(ProtonApiKey {
        id,
        private_key,
        token,
        signature,
        primary,
        active,
        flags,
    })
}

/// Parses `GET /core/v4/users` returning `(user_email, user_keys)`.
///
/// # Errors
/// Returns [`ProtonError`] on non-1000 API codes or malformed JSON.
pub fn parse_proton_user_keys_response(
    json_str: &str,
) -> ProtonResult<(String, Vec<ProtonApiKey>)> {
    let root = inspect_proton_response_code(json_str)?;
    let user = &root["User"];
    let email = user["Email"].as_str().unwrap_or_default().to_owned();
    let mut keys = Vec::new();
    if let Some(arr) = user["Keys"].as_array() {
        for item in arr {
            if let Some(k) = parse_api_key_obj(item) {
                keys.push(k);
            }
        }
    }
    Ok((email, keys))
}

/// Parses `GET /core/v4/keys/salts`.
///
/// # Errors
/// Returns [`ProtonError`] on non-1000 API codes or malformed JSON.
pub fn parse_proton_key_salts_response(json_str: &str) -> ProtonResult<Vec<ProtonApiKeySalt>> {
    let root = inspect_proton_response_code(json_str)?;
    let mut out = Vec::new();
    if let Some(arr) = root["KeySalts"].as_array() {
        for item in arr {
            if let Some(id) = item["ID"].as_str() {
                let key_salt = item["KeySalt"].as_str().unwrap_or_default().to_owned();
                out.push(ProtonApiKeySalt {
                    id: id.to_owned(),
                    key_salt,
                });
            }
        }
    }
    Ok(out)
}

/// Parses `GET /core/v4/addresses`.
///
/// # Errors
/// Returns [`ProtonError`] on non-1000 API codes or malformed JSON.
pub fn parse_proton_addresses_response(json_str: &str) -> ProtonResult<Vec<ProtonApiAddress>> {
    let root = inspect_proton_response_code(json_str)?;
    let mut out = Vec::new();
    if let Some(arr) = root["Addresses"].as_array() {
        for item in arr {
            let Some(id) = item["ID"].as_str() else {
                continue;
            };
            let Some(email) = item["Email"].as_str() else {
                continue;
            };
            let display_name = item["DisplayName"].as_str().unwrap_or_default().to_owned();
            let order = item["Order"].as_i64().unwrap_or(100);
            let status = u32::try_from(item["Status"].as_u64().unwrap_or(1)).unwrap_or(1);
            let mut keys = Vec::new();
            if let Some(karr) = item["Keys"].as_array() {
                for kitem in karr {
                    if let Some(k) = parse_api_key_obj(kitem) {
                        keys.push(k);
                    }
                }
            }
            out.push(ProtonApiAddress {
                id: id.to_owned(),
                email: email.to_owned(),
                display_name,
                order,
                status,
                keys,
            });
        }
    }
    out.sort_by_key(|a| a.order);
    Ok(out)
}

/// Parses `GET /core/v4/keys?Email=...` to determine whether a recipient is an internal Proton Mail
/// address and extract its active encryption public key.
///
/// # Errors
/// Returns [`ProtonError`] on non-1000 API codes or malformed JSON.
pub fn parse_proton_recipient_keys_response(
    json_str: &str,
) -> ProtonResult<ProtonRecipientKeyLookup> {
    let root = inspect_proton_response_code(json_str)?;
    let is_internal = root["RecipientType"].as_u64() == Some(1);
    let mut fallback_key = None;
    let mut encryption_key = None;
    if let Some(arr) = root["Keys"].as_array() {
        for item in arr {
            let Some(armor) = item["PublicKey"].as_str() else {
                continue;
            };
            let flags = item["Flags"].as_u64().unwrap_or(3);
            if let Ok(parsed) = parse_public_key_armored(armor) {
                if (flags & 0x02) != 0 && encryption_key.is_none() {
                    encryption_key = Some(parsed);
                    break;
                }
                if fallback_key.is_none() {
                    fallback_key = Some(parsed);
                }
            }
        }
    }
    Ok(ProtonRecipientKeyLookup {
        is_internal,
        encryption_key: encryption_key.or(fallback_key),
    })
}

impl ProtonOpenPgpKeyring {
    /// Unlocks Proton User Keys (`SaltForKey` bcrypt derivation) and Address Keys (OpenPGP `Token`
    /// decryption + signature verification) using pure-Rust rPGP.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if `mailbox_password` cannot unlock any User Key or
    /// Address Key (for example wrong password or Proton Two-Password Mode).
    pub fn unlock_from_api_payloads(
        mailbox_password: &[u8],
        user_keys: &[ProtonApiKey],
        key_salts: &[ProtonApiKeySalt],
        addresses: &[ProtonApiAddress],
    ) -> ProtonResult<Self> {
        let mut salt_by_key_id: BTreeMap<&str, &str> = BTreeMap::new();
        for ks in key_salts {
            if !ks.key_salt.trim().is_empty() {
                salt_by_key_id.insert(ks.id.as_str(), ks.key_salt.trim());
            }
        }

        // Cache derived salted key passphrases by salt string to avoid redundant bcrypt cost-10 runs.
        let mut derived_cache: BTreeMap<String, Zeroizing<Vec<u8>>> = BTreeMap::new();
        let mut derive_for_salt = |salt_b64: &str| -> Option<Zeroizing<Vec<u8>>> {
            if let Some(cached) = derived_cache.get(salt_b64) {
                return Some(cached.clone());
            }
            let derived = derive_proton_salted_key_passphrase(mailbox_password, salt_b64).ok()?;
            derived_cache.insert(salt_b64.to_owned(), derived.clone());
            Some(derived)
        };

        let primary_salt: Option<String> = user_keys
            .iter()
            .find(|k| k.primary)
            .and_then(|k| salt_by_key_id.get(k.id.as_str()).copied())
            .or_else(|| salt_by_key_id.values().next().copied())
            .map(str::to_owned);

        let mut sorted_user_keys: Vec<&ProtonApiKey> = user_keys.iter().collect();
        sorted_user_keys.sort_by_key(|k| !k.primary);

        let mut unlocked_user_keys = Vec::new();
        for uk in sorted_user_keys {
            if !uk.active && !uk.primary {
                continue;
            }
            let mut candidates: Vec<Zeroizing<Vec<u8>>> = Vec::new();
            if let Some(salt_b64) = salt_by_key_id.get(uk.id.as_str())
                && let Some(salted) = derive_for_salt(salt_b64)
            {
                candidates.push(salted);
            }
            if let Some(ref p_salt) = primary_salt
                && let Some(salted) = derive_for_salt(p_salt)
                && !candidates.iter().any(|c| c.as_slice() == salted.as_slice())
            {
                candidates.push(salted);
            }
            candidates.push(Zeroizing::new(mailbox_password.to_vec()));

            for cand in &candidates {
                if let Ok(handle) = unlock_secret_key_armored(&uk.private_key, cand.as_slice()) {
                    unlocked_user_keys.push(handle);
                    break;
                }
            }
        }

        if !user_keys.is_empty() && unlocked_user_keys.is_empty() {
            return Err(ProtonError::KeyringLocked(
                "could not unlock Proton User Key with the provided password (if Two-Password Mode is enabled on your Proton account, enter your mailbox password or use Proton Mail Bridge)".to_owned(),
            ));
        }

        let unlocked_user_pubkeys: Vec<OpenPgpPublicKeyHandle> = unlocked_user_keys
            .iter()
            .map(OpenPgpSecretKeyHandle::to_public_handle)
            .collect();

        let mut sorted_addrs: Vec<&ProtonApiAddress> = addresses.iter().collect();
        sorted_addrs.sort_by_key(|a| a.order);

        let mut unlocked_addresses = Vec::new();
        for addr in sorted_addrs {
            let mut sorted_ak: Vec<&ProtonApiKey> = addr.keys.iter().collect();
            sorted_ak.sort_by_key(|k| !k.primary);

            let mut unlocked_addr_keys = Vec::new();
            for ak in sorted_ak {
                let unlocked_opt = if let Some(ref token_armor) = ak.token {
                    // Modern Proton Address Key: decrypt Token with User Key, verify Signature, unlock key.
                    match decrypt_armored_message(
                        token_armor,
                        &unlocked_user_keys,
                        &unlocked_user_pubkeys,
                    ) {
                        Ok(dec_token) => {
                            if let Some(ref sig_armor) = ak.signature {
                                let verified = verify_detached_signature_armored(
                                    &dec_token.plaintext,
                                    sig_armor,
                                    &unlocked_user_pubkeys,
                                )
                                .ok()
                                .flatten()
                                .is_some();
                                if !verified {
                                    // Do not trust tampered address key tokens.
                                    continue;
                                }
                            }
                            let trimmed_token = String::from_utf8_lossy(&dec_token.plaintext)
                                .trim()
                                .to_owned();
                            unlock_secret_key_armored(&ak.private_key, &dec_token.plaintext)
                                .or_else(|_| {
                                    unlock_secret_key_armored(
                                        &ak.private_key,
                                        trimmed_token.as_bytes(),
                                    )
                                })
                                .ok()
                        }
                        Err(_) => None,
                    }
                } else {
                    // Legacy pre-token Address Key: unlock directly using salted key passphrase.
                    let mut cands: Vec<Zeroizing<Vec<u8>>> = Vec::new();
                    if let Some(salt_b64) = salt_by_key_id.get(ak.id.as_str())
                        && let Some(salted) = derive_for_salt(salt_b64)
                    {
                        cands.push(salted);
                    }
                    if let Some(ref p_salt) = primary_salt
                        && let Some(salted) = derive_for_salt(p_salt)
                        && !cands.iter().any(|c| c.as_slice() == salted.as_slice())
                    {
                        cands.push(salted);
                    }
                    cands.push(Zeroizing::new(mailbox_password.to_vec()));
                    cands
                        .into_iter()
                        .find_map(|c| unlock_secret_key_armored(&ak.private_key, c.as_slice()).ok())
                };

                if let Some(handle) = unlocked_opt {
                    unlocked_addr_keys.push(handle);
                }
            }

            if let Some(primary) = unlocked_addr_keys.first() {
                let primary_public_key = primary.to_public_handle();
                unlocked_addresses.push(UnlockedProtonAddress {
                    address_id: addr.id.clone(),
                    email: addr.email.trim().to_ascii_lowercase(),
                    display_name: addr.display_name.clone(),
                    keys: unlocked_addr_keys,
                    primary_public_key,
                });
            }
        }

        if unlocked_user_keys.is_empty() && unlocked_addresses.is_empty() {
            return Err(ProtonError::KeyringLocked(
                "no Proton OpenPGP keys could be unlocked".to_owned(),
            ));
        }

        Ok(Self {
            user_keys: unlocked_user_keys,
            user_pubkeys: unlocked_user_pubkeys,
            addresses: unlocked_addresses,
        })
    }

    /// Returns all unlocked Proton addresses sorted by Proton `Order`.
    #[must_use]
    pub fn addresses(&self) -> &[UnlockedProtonAddress] {
        &self.addresses
    }

    /// Resolves the primary unlocked address (or the address matching `id_or_email`).
    #[must_use]
    pub fn find_address(&self, id_or_email: Option<&str>) -> Option<&UnlockedProtonAddress> {
        if let Some(needle) = id_or_email.map(str::trim).filter(|s| !s.is_empty()) {
            let lower = needle.to_ascii_lowercase();
            if let Some(found) = self
                .addresses
                .iter()
                .find(|a| a.address_id == needle || a.email == lower)
            {
                return Some(found);
            }
        }
        self.addresses.first()
    }

    /// Returns every unlocked OpenPGP public key (useful for verifying self-signed sent messages).
    #[must_use]
    pub fn all_public_keys(&self) -> Vec<OpenPgpPublicKeyHandle> {
        let mut out = self.user_pubkeys.clone();
        for addr in &self.addresses {
            for k in &addr.keys {
                out.push(k.to_public_handle());
            }
        }
        out
    }

    /// Decrypts a Proton armored OpenPGP message body (`-----BEGIN PGP MESSAGE-----`), preferring
    /// keys belonging to `address_id` and seamlessly falling back to any unlocked address or user key.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if no unlocked key can decrypt `armored_body`.
    pub fn decrypt_message_body(
        &self,
        address_id: Option<&str>,
        armored_body: &str,
    ) -> ProtonResult<DecryptedOpenPgpMessage> {
        let mut ordered_keys: Vec<OpenPgpSecretKeyHandle> = Vec::new();
        if let Some(target) = self.find_address(address_id) {
            ordered_keys.extend(target.keys.iter().cloned());
        }
        for addr in &self.addresses {
            if address_id.is_some_and(|id| addr.address_id == id) {
                continue;
            }
            ordered_keys.extend(addr.keys.iter().cloned());
        }
        ordered_keys.extend(self.user_keys.iter().cloned());

        let pubkeys = self.all_public_keys();
        decrypt_armored_message(armored_body, &ordered_keys, &pubkeys)
            .map_err(|err| ProtonError::KeyringLocked(format!("OpenPGP body decrypt: {err}")))
    }

    /// Encrypts and signs a Proton draft body to the sender's own primary unlocked Address Key.
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if no unlocked address key is available.
    pub fn encrypt_draft_body(
        &self,
        sender_id_or_email: Option<&str>,
        plaintext: &[u8],
    ) -> ProtonResult<String> {
        let sender = self.find_address(sender_id_or_email).ok_or_else(|| {
            ProtonError::KeyringLocked(
                "no unlocked Proton address key available for draft encryption".to_owned(),
            )
        })?;
        let signing_key = sender.keys.first().ok_or_else(|| {
            ProtonError::KeyringLocked("sender address has no unlocked secret key".to_owned())
        })?;
        encrypt_armored_message(
            plaintext,
            std::slice::from_ref(&sender.primary_public_key),
            Some(signing_key),
        )
        .map_err(|err| ProtonError::KeyringLocked(format!("OpenPGP draft encrypt: {err}")))
    }

    /// Builds Proton's `Packages` JSON array for `POST /mail/v4/messages/{draft_id}` supporting
    /// both end-to-end encrypted Proton internal recipients (`Type: 1`, `Signature: 1`, `BodyKeyPacket`)
    /// and standard external recipients (`Type: 4` `ClearScheme`, `BodyKey`).
    ///
    /// # Errors
    /// Returns [`ProtonError::KeyringLocked`] if the sender key is missing or OpenPGP sealing fails.
    pub fn build_send_packages(
        &self,
        sender_id_or_email: Option<&str>,
        body_bytes: &[u8],
        mime_type: &str,
        recipients: &[(String, Option<OpenPgpPublicKeyHandle>)],
    ) -> ProtonResult<Value> {
        let sender = self.find_address(sender_id_or_email).ok_or_else(|| {
            ProtonError::KeyringLocked(
                "no unlocked Proton address key available for sending".to_owned(),
            )
        })?;
        let signing_key = sender.keys.first().ok_or_else(|| {
            ProtonError::KeyringLocked("sender address has no unlocked secret key".to_owned())
        })?;

        let mut internal: Vec<(&str, &OpenPgpPublicKeyHandle)> = Vec::new();
        let mut external: Vec<&str> = Vec::new();
        for (email, pk_opt) in recipients {
            if let Some(pk) = pk_opt {
                internal.push((email.as_str(), pk));
            } else {
                external.push(email.as_str());
            }
        }

        let mut packages: Vec<Value> = Vec::new();

        if !internal.is_empty() {
            let split =
                encrypt_split_aes256_data_packet(body_bytes, Some(signing_key)).map_err(|err| {
                    ProtonError::KeyringLocked(format!("split internal encrypt: {err}"))
                })?;
            let mut addr_map = Map::new();
            for (rcpt_email, rcpt_pk) in internal {
                let body_key_packet = encrypt_session_key_packet_b64(&split.session_key, rcpt_pk)
                    .map_err(|err| {
                    ProtonError::KeyringLocked(format!("PKESK encrypt for {rcpt_email}: {err}"))
                })?;
                addr_map.insert(
                    rcpt_email.to_owned(),
                    json!({
                        "Type": 1,
                        "Signature": 1,
                        "BodyKeyPacket": body_key_packet,
                    }),
                );
            }
            packages.push(json!({
                "Addresses": Value::Object(addr_map),
                "MIMEType": mime_type,
                "Body": split.data_packet_b64,
                "Type": 1,
            }));
        }

        if !external.is_empty() {
            let split = encrypt_split_aes256_data_packet(body_bytes, None).map_err(|err| {
                ProtonError::KeyringLocked(format!("split external encrypt: {err}"))
            })?;
            let mut addr_map = Map::new();
            for rcpt_email in external {
                addr_map.insert(
                    rcpt_email.to_owned(),
                    json!({
                        "Type": 4,
                        "Signature": 0,
                    }),
                );
            }
            packages.push(json!({
                "Addresses": Value::Object(addr_map),
                "MIMEType": mime_type,
                "Body": split.data_packet_b64,
                "Type": 4,
                "BodyKey": {
                    "Key": split.session_key_b64.as_str(),
                    "Algorithm": split.algorithm_name,
                },
            }));
        }

        Ok(Value::Array(packages))
    }
}

fn format_rfc2047_if_needed(value: &str) -> String {
    let clean: String = value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if clean.is_ascii() {
        clean
    } else {
        format!("=?UTF-8?B?{}?=", STANDARD.encode(clean.as_bytes()))
    }
}

fn format_proton_mailbox_header(val: &Value) -> Option<String> {
    let addr = val["Address"].as_str()?.trim();
    if addr.is_empty() {
        return None;
    }
    let name = val["Name"].as_str().map(str::trim).unwrap_or("");
    if name.is_empty() || name.eq_ignore_ascii_case(addr) {
        Some(addr.to_owned())
    } else {
        let safe_name = format_rfc2047_if_needed(name).replace('"', "'");
        Some(format!("\"{safe_name}\" <{addr}>"))
    }
}

fn format_proton_mailbox_list(val: &Value) -> Option<String> {
    let arr = val.as_array()?;
    let items: Vec<String> = arr
        .iter()
        .filter_map(format_proton_mailbox_header)
        .collect();
    (!items.is_empty()).then(|| items.join(", "))
}

/// Assembles a clean, standards-compliant RFC 5322 email byte stream from a Proton
/// `GET /mail/v4/messages/{id}` metadata object and its decrypted plaintext body bytes.
#[must_use]
pub fn assemble_proton_rfc5322(msg_obj: &Value, decrypted_body: &[u8]) -> Vec<u8> {
    let mime_type = msg_obj["MIMEType"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("text/plain");
    let date_hdr = msg_obj["Time"]
        .as_i64()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .unwrap_or_else(Utc::now)
        .to_rfc2822();
    let msg_id = msg_obj["ExternalID"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('<') && s.ends_with('>') {
                s.to_owned()
            } else {
                format!("<{s}>")
            }
        })
        .unwrap_or_else(|| {
            let id = msg_obj["ID"].as_str().unwrap_or("unknown");
            format!("<proton-{id}@proton.me>")
        });
    let subject = format_rfc2047_if_needed(msg_obj["Subject"].as_str().unwrap_or_default());

    let mut headers = String::with_capacity(512);
    headers.push_str(&format!("Date: {date_hdr}\r\n"));
    if let Some(from) = format_proton_mailbox_header(&msg_obj["Sender"]) {
        headers.push_str(&format!("From: {from}\r\n"));
    }
    if let Some(to) = format_proton_mailbox_list(&msg_obj["ToList"]) {
        headers.push_str(&format!("To: {to}\r\n"));
    }
    if let Some(cc) = format_proton_mailbox_list(&msg_obj["CCList"]) {
        headers.push_str(&format!("Cc: {cc}\r\n"));
    }
    if let Some(reply_to) = format_proton_mailbox_list(&msg_obj["ReplyTos"]) {
        headers.push_str(&format!("Reply-To: {reply_to}\r\n"));
    }
    headers.push_str(&format!("Subject: {subject}\r\n"));
    headers.push_str(&format!("Message-ID: {msg_id}\r\n"));
    headers.push_str("MIME-Version: 1.0\r\n");

    // If the decrypted body is already a full MIME entity (e.g. PGP/MIME `multipart/mixed`),
    // preserve its MIME headers directly after our envelope headers.
    let body_prefix = String::from_utf8_lossy(&decrypted_body[..decrypted_body.len().min(256)]);
    if mime_type.to_ascii_lowercase().starts_with("multipart/")
        && body_prefix.to_ascii_lowercase().contains("content-type:")
    {
        let mut out = headers.into_bytes();
        out.extend_from_slice(decrypted_body);
        return out;
    }

    // Wrap decrypted HTML / plain text cleanly in UTF-8 Base64 so international characters and
    // long HTML lines survive RFC 5322 parsing verbatim.
    headers.push_str(&format!("Content-Type: {mime_type}; charset=utf-8\r\n"));
    headers.push_str("Content-Transfer-Encoding: base64\r\n\r\n");

    let encoded = STANDARD.encode(decrypted_body);
    let mut out = Vec::with_capacity(headers.len() + encoded.len() + encoded.len() / 38 + 4);
    out.extend_from_slice(headers.as_bytes());
    for chunk in encoded.as_bytes().chunks(76) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use ecclesiamail_crypto::{
        decrypt_binary_message, generate_curve25519_keypair_armored, sign_detached_armored,
    };

    use super::*;

    #[test]
    fn proton_user_key_salt_address_token_unlock_decrypt_and_send_packages_round_trip() {
        let password = b"my-proton-account-password";
        let raw_salt = [0x5Au8; 16];
        let salt_b64 = STANDARD.encode(raw_salt);
        let salted_user_pass =
            derive_proton_salted_key_passphrase(password, &salt_b64).expect("derive SaltForKey");
        assert_eq!(salted_user_pass.len(), 31);
        let salted_pass_str = std::str::from_utf8(salted_user_pass.as_slice()).expect("ascii");

        // 1. Generate User Key protected by SaltForKey passphrase.
        let (user_sec_armor, user_pub_armor) =
            generate_curve25519_keypair_armored("Ada <ada@proton.me>", salted_pass_str)
                .expect("user keygen");
        let user_sec = unlock_secret_key_armored(&user_sec_armor, salted_user_pass.as_slice())
            .expect("unlock user key");
        let user_pub = parse_public_key_armored(&user_pub_armor).expect("parse user pub");

        // 2. Generate Address Key protected by random token passphrase encrypted + signed by User Key.
        let addr_token_pass = "addr-token-secret-passphrase-9876543210";
        let (addr_sec_armor, addr_pub_armor) =
            generate_curve25519_keypair_armored("Ada <ada@proton.me>", addr_token_pass)
                .expect("addr keygen");
        let addr_pub = parse_public_key_armored(&addr_pub_armor).expect("parse addr pub");
        let token_armor = encrypt_armored_message(
            addr_token_pass.as_bytes(),
            std::slice::from_ref(&user_pub),
            None,
        )
        .expect("encrypt address token");
        let token_sig = sign_detached_armored(addr_token_pass.as_bytes(), &user_sec)
            .expect("sign address token");

        // 3. Parse Proton JSON payloads (testing both integer 1 and boolean true).
        let users_json = json!({
            "Code": 1000,
            "User": {
                "ID": "usr-1",
                "Email": "ada@proton.me",
                "Keys": [{
                    "ID": "uk-1",
                    "PrivateKey": user_sec_armor,
                    "Primary": 1,
                    "Active": 1,
                    "Flags": 3
                }]
            }
        })
        .to_string();
        let salts_json = json!({
            "Code": 1000,
            "KeySalts": [{
                "ID": "uk-1",
                "KeySalt": salt_b64
            }]
        })
        .to_string();
        let addrs_json = json!({
            "Code": 1000,
            "Addresses": [{
                "ID": "addr-1",
                "Email": "ada@proton.me",
                "DisplayName": "Ada Lovelace",
                "Order": 1,
                "Status": 1,
                "Keys": [{
                    "ID": "ak-1",
                    "PrivateKey": addr_sec_armor,
                    "Token": token_armor,
                    "Signature": token_sig,
                    "Primary": true,
                    "Active": true,
                    "Flags": 3
                }]
            }]
        })
        .to_string();

        let (_, user_keys) = parse_proton_user_keys_response(&users_json).expect("parse users");
        let key_salts = parse_proton_key_salts_response(&salts_json).expect("parse salts");
        let addresses = parse_proton_addresses_response(&addrs_json).expect("parse addresses");

        // Wrong password fails closed.
        assert!(
            ProtonOpenPgpKeyring::unlock_from_api_payloads(
                b"wrong-password",
                &user_keys,
                &key_salts,
                &addresses
            )
            .is_err()
        );

        let kr = ProtonOpenPgpKeyring::unlock_from_api_payloads(
            password, &user_keys, &key_salts, &addresses,
        )
        .expect("unlock full Proton OpenPGP keyring");
        assert_eq!(kr.addresses().len(), 1);
        assert_eq!(kr.addresses()[0].email, "ada@proton.me");

        // 4. Encrypt & decrypt a real Proton HTML email body + reconstruct RFC 5322.
        let html_body =
            b"<html><body><h1>Real Proton Direct</h1><p>Decrypted locally!</p></body></html>";
        let armored_msg =
            encrypt_armored_message(html_body, &[addr_pub], None).expect("encrypt msg");
        let dec = kr
            .decrypt_message_body(Some("addr-1"), &armored_msg)
            .expect("decrypt Proton body");
        assert_eq!(dec.plaintext, html_body);

        let msg_json = json!({
            "ID": "pm-msg-42",
            "AddressID": "addr-1",
            "ExternalID": "<ext-42@sender.org>",
            "Subject": "Hello from Proton Direct",
            "Time": 1_798_742_400,
            "MIMEType": "text/html",
            "Sender": {"Name": "Grace Hopper", "Address": "grace@sender.org"},
            "ToList": [{"Name": "Ada", "Address": "ada@proton.me"}]
        });
        let rfc5322 = assemble_proton_rfc5322(&msg_json, &dec.plaintext);
        let rfc_str = String::from_utf8(rfc5322).expect("utf8 rfc5322");
        assert!(rfc_str.contains("Subject: Hello from Proton Direct"));
        assert!(rfc_str.contains("Content-Type: text/html; charset=utf-8"));
        assert!(rfc_str.contains("Content-Transfer-Encoding: base64"));

        // 5. Build Proton SendDraft Packages for 1 internal Proton recipient + 1 external recipient.
        let (bob_sec_armor, bob_pub_armor) =
            generate_curve25519_keypair_armored("Bob <bob@proton.me>", "bob-pw").expect("bob key");
        let bob_sec = unlock_secret_key_armored(&bob_sec_armor, b"bob-pw").expect("bob unlock");
        let bob_pub = parse_public_key_armored(&bob_pub_armor).expect("bob pub");

        let packages = kr
            .build_send_packages(
                Some("ada@proton.me"),
                b"Confidential mixed send body",
                "text/plain",
                &[
                    ("bob@proton.me".to_owned(), Some(bob_pub)),
                    ("external@gmail.com".to_owned(), None),
                ],
            )
            .expect("build packages");
        let pkgs = packages.as_array().expect("packages array");
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0]["Type"], 1);
        let bob_pkesk = STANDARD
            .decode(
                pkgs[0]["Addresses"]["bob@proton.me"]["BodyKeyPacket"]
                    .as_str()
                    .expect("BodyKeyPacket str"),
            )
            .expect("decode BodyKeyPacket");
        let internal_data = STANDARD
            .decode(pkgs[0]["Body"].as_str().expect("Body str"))
            .expect("decode Body");
        let mut combined = bob_pkesk;
        combined.extend_from_slice(&internal_data);
        let bob_dec = decrypt_binary_message(&combined, &[bob_sec], &kr.all_public_keys())
            .expect("Bob decrypts internal Proton package");
        assert_eq!(bob_dec.plaintext, b"Confidential mixed send body");
        assert!(bob_dec.was_signed);
        assert!(bob_dec.verified_signer_fingerprint.is_some());

        // External ClearScheme package carries AES-256 BodyKey.
        assert_eq!(pkgs[1]["Type"], 4);
        assert_eq!(pkgs[1]["BodyKey"]["Algorithm"], "aes256");
        assert!(
            !pkgs[1]["BodyKey"]["Key"]
                .as_str()
                .expect("BodyKey Key str")
                .is_empty()
        );
    }
}
