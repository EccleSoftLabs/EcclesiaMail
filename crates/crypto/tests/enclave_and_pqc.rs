//! Integration tests for OS enclave sealing, Argon2id/HKDF, ML-KEM-1024 + X25519, Autocrypt/WKD, and S/MIME.

use ecclesiamail_crypto::{
    Argon2Params, AutocryptHeader, AutocryptPreferEncrypt, CertificateTrustState,
    CryptoMessageError, EnclaveError, HybridCiphertext, HybridKemKeypair, HybridKemPublicKey,
    KeyStore, SecretKeyBytes, SmimeAlgorithm, SmimeSignerInfo, VaultRecoveryKey, compute_wkd_hash,
    compute_wkd_uris, decode_cms_pem_or_der, derive_db_key_argon2id, derive_vault_subkeys,
    encode_cms_signed_data_der, format_autocrypt_header, generate_recovery_key, hybrid_open,
    hybrid_seal, inspect_openpgp_key_packets, parse_autocrypt_header, parse_cms_signed_data_der,
    sign_cms_detached_ed25519, sign_cms_detached_p256, sign_detached_ed25519, sign_detached_p256,
    unwrap_master_key_with_recovery, verify_cms_detached_der, verify_detached_envelope,
    wrap_master_key_with_recovery,
};

#[test]
fn enclave_keystore_seals_and_unseals_with_domain_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = KeyStore::open(dir.path()).expect("open keystore");

    let master = SecretKeyBytes::generate();
    assert_eq!(format!("{master:?}"), "SecretKeyBytes([REDACTED])");

    store
        .store_master_key("vault-primary", &master)
        .expect("store key");
    let loaded = store
        .load_master_key("vault-primary")
        .expect("load sealed key");
    assert_eq!(master, loaded);

    // Raw sealed file on disk must not contain the plaintext master key bytes.
    let raw_file = std::fs::read(dir.path().join("vault-primary.sealed")).expect("read sealed");
    assert!(
        !raw_file
            .windows(master.as_bytes().len())
            .any(|w| w == master.as_bytes()),
        "sealed enclave blob leaked plaintext master key"
    );

    // Unsealing a blob under a different key name (different entropy binding) must fail.
    assert!(matches!(
        store.unseal_secret("other-key-name", &raw_file),
        Err(EnclaveError::UnprotectionFailed(_))
    ));

    // Delete scrubs and removes the sealed file.
    store.delete_key("vault-primary").expect("delete key");
    assert!(matches!(
        store.load_master_key("vault-primary"),
        Err(EnclaveError::KeyNotFound(_))
    ));
}

#[test]
fn argon2id_and_hkdf_subkeys_are_deterministic_and_domain_separated() {
    let salt = b"ecclesiamail-salt-0123456789";
    let k1 = derive_db_key_argon2id(
        b"correct horse battery staple",
        salt,
        Argon2Params::LOW_MEMORY,
    )
    .expect("argon2id key 1");
    let k2 = derive_db_key_argon2id(
        b"correct horse battery staple",
        salt,
        Argon2Params::LOW_MEMORY,
    )
    .expect("argon2id key 2");
    let k3 = derive_db_key_argon2id(b"different passphrase", salt, Argon2Params::LOW_MEMORY)
        .expect("argon2id key 3");
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);

    let sub = derive_vault_subkeys(&k1, "vault-uuid-1").expect("vault subkeys");
    assert_ne!(sub.sqlcipher_key, sub.search_index_key);
    assert_ne!(sub.search_index_key, sub.search_manifest_mac_key);
    assert_ne!(sub.search_index_key, sub.blob_store_key);
    assert_ne!(sub.blob_store_key, sub.metadata_key);
}

#[test]
fn hybrid_ml_kem_1024_x25519_seal_open_roundtrip_and_tamper_detection() {
    let recipient = HybridKemKeypair::generate().expect("generate hybrid keypair");
    let other = HybridKemKeypair::generate().expect("generate other keypair");

    // Public key serialization roundtrip
    let pk_bytes = recipient.public_key().to_bytes();
    let parsed_pk = HybridKemPublicKey::from_bytes(&pk_bytes).expect("parse public key");
    assert_eq!(&parsed_pk, recipient.public_key());

    let plaintext = b"Sovereign post-quantum encrypted message payload for EcclesiaMail";
    let aad = b"message-id:<pq-001@ecclesiamail.example>";

    let sealed = hybrid_seal(&parsed_pk, plaintext, aad).expect("hybrid seal");
    let wire = sealed.to_bytes();
    let decoded = HybridCiphertext::from_bytes(&wire).expect("decode ciphertext");

    let opened = hybrid_open(recipient.secret_key(), &decoded, aad).expect("hybrid open");
    assert_eq!(opened.as_slice(), plaintext);

    // Wrong AAD fails authentication.
    assert!(hybrid_open(recipient.secret_key(), &decoded, b"wrong-aad").is_err());

    // Wrong recipient secret key fails authentication.
    assert!(hybrid_open(other.secret_key(), &decoded, aad).is_err());

    // Tampering with ML-KEM ciphertext breaks transcript-bound shared secret.
    let mut tampered = decoded.clone();
    tampered.ml_kem_ct[0] ^= 0x01;
    assert!(hybrid_open(recipient.secret_key(), &tampered, aad).is_err());
}

#[test]
fn wkd_hash_autocrypt_header_and_openpgp_packet_inspection() {
    // Official draft-koch-openpgp-webkey-service test vector: Joe.Doe@Example.ORG
    assert_eq!(
        compute_wkd_hash("Joe.Doe"),
        "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
    );

    let uris = compute_wkd_uris("Joe.Doe@Example.ORG").expect("wkd uris");
    assert_eq!(
        uris.advanced_uri,
        "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
    );
    assert_eq!(
        uris.direct_uri,
        "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
    );

    // Minimal valid RFC 4880 v4 Public-Key packet (tag 6, new format 0xC6) + User ID packet (tag 13, 0xCD)
    let mut pgp_key = Vec::new();
    let pk_body = [
        4u8, // version 4
        0x67, 0x67, 0x67, 0x67, // creation time
        22,   // EdDSA
        0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01, // Ed25519 OID
        0x01, 0x07, 0x40, // sample MPI prefix
    ];
    pgp_key.push(0xc0 | 6);
    pgp_key.push(u8::try_from(pk_body.len()).expect("len fits u8"));
    pgp_key.extend_from_slice(&pk_body);

    let uid = b"Alice <alice@example.org>";
    pgp_key.push(0xc0 | 13);
    pgp_key.push(u8::try_from(uid.len()).expect("uid len fits u8"));
    pgp_key.extend_from_slice(uid);

    let summary = inspect_openpgp_key_packets(&pgp_key).expect("inspect packets");
    assert_eq!(summary.primary_key_version, 4);
    assert_eq!(summary.primary_algorithm_id, 22);
    assert_eq!(summary.fingerprint_hex.len(), 40);
    assert_eq!(summary.packet_tags, vec![6, 13]);
    assert_eq!(summary.user_ids, vec!["Alice <alice@example.org>"]);

    let header = AutocryptHeader {
        addr: "alice@example.org".to_owned(),
        prefer_encrypt: AutocryptPreferEncrypt::Mutual,
        keydata: pgp_key,
    };
    let wire = format_autocrypt_header(&header);
    let parsed = parse_autocrypt_header(&wire).expect("parse autocrypt header");
    assert_eq!(parsed, header);
}

#[test]
fn smime_detached_signatures_verify_ed25519_and_p256_trust_states() {
    let mime_lf = b"Content-Type: text/plain\n\nSigned body line 1\nLine 2\n";
    let mime_crlf = b"Content-Type: text/plain\r\n\r\nSigned body line 1\r\nLine 2\r\n";

    // Ed25519 envelope
    let ed_seed = [0x42u8; 32];
    let env_ed = sign_detached_ed25519(
        mime_lf,
        &ed_seed,
        SmimeSignerInfo {
            subject_cn: "Alice Example".to_owned(),
            subject_emails: vec!["alice@example.org".to_owned()],
            issuer_cn: "Example Root CA".to_owned(),
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_900_000_000,
            signing_time_unix: 1_750_000_000,
        },
    );

    // Canonicalization means LF-signed payload verifies identically against CRLF wire payload.
    let trusted = [env_ed.signer.fingerprint_sha256];
    let ok = verify_detached_envelope(
        mime_crlf,
        &env_ed,
        "alice@example.org",
        &trusted,
        &[],
        1_760_000_000,
    );
    assert!(ok.signature_valid);
    assert_eq!(ok.trust_state, CertificateTrustState::TrustedVerified);

    // Email mismatch check
    let mismatch = verify_detached_envelope(
        mime_crlf,
        &env_ed,
        "mallory@example.org",
        &trusted,
        &[],
        1_760_000_000,
    );
    assert!(mismatch.signature_valid);
    assert_eq!(mismatch.trust_state, CertificateTrustState::EmailMismatch);

    // Revoked check
    let revoked = verify_detached_envelope(
        mime_crlf,
        &env_ed,
        "alice@example.org",
        &trusted,
        &trusted,
        1_760_000_000,
    );
    assert_eq!(revoked.trust_state, CertificateTrustState::Revoked);

    // Expired check
    let expired = verify_detached_envelope(
        mime_crlf,
        &env_ed,
        "alice@example.org",
        &trusted,
        &[],
        2_000_000_000,
    );
    assert_eq!(expired.trust_state, CertificateTrustState::Expired);

    // Tampered payload fails cryptographic signature verification
    let bad = verify_detached_envelope(
        b"Content-Type: text/plain\r\n\r\nTampered body\r\n",
        &env_ed,
        "alice@example.org",
        &trusted,
        &[],
        1_760_000_000,
    );
    assert!(!bad.signature_valid);
    assert_eq!(bad.trust_state, CertificateTrustState::InvalidSignature);

    // ECDSA P-256 / SHA-256 envelope
    let p256_secret = [0x11u8; 32];
    let env_p256 = sign_detached_p256(
        mime_crlf,
        &p256_secret,
        SmimeSignerInfo {
            subject_cn: "Bob Example".to_owned(),
            subject_emails: vec!["bob@example.org".to_owned()],
            issuer_cn: "Bob Self-Signed".to_owned(),
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_900_000_000,
            signing_time_unix: 1_750_000_000,
        },
    )
    .expect("p256 sign");
    let untrusted = verify_detached_envelope(
        mime_lf,
        &env_p256,
        "bob@example.org",
        &[],
        &[],
        1_760_000_000,
    );
    assert!(untrusted.signature_valid);
    assert_eq!(
        untrusted.trust_state,
        CertificateTrustState::UntrustedSelfSigned
    );
}

#[test]
fn vault_recovery_key_argon2id_wrap_unwrap_and_check_digits() {
    let rk = generate_recovery_key();
    assert_eq!(format!("{rk:?}"), "VaultRecoveryKey([REDACTED])");
    assert!(rk.as_str().starts_with("EMRK-"));
    assert!(VaultRecoveryKey::verify_check_digits(rk.as_str()));

    let master = SecretKeyBytes::generate();
    let wrapped =
        wrap_master_key_with_recovery(&master, &rk, Argon2Params::LOW_MEMORY).expect("wrap");

    // Raw recovery bundle must never expose plaintext master key bytes.
    assert!(
        !wrapped
            .windows(master.as_bytes().len())
            .any(|w| w == master.as_bytes())
    );

    // Reparsed recovery key with case/whitespace/confusable normalization unwraps identically.
    let reparsed = VaultRecoveryKey::parse(
        &rk.as_str()
            .to_ascii_lowercase()
            .replace('1', "i")
            .replace('0', "o"),
    )
    .expect("reparse");
    let recovered = unwrap_master_key_with_recovery(&wrapped, &reparsed).expect("unwrap");
    assert_eq!(recovered, master);

    // Wrong recovery key fails authentication.
    let other_rk = generate_recovery_key();
    assert!(matches!(
        unwrap_master_key_with_recovery(&wrapped, &other_rk),
        Err(EnclaveError::UnprotectionFailed(_))
    ));

    // Bit flip in ciphertext fails AEAD authentication.
    let mut tampered = wrapped.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        unwrap_master_key_with_recovery(&tampered, &rk),
        Err(EnclaveError::UnprotectionFailed(_))
    ));
}

#[test]
fn cms_signed_data_der_roundtrip_verification_for_ed25519_and_p256() {
    let mime_lf = b"Content-Type: text/plain\n\nSigned CMS body\nLine 2\n";
    let mime_crlf = b"Content-Type: text/plain\r\n\r\nSigned CMS body\r\nLine 2\r\n";

    let signer_ed = SmimeSignerInfo {
        subject_cn: "Alice CMS".to_owned(),
        subject_emails: vec!["alice@example.org".to_owned()],
        issuer_cn: "Ecclesia Test CA".to_owned(),
        not_before_unix: 1_700_000_000,
        not_after_unix: 1_900_000_000,
        signing_time_unix: 1_750_000_000,
    };
    let ed_der =
        sign_cms_detached_ed25519(mime_lf, &[0x42u8; 32], &signer_ed).expect("ed25519 CMS DER");
    assert_eq!(
        ed_der[0], 0x30,
        "CMS ContentInfo must begin with DER SEQUENCE"
    );

    let parsed_ed = parse_cms_signed_data_der(&ed_der).expect("parse Ed25519 CMS DER");
    assert_eq!(parsed_ed.encap_content_type_oid, "1.2.840.113549.1.7.1");
    assert_eq!(parsed_ed.certificates.len(), 1);
    assert_eq!(parsed_ed.certificates[0].subject_cn, "Alice CMS");
    assert_eq!(
        parsed_ed.certificates[0].subject_emails,
        vec!["alice@example.org"]
    );
    assert_eq!(parsed_ed.certificates[0].algorithm, SmimeAlgorithm::Ed25519);
    assert_eq!(parsed_ed.signer_infos.len(), 1);
    assert!(parsed_ed.signer_infos[0].signed_attrs_set_der.is_some());
    assert_eq!(
        parsed_ed.signer_infos[0].signing_time_unix,
        Some(1_750_000_000)
    );

    let trusted = [parsed_ed.certificates[0].fingerprint_sha256];
    let ok = verify_cms_detached_der(
        mime_crlf,
        &ed_der,
        "alice@example.org",
        &trusted,
        &[],
        1_760_000_000,
    )
    .expect("verify Ed25519 CMS");
    assert!(ok.signature_valid);
    assert_eq!(ok.trust_state, CertificateTrustState::TrustedVerified);

    // Tampered payload fails messageDigest / signature check.
    let tampered = verify_cms_detached_der(
        b"Content-Type: text/plain\r\n\r\nTampered!\r\n",
        &ed_der,
        "alice@example.org",
        &trusted,
        &[],
        1_760_000_000,
    )
    .expect("verify tampered CMS");
    assert!(!tampered.signature_valid);
    assert_eq!(
        tampered.trust_state,
        CertificateTrustState::InvalidSignature
    );

    // ECDSA P-256 / SHA-256 CMS DER with DER-encoded (r, s) signature + PEM armor roundtrip.
    let signer_p256 = SmimeSignerInfo {
        subject_cn: "Bob P256".to_owned(),
        subject_emails: vec!["bob@example.org".to_owned()],
        issuer_cn: "Bob Self CA".to_owned(),
        not_before_unix: 1_700_000_000,
        not_after_unix: 1_900_000_000,
        signing_time_unix: 1_750_000_000,
    };
    let p256_der =
        sign_cms_detached_p256(mime_crlf, &[0x11u8; 32], &signer_p256).expect("p256 CMS DER");

    let pem = format!(
        "-----BEGIN PKCS7-----\r\n{}\r\n-----END PKCS7-----\r\n",
        base64_encode_test(&p256_der)
    );
    let from_pem = decode_cms_pem_or_der(pem.as_bytes()).expect("decode PEM");
    assert_eq!(from_pem, p256_der);

    let p256_ver = verify_cms_detached_der(
        mime_lf,
        &from_pem,
        "bob@example.org",
        &[],
        &[],
        1_760_000_000,
    )
    .expect("verify P256 CMS");
    assert!(p256_ver.signature_valid);
    assert_eq!(
        p256_ver.trust_state,
        CertificateTrustState::UntrustedSelfSigned
    );

    // Legacy SmimeDetachedEnvelope serializes into valid DER CMS SignedData and verifies.
    let env = sign_detached_ed25519(mime_lf, &[0x55u8; 32], signer_ed);
    let converted_der = encode_cms_signed_data_der(&env).expect("convert envelope to CMS DER");
    let converted_res = verify_cms_detached_der(
        mime_crlf,
        &converted_der,
        "alice@example.org",
        &[],
        &[],
        1_760_000_000,
    )
    .expect("verify converted CMS");
    assert!(converted_res.signature_valid);
    assert_eq!(
        converted_res.trust_state,
        CertificateTrustState::UntrustedSelfSigned
    );

    // Truncated / non-DER garbage is rejected cleanly.
    assert!(matches!(
        parse_cms_signed_data_der(&[0x30, 0x80, 0x00, 0x00]),
        Err(CryptoMessageError::InvalidDerEncoding(_))
    ));
}

#[test]
fn vault_recovery_key_parse_rejects_multibyte_utf8_without_panicking() {
    for bad in ["€€", "€€€€", "€€-1234", "日本語"] {
        assert!(
            matches!(
                VaultRecoveryKey::parse(bad),
                Err(EnclaveError::InvalidRecoveryKey(_))
            ),
            "multi-byte input {bad:?} must return InvalidRecoveryKey without panicking"
        );
    }
}

fn base64_encode_test(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
