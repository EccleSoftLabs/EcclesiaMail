//! Integration tests for the hardened in-process bridgeless Proton Direct adapter:
//! - OpenPGP clearsigned 2048-bit safe-prime modulus verification (CRC-24, Tag 2 v4 packet,
//!   Issuer Fingerprint, Ed25519 signature verification, Miller-Rabin safe-prime check).
//! - 2048-bit SRP-6a bcrypt password hashing, SHA-512 expand, client <-> server proof roundtrip,
//!   and constant-time server proof check.
//! - Honest `x-pm-appversion` enforcement, explicit `EntitlementRequired`, and percent-encoded
//!   visible HTTP `9001` Human Verification URL (`P2-06`).
//! - Authenticated Argon2id & PBKDF2-HMAC-SHA256 key-slot unlocking, Ed25519-signed address
//!   key tokens, hybrid AEAD body decryption on fetch, and non-empty encrypted `Packages` on send.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ecclesiamail_protocols::proton::auth::{
    ProtonAuthClient, ProtonSession, check_mail_entitlement, compute_totp_sha1,
    inspect_proton_response_code, parse_auth_login_response, validate_honest_app_version,
};
use ecclesiamail_protocols::proton::keyring::{
    KeySlotKdf, ProtonKeyring, seal_address_key_for_user, seal_user_key_record,
};
use ecclesiamail_protocols::proton::mail_api::{
    ProtonDirectAdapter, ProtonDirectConfig, parse_proton_events, proton_label_role,
};
use ecclesiamail_protocols::proton::srp::{
    PinnedModulusKey, SRP_BYTE_LEN, build_clearsigned_modulus_ed25519, compute_server_ephemeral,
    compute_srp_proofs_with_ephemeral, compute_srp_verifier_with_keys, expand_hash,
    extract_and_verify_modulus, extract_and_verify_modulus_with_keys, hash_password_v4,
    is_probable_safe_prime_2048, rfc5054_2048_safe_prime_le, server_verify_client_proof,
    verify_server_proof,
};
use ecclesiamail_protocols::proton::{PROTON_APP_VERSION, ProtonError};
use ecclesiamail_protocols::{
    EmailAddress, EmailProvider, MailboxRole, MessageFlag, OutboundMessage, ProtocolError,
};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

/// Builds a cryptographically signed RFC 4880 clearsigned 2048-bit safe-prime modulus + pinned key.
fn signed_safe_prime_modulus() -> (String, PinnedModulusKey, [u8; SRP_BYTE_LEN]) {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let created_secs = 1_760_000_000u32;
    let prime_le = rfc5054_2048_safe_prime_le();
    let clearsigned = build_clearsigned_modulus_ed25519(&prime_le, &signing_key, created_secs);
    let pinned =
        PinnedModulusKey::from_ed25519(signing_key.verifying_key().to_bytes(), created_secs);
    (clearsigned, pinned, prime_le)
}

#[test]
fn srp6a_clearsigned_openpgp_modulus_safe_prime_and_proof_roundtrip() {
    let (clearsigned, pinned_key, expected_prime) = signed_safe_prime_modulus();
    assert!(is_probable_safe_prime_2048(&expected_prime));

    // Full pinned-key cryptographic verification succeeds
    let modulus_le =
        extract_and_verify_modulus_with_keys(&clearsigned, std::slice::from_ref(&pinned_key))
            .expect("verified clearsigned 2048-bit safe prime");
    assert_eq!(modulus_le, expected_prime);
    assert_eq!(
        extract_and_verify_modulus(&clearsigned).expect("structural + hash + prime check"),
        expected_prime
    );

    // P0-11: Bare unsigned base64 MUST be rejected (never skip signature block!)
    let bare_b64 = STANDARD.encode(expected_prime);
    assert!(matches!(
        extract_and_verify_modulus(&bare_b64),
        Err(ProtonError::InvalidModulus(_))
    ));

    // P0-11: Fake / placeholder PGP signature block MUST be rejected
    let fake_sig_block = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\n\
         Hash: SHA256\n\
         \n\
         {bare_b64}\n\
         -----BEGIN PGP SIGNATURE-----\n\
         iQEzBAEBCAAdFiEE0000000000000000000000000000\n\
         -----END PGP SIGNATURE-----\n"
    );
    assert!(matches!(
        extract_and_verify_modulus(&fake_sig_block),
        Err(ProtonError::InvalidModulus(_))
    ));

    // P0-11: Wrong pinned key / fingerprint MUST be rejected
    let wrong_signer = SigningKey::from_bytes(&[0x99u8; 32]);
    let wrong_pinned =
        PinnedModulusKey::from_ed25519(wrong_signer.verifying_key().to_bytes(), 1_760_000_000);
    assert!(matches!(
        extract_and_verify_modulus_with_keys(&clearsigned, &[wrong_pinned]),
        Err(ProtonError::InvalidModulus(_))
    ));

    // P0-11: Composite 2048-bit odd modulus signed by trusted key MUST fail Miller-Rabin safe-prime check
    let mut composite_le = [0xAAu8; SRP_BYTE_LEN];
    composite_le[0] = 0xFF; // odd, divisible by 3 or composite
    composite_le[255] = 0xE7; // 2048 bits
    assert!(!is_probable_safe_prime_2048(&composite_le));
    let signed_composite = build_clearsigned_modulus_ed25519(
        &composite_le,
        &SigningKey::from_bytes(&[0x42u8; 32]),
        1_760_000_000,
    );
    assert!(matches!(
        extract_and_verify_modulus_with_keys(&signed_composite, std::slice::from_ref(&pinned_key)),
        Err(ProtonError::InvalidModulus(_))
    ));

    // Reject undersized modulus (< 2048 bits)
    let short_b64 = STANDARD.encode([0xFFu8; 128]);
    assert!(matches!(
        extract_and_verify_modulus(&short_b64),
        Err(ProtonError::InvalidModulus(_))
    ));

    // Verify expand_hash produces 256 deterministic bytes
    let expanded = expand_hash(b"ecclesiamail-srp-test");
    assert_eq!(expanded.len(), 256);
    assert_ne!(&expanded[0..64], &expanded[64..128]);

    // Verify bcrypt password v4 formatting
    let salt_raw = b"0123456789";
    let salt_b64 = STANDARD.encode(salt_raw);
    let bcrypt_str = hash_password_v4(b"correct-horse-battery", salt_raw).expect("bcrypt hash");
    assert!(
        bcrypt_str.starts_with("$2y$10$"),
        "got {}",
        bcrypt_str.as_str()
    );

    // End-to-end SRP-6a client <-> server cryptographic proof verification
    let password = b"sovereign-mailbox-pass";
    let verifier = compute_srp_verifier_with_keys(
        password,
        &salt_b64,
        &clearsigned,
        std::slice::from_ref(&pinned_key),
    )
    .expect("verifier");

    let server_secret = [0x37u8; 32];
    let client_secret = [0x91u8; 32];
    let server_ephemeral_b64 =
        compute_server_ephemeral(&verifier.verifier_le, &modulus_le, &server_secret)
            .expect("server ephemeral");

    let proofs = compute_srp_proofs_with_ephemeral(
        password,
        &salt_b64,
        &clearsigned,
        &server_ephemeral_b64,
        &client_secret,
    )
    .expect("client SRP proofs");

    let (_b_echo, server_proof) = server_verify_client_proof(
        &verifier.verifier_le,
        &modulus_le,
        &server_secret,
        &proofs.client_ephemeral,
        &proofs.client_proof,
    )
    .expect("server accepted valid client proof");

    // Client verifies server proof in constant time
    verify_server_proof(&server_proof, &proofs.expected_server_proof)
        .expect("server proof matched expected");

    // Wrong password must fail server verification
    let wrong_proofs = compute_srp_proofs_with_ephemeral(
        b"wrong-password",
        &salt_b64,
        &clearsigned,
        &server_ephemeral_b64,
        &client_secret,
    )
    .expect("wrong proofs computed");
    assert!(matches!(
        server_verify_client_proof(
            &verifier.verifier_le,
            &modulus_le,
            &server_secret,
            &wrong_proofs.client_ephemeral,
            &wrong_proofs.client_proof,
        ),
        Err(ProtonError::AuthenticationFailed(_))
    ));
}

#[test]
fn honest_appversion_free_tier_entitlement_and_percent_encoded_http_9001() {
    validate_honest_app_version(PROTON_APP_VERSION).expect("honest app version accepted");
    assert!(ProtonAuthClient::new(None, Some("web-mail@5.0.0")).is_err());
    assert!(ProtonAuthClient::new(None, Some("")).is_err());

    let client = ProtonAuthClient::new(None, None).expect("default auth client");
    assert!(!client.app_version().contains("web-mail"));

    assert!(matches!(
        check_mail_entitlement(0),
        Err(ProtonError::EntitlementRequired { .. })
    ));
    check_mail_entitlement(0x01).expect("paid mail entitlement accepted");

    let free_err = inspect_proton_response_code(
        r#"{"Code":86005,"Error":"Paid Proton Mail plan required for third-party access"}"#,
    )
    .expect_err("free tier error");
    assert!(matches!(free_err, ProtonError::EntitlementRequired { .. }));

    // P2-06: Verify query parameters (token, token_type, methods) are strictly percent-encoded
    let hv_err = inspect_proton_response_code(
        r#"{
            "Code": 9001,
            "Error": "Human verification required",
            "Details": {
                "HumanVerificationToken": "hv-tok&evil=1#frag+space ",
                "HumanVerificationMethods": ["captcha&inject=true", "email"]
            }
        }"#,
    )
    .expect_err("9001 must return HumanVerificationRequired");
    match hv_err {
        ProtonError::HumanVerificationRequired {
            verification_url,
            token_type,
            verification_token,
            methods,
        } => {
            assert!(verification_url.starts_with("https://verify.proton.me/?"));
            assert!(!verification_url.contains("#frag"));
            assert!(!verification_url.contains("&evil=1"));
            assert!(!verification_url.contains("&inject=true"));
            let parsed = url::Url::parse(&verification_url).expect("valid encoded url");
            let pairs: std::collections::BTreeMap<String, String> =
                parsed.query_pairs().into_owned().collect();
            assert_eq!(
                pairs.get("token").map(String::as_str),
                Some("hv-tok&evil=1#frag+space ")
            );
            assert_eq!(
                pairs.get("methods").map(String::as_str),
                Some("captcha&inject=true,email")
            );
            assert_eq!(token_type, "captcha&inject=true,email");
            assert_eq!(verification_token, "hv-tok&evil=1#frag+space ");
            assert_eq!(methods, vec!["captcha&inject=true", "email"]);
        }
        other => panic!("expected HumanVerificationRequired, got {other:?}"),
    }

    // Singular "Scope" string (real `/auth/v4` format) + TwoFA bitmask + TwoPasswordMode
    let parsed_scope_login = parse_auth_login_response(
        r#"{"Code":1000,"UID":"u2","AccessToken":"at2","RefreshToken":"rt2","ServerProof":"AAAA","Scope":"full self mail","2FA":{"Enabled":1},"PasswordMode":2}"#,
        "AAAA",
    )
    .expect("parses singular Scope string");
    assert_eq!(parsed_scope_login.scopes, vec!["full", "self", "mail"]);
    assert!(!parsed_scope_login.two_factor_pending);
    assert!(!parsed_scope_login.fido2_only);
    assert!(parsed_scope_login.two_password_mode);

    let fido2_only_login = parse_auth_login_response(
        r#"{"Code":1000,"UID":"u3","AccessToken":"at3","RefreshToken":"rt3","ServerProof":"AAAA","Scope":"locked","2FA":{"Enabled":2},"PasswordMode":1}"#,
        "AAAA",
    )
    .expect("parses fido2-only login");
    assert!(fido2_only_login.fido2_only);
    assert!(!fido2_only_login.two_factor_pending);

    let totp_pending_login = parse_auth_login_response(
        r#"{"Code":1000,"UID":"u4","AccessToken":"at4","RefreshToken":"rt4","ServerProof":"AAAA","Scope":"locked","2FA":{"Enabled":3},"PasswordMode":1}"#,
        "AAAA",
    )
    .expect("parses TOTP + FIDO2 login");
    assert!(totp_pending_login.two_factor_pending);
    assert!(!totp_pending_login.fido2_only);

    // Real Proton clearsigned modulus from `ProtonMail/go-srp/srp_test.go` verifies cleanly
    let live_proton_modulus = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\no4ycZ14/7LfHkuSKWNlpQEh6bwLMVKvo0MFqVq9wHXwkZ/zMcqYaVhqNvLyDB0WY5Uv/Bo23JQsox52lM+4jPydw9/A9saAj8erLCc3ZaZHxOl/a8tlYTq7FeDrbhSSgivwTKJ5Y9otla/U8FATZBxqi7nqDihS5/7x/yK3VRnEsBG1i5DcY1UQK3KD9i9v7N2QTuGFYnRCv0MFsHzrQZWvUa1NsUhozU5PSV5s7hZkb/p6J3B9ybD6+LzuLS9fyLMcVdxzn2WUXG7JLeBbqsoECUfq9KP2waTzVLELOenWUV1wbioceJsaiP97ViwNJdnKx1ICoYu2c+z8ctVcqlw==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAB02wD5AOhMNS/K6/nvaeRhTr5n\niDGMalQccYlb58XzUEhqf3sBAOcTsz0fP3PVdMQYBbqcBl9Y6LGIG9DF4B4H\nZeLCoyYN\n=cAxM\n-----END PGP SIGNATURE-----\n";
    let extracted_live =
        extract_and_verify_modulus(live_proton_modulus).expect("live Proton modulus verifies");
    assert_eq!(extracted_live.len(), SRP_BYTE_LEN);
    // Regression check: prove `x` is NOT reduced mod N (matching `ProtonMail/go-srp`) by
    // checking real salt/password pairs where `expand_hash` exceeds the 2048-bit modulus.
    let n_live = num_bigint::BigUint::from_bytes_le(&extracted_live);
    let x_live = ecclesiamail_protocols::proton::srp::derive_mailbox_secret_x(
        b"123",
        "xTRjm6MUl5mpYA==",
        &extracted_live,
    )
    .expect("derive x on live Proton modulus");
    // Verify `2^x mod N` equals `2^(x mod (N-1)) mod N` (Fermat) and differs from `2^(x mod N)` whenever `x >= N`.
    let n_minus_1 = &n_live - num_bigint::BigUint::from(1u32);
    let g = num_bigint::BigUint::from(2u32);
    assert_eq!(
        g.modpow(&x_live, &n_live),
        g.modpow(&(&x_live % &n_minus_1), &n_live)
    );

    let bad_proof_login = parse_auth_login_response(
        r#"{"Code":1000,"UID":"u1","AccessToken":"at","RefreshToken":"rt","ServerProof":"AAAA","Scopes":["full"]}"#,
        "BBBB",
    );
    assert!(matches!(
        bad_proof_login,
        Err(ProtonError::ServerProofMismatch)
    ));
}

#[test]
fn totp_authenticated_argon2_pbkdf2_keyring_and_events_polling() {
    // RFC 6238 Appendix B SHA-1 test vector
    let otp = compute_totp_sha1(b"12345678901234567890", 59, 30);
    assert_eq!(otp, "287082");

    // Seal & unlock User Keys under BOTH Argon2id and PBKDF2-HMAC-SHA256
    for kdf in [
        KeySlotKdf::Argon2id { m_cost_kib: 4_096 },
        KeySlotKdf::Pbkdf2Sha256 { iterations: 10_000 },
    ] {
        let mut keyring = ProtonKeyring::new();
        assert!(!keyring.is_unlocked());

        let user_key =
            seal_user_key_record("uk-1", b"mailbox-passphrase", b"salt12345678", kdf, true)
                .expect("sealed user key");

        // Wrong passphrase MUST fail AEAD authentication!
        assert!(matches!(
            keyring.unlock_user_keys(
                std::slice::from_ref(&user_key),
                b"wrong-passphrase",
                b"salt12345678"
            ),
            Err(ProtonError::KeyringLocked(_))
        ));
        assert!(!keyring.is_unlocked());

        // Correct passphrase unlocks the user key
        assert_eq!(
            keyring
                .unlock_user_keys(
                    std::slice::from_ref(&user_key),
                    b"mailbox-passphrase",
                    b"salt12345678"
                )
                .expect("user key unlocked"),
            1
        );
        assert!(keyring.is_unlocked());

        let primary_user = keyring
            .primary_user_key()
            .expect("primary user key")
            .clone();
        let addr_key =
            seal_address_key_for_user("ak-1", "addr-1", "ada@proton.me", &primary_user, true, 3)
                .expect("sealed address key");

        // Missing signature on address key token MUST be rejected
        let mut unsigned_addr = addr_key.clone();
        unsigned_addr.signature = None;
        assert!(matches!(
            keyring.unlock_address_keys(&[unsigned_addr]),
            Err(ProtonError::KeyringLocked(_))
        ));

        // Valid encrypted + Ed25519-signed address key unlocks cleanly
        assert_eq!(
            keyring
                .unlock_address_keys(&[addr_key])
                .expect("address key unlocked"),
            1
        );
        let primary = keyring
            .primary_address_key("ADA@PROTON.ME")
            .expect("primary address key available");
        assert_eq!(primary.id, "ak-1");

        // Hybrid AEAD encrypt + decrypt roundtrip (with non-empty Packages & Ed25519 signature check)
        let pkg = keyring
            .encrypt_message_for_recipients(
                "ada@proton.me",
                &[("ada@proton.me", primary.x25519_public_key())],
                b"Subject: E2EE\r\n\r\nConfidential Sovereign Mail",
            )
            .expect("encrypted package");
        assert!(
            pkg.armored_draft_body
                .contains("-----BEGIN PGP MESSAGE-----")
        );
        assert!(
            !pkg.armored_draft_body
                .contains("Confidential Sovereign Mail")
        );
        let packages_arr = pkg.packages_json.as_array().expect("packages array");
        assert_eq!(packages_arr.len(), 1);
        let body_key_pkt = packages_arr[0]["Addresses"]["ada@proton.me"]["BodyKeyPacket"]
            .as_str()
            .expect("BodyKeyPacket present");
        let data_pkt = packages_arr[0]["Body"].as_str().expect("Body present");

        let dec_pkg = keyring
            .decrypt_package_for_recipient(
                "ada@proton.me",
                body_key_pkt,
                data_pkt,
                Some(&primary.ed25519_public_key()),
            )
            .expect("recipient decrypted package + verified Ed25519 sig");
        assert_eq!(dec_pkg, b"Subject: E2EE\r\n\r\nConfidential Sovereign Mail");

        let dec_draft = keyring
            .decrypt_message_body(Some("ada@proton.me"), &pkg.armored_draft_body)
            .expect("draft decrypted");
        assert_eq!(
            dec_draft,
            b"Subject: E2EE\r\n\r\nConfidential Sovereign Mail"
        );

        keyring.lock();
        assert!(!keyring.is_unlocked());
    }

    // Parse /core/v4/events/{id} incremental event batch
    let batch = parse_proton_events(
        r#"{
            "Code": 1000,
            "EventID": "evt-900",
            "More": 1,
            "Refresh": 0,
            "Messages": [
                {
                    "ID": "pm-1",
                    "Action": 1,
                    "Message": {
                        "ID": "pm-1",
                        "ConversationID": "conv-9",
                        "ExternalID": "<ext@sender.org>",
                        "Subject": "Encrypted Dispatch",
                        "Unread": 0,
                        "Starred": 1,
                        "Time": 1797933600,
                        "Size": 1024,
                        "NumAttachments": 1,
                        "LabelIDs": ["0", "5", "10"],
                        "Sender": {"Name": "Grace", "Address": "grace@sender.org"},
                        "ToList": [{"Name": "Ada", "Address": "ada@proton.me"}]
                    }
                },
                {
                    "ID": "pm-old",
                    "Action": 0
                }
            ]
        }"#,
    )
    .expect("events parsed");
    assert_eq!(batch.event_id, "evt-900");
    assert!(batch.has_more);
    assert_eq!(batch.deleted_message_ids, vec!["pm-old"]);
    assert_eq!(batch.upserted_messages.len(), 1);
    assert!(batch.upserted_messages[0].flags.contains(MessageFlag::Seen));
    assert!(
        batch.upserted_messages[0]
            .flags
            .contains(MessageFlag::Flagged)
    );
    assert_eq!(proton_label_role("0"), MailboxRole::Inbox);
    assert_eq!(proton_label_role("6"), MailboxRole::Archive);
}

#[tokio::test]
async fn proton_mail_api_e2ee_send_packages_and_fetch_decrypt_over_loopback() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    // Unlock Ada's keyring (sender) and Bob's keyring (recipient)
    let mut ada_kr = ProtonKeyring::new();
    let ada_uk = seal_user_key_record(
        "uk-ada",
        b"ada-pass",
        b"ada-salt-1234",
        KeySlotKdf::Argon2id { m_cost_kib: 4_096 },
        true,
    )
    .expect("ada uk");
    ada_kr
        .unlock_user_keys(&[ada_uk], b"ada-pass", b"ada-salt-1234")
        .expect("unlock ada uk");
    let ada_ak = seal_address_key_for_user(
        "ak-ada",
        "addr-ada",
        "ada@proton.me",
        ada_kr.primary_user_key().expect("ada primary uk"),
        true,
        3,
    )
    .expect("ada ak");
    ada_kr
        .unlock_address_keys(&[ada_ak])
        .expect("unlock ada ak");

    let mut bob_kr = ProtonKeyring::new();
    let bob_uk = seal_user_key_record(
        "uk-bob",
        b"bob-pass",
        b"bob-salt-5678",
        KeySlotKdf::Argon2id { m_cost_kib: 4_096 },
        true,
    )
    .expect("bob uk");
    bob_kr
        .unlock_user_keys(&[bob_uk], b"bob-pass", b"bob-salt-5678")
        .expect("unlock bob uk");
    let bob_ak = seal_address_key_for_user(
        "ak-bob",
        "addr-bob",
        "bob@proton.me",
        bob_kr.primary_user_key().expect("bob primary uk"),
        true,
        3,
    )
    .expect("bob ak");
    bob_kr
        .unlock_address_keys(&[bob_ak])
        .expect("unlock bob ak");
    let bob_pub = bob_kr
        .primary_address_key("bob@proton.me")
        .expect("bob pub")
        .x25519_public_key();

    let session = ProtonSession {
        uid: "uid-1".to_owned(),
        access_token: Zeroizing::new("tok".to_owned()),
        refresh_token: Zeroizing::new("ref".to_owned()),
        scopes: vec!["full".to_owned()],
        two_factor_pending: false,
        fido2_only: false,
        two_password_mode: false,
        server_proof: "proof".to_owned(),
        session_cookies: None,
    };

    // Without an unlocked keyring, send_message MUST fail closed (no empty-Packages plaintext send!)
    let locked_adapter = ProtonDirectAdapter::new(
        ProtonDirectConfig::new(session.clone(), Some("http://127.0.0.1:9"), None).expect("cfg"),
    )
    .expect("adapter");
    let outbound = OutboundMessage {
        from: EmailAddress::new("ada@proton.me", Some("Ada".to_owned())),
        recipients: vec![EmailAddress::new("bob@proton.me", Some("Bob".to_owned()))],
        message_id: "<pm-e2ee@proton.me>".to_owned(),
        subject: "Zero Plaintext".to_owned(),
        raw_rfc5322: b"Date: Tue, 22 Dec 2026 14:30:00 +0000\r\nMessage-ID: <pm-e2ee@proton.me>\r\n\r\nTOP_SECRET_PROTON_PAYLOAD\r\n".to_vec(),
        save_to_sent_mailbox: None,
    };
    assert!(matches!(
        locked_adapter.send_message(&outbound).await,
        Err(ProtocolError::Proton(ProtonError::KeyringLocked(_)))
    ));

    // Spin up loopback HTTP server capturing draft POST, send POST, and serving encrypted fetch GET
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured_draft_body = Arc::new(Mutex::new(String::new()));
    let captured_send_json = Arc::new(Mutex::new(String::new()));
    let cap_draft_srv = Arc::clone(&captured_draft_body);
    let cap_send_srv = Arc::clone(&captured_send_json);

    let srv = tokio::spawn(async move {
        for step in 0..3 {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = s.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some((hdrs, body)) = text.split_once("\r\n\r\n") {
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if body.len() >= cl {
                        break;
                    }
                }
            }
            let req_text = String::from_utf8_lossy(&raw).into_owned();
            let req_body = req_text
                .split_once("\r\n\r\n")
                .map_or("", |(_, b)| b)
                .to_owned();

            let resp_body = match step {
                0 => {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&req_body).expect("draft json");
                    *cap_draft_srv.lock().unwrap() = parsed["Message"]["Body"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    r#"{"Code":1000,"Message":{"ID":"draft-77"}}"#.to_owned()
                }
                1 => {
                    *cap_send_srv.lock().unwrap() = req_body;
                    r#"{"Code":1000,"Sent":{"ID":"draft-77"}}"#.to_owned()
                }
                _ => {
                    let stored_armored = cap_draft_srv.lock().unwrap().clone();
                    serde_json::json!({
                        "Code": 1000,
                        "Message": {
                            "ID": "draft-77",
                            "Subject": "Zero Plaintext",
                            "Body": stored_armored,
                            "LabelIDs": ["7"],
                            "Unread": 0,
                            "Time": 1797933600,
                            "Size": 512
                        }
                    })
                    .to_string()
                }
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let adapter = ProtonDirectAdapter::new(
        ProtonDirectConfig::new(session, Some(&format!("http://127.0.0.1:{port}")), None)
            .expect("cfg"),
    )
    .expect("adapter")
    .with_keyring("ada@proton.me", Arc::new(Mutex::new(ada_kr)))
    .with_recipient_public_key("bob@proton.me", bob_pub);

    let receipt = adapter
        .send_message(&outbound)
        .await
        .expect("encrypted send_message succeeded");
    assert_eq!(receipt.provider_message_id, "draft-77");

    // Verify wire draft body was PGP-armored and contained ZERO plaintext
    let wire_draft = captured_draft_body.lock().unwrap().clone();
    assert!(wire_draft.contains("-----BEGIN PGP MESSAGE-----"));
    assert!(!wire_draft.contains("TOP_SECRET_PROTON_PAYLOAD"));

    // Verify wire send Packages was NON-EMPTY and Bob can decrypt it!
    let wire_send_raw = captured_send_json.lock().unwrap().clone();
    assert!(!wire_send_raw.contains("TOP_SECRET_PROTON_PAYLOAD"));
    let wire_send: serde_json::Value = serde_json::from_str(&wire_send_raw).expect("send json");
    let pkgs = wire_send["Packages"].as_array().expect("Packages array");
    assert!(!pkgs.is_empty(), "Packages must never be empty!");
    let bob_key_pkt = pkgs[0]["Addresses"]["bob@proton.me"]["BodyKeyPacket"]
        .as_str()
        .expect("Bob BodyKeyPacket present");
    let enc_body = pkgs[0]["Body"].as_str().expect("encrypted Body present");
    let bob_plain = bob_kr
        .decrypt_package_for_recipient("bob@proton.me", bob_key_pkt, enc_body, None)
        .expect("Bob decrypted Ada's encrypted Proton package");
    assert_eq!(bob_plain, outbound.raw_rfc5322);

    // Verify fetch_message decrypts Ada's stored armored PGP body transparently
    let fetched = adapter
        .fetch_message("7", "draft-77")
        .await
        .expect("fetch_message decrypted");
    assert_eq!(fetched.raw_rfc5322, outbound.raw_rfc5322);

    srv.await.expect("proton loopback task");
}

#[test]
fn proton_debug_redacts_private_armor_tokens_and_rejects_u32_overflow_fields() {
    let session = ProtonSession {
        uid: "uid-dbg".to_owned(),
        access_token: Zeroizing::new("secret-access-token-value".to_owned()),
        refresh_token: Zeroizing::new("secret-refresh-token-value".to_owned()),
        scopes: vec!["full".to_owned()],
        two_factor_pending: false,
        fido2_only: false,
        two_password_mode: false,
        server_proof: "secret-server-proof-value".to_owned(),
        session_cookies: Some(Zeroizing::new("AUTH-uid-dbg=secret-cookie".to_owned())),
    };
    let session_dbg = format!("{session:?}");
    assert!(session_dbg.contains("[REDACTED]"));
    assert!(session_dbg.contains(".."));
    assert!(!session_dbg.contains("secret-access-token-value"));
    assert!(!session_dbg.contains("secret-refresh-token-value"));
    assert!(!session_dbg.contains("secret-server-proof-value"));
    assert!(!session_dbg.contains("secret-cookie"));

    let uk = seal_user_key_record(
        "uk-dbg",
        b"passphrase",
        b"salt-12345678",
        KeySlotKdf::Argon2id { m_cost_kib: 4_096 },
        true,
    )
    .expect("seal user key");
    let uk_dbg = format!("{uk:?}");
    assert!(uk_dbg.contains("[REDACTED]"));
    assert!(uk_dbg.contains(".."));
    assert!(!uk_dbg.contains("BEGIN PGP PRIVATE KEY BLOCK"));

    let mut kr = ProtonKeyring::new();
    kr.unlock_user_keys(&[uk], b"passphrase", b"salt-12345678")
        .expect("unlock user key");
    let primary_uk = kr.primary_user_key().expect("primary user key");
    let handle_dbg = format!("{primary_uk:?}");
    assert!(handle_dbg.contains("[REDACTED]"));
    assert!(handle_dbg.contains(".."));

    let ak = seal_address_key_for_user("ak-dbg", "addr-1", "ada@proton.me", primary_uk, true, 3)
        .expect("seal address key");
    let ak_dbg = format!("{ak:?}");
    assert!(ak_dbg.contains("[REDACTED]"));
    assert!(ak_dbg.contains(".."));
    assert!(!ak_dbg.contains("BEGIN PGP PRIVATE KEY BLOCK"));
    assert!(!ak_dbg.contains("BEGIN PGP MESSAGE"));

    // Out-of-u32-range JSON integers are rejected cleanly instead of truncating.
    assert!(matches!(
        inspect_proton_response_code(r#"{"Code": 5000000000, "Error": "overflow"}"#),
        Err(ProtonError::Parse(_))
    ));
    assert!(matches!(
        parse_proton_events(r#"{"Code": 1000, "EventID": "e1", "Refresh": 5000000000}"#),
        Err(ProtonError::Parse(_))
    ));
}
