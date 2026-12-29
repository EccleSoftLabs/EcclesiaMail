//! Integration tests for standalone `.expack` transports and OS-sandboxed IPC:
//! - Hybrid `X3DH + Double Ratchet + ML-KEM-768` out-of-order message roundtrip & tamper immunity
//! - Partner-gated Tuta refusal without authorization + TutaCrypt frame roundtrip once authorized
//! - Tor CDN HTTP 403/429 no-clearnet-IP-leak enforcement
//! - Framed JSON-RPC 2.0 IPC serialization and real Windows Job-Object sandboxed worker calls

use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ecclesiamail_packs::ipc::{
    ERR_CLEARNET_BLOCKED, ERR_PARTNER_AUTH_REQUIRED, IpcError, IpcRequest, IpcResponse,
    IpcTransportKind, read_frame, read_json_frame, write_frame, write_json_frame,
};
use ecclesiamail_packs::transports::arti_image_proxy::{
    ArtiImageProxyWorker, ArtiIpcHandler, ArtiProxyError, CircuitFetchPolicy, FallbackPolicy,
    ImageFetchRequest, TorCircuitResponse, TorCircuitTransport,
};
use ecclesiamail_packs::transports::aster_protocol::{AsterError, AsterIdentity, AsterSession};
use ecclesiamail_packs::transports::tuta_protocol::{
    TutaAdapter, TutaCryptKeypair, TutaError, TutaIpcHandler, TutaPartnerAuthorization,
    TutaTransportConfig, TutaTransportStatus, tuta_derive_passphrase_key,
};
use serde_json::json;

#[test]
fn aster_pqxdh_mlkem768_and_double_ratchet_out_of_order_roundtrip() {
    let alice = AsterIdentity::generate(4).expect("alice identity");
    let mut bob = AsterIdentity::generate(4).expect("bob identity");

    let bob_bundle = bob.prekey_bundle();
    bob_bundle.verify().expect("valid prekey bundle");

    let (mut alice_sess, init_msg) =
        AsterSession::initiate(&alice, &bob_bundle).expect("alice initiate");
    let mut bob_sess = AsterSession::accept(&mut bob, &init_msg).expect("bob accept");

    assert_eq!(alice_sess.associated_data(), bob_sess.associated_data());

    // Replay of the same one-time prekey must be refused.
    assert!(matches!(
        AsterSession::accept(&mut bob, &init_msg),
        Err(AsterError::UnknownPreKey(_))
    ));

    // Alice sends 4 messages on chain 0.
    let m0 = alice_sess.encrypt(b"msg-0: initial greeting").expect("m0");
    let m1 = alice_sess.encrypt(b"msg-1: delayed packet").expect("m1");
    let m2 = alice_sess.encrypt(b"msg-2: out of order").expect("m2");
    let m3 = alice_sess.encrypt(b"msg-3: arrives first").expect("m3");

    // Bob receives m3 first, skipping m0..m2 into bounded skipped_keys storage.
    let d3 = bob_sess.decrypt(&m3).expect("decrypt m3");
    assert_eq!(d3.as_slice(), b"msg-3: arrives first");
    assert_eq!(bob_sess.skipped_key_count(), 3);

    // Forged/tampered packet must fail AEAD without desynchronizing Bob's live session!
    let mut forged = m2.clone();
    forged.ciphertext[0] ^= 0xff;
    assert!(matches!(
        bob_sess.decrypt(&forged),
        Err(AsterError::AeadFailed)
    ));
    assert_eq!(bob_sess.skipped_key_count(), 3);

    // Bob replies (triggers DH ratchet turn) before earlier messages arrive.
    let r0 = bob_sess.encrypt(b"reply-0 from bob").expect("r0");
    let r1 = bob_sess.encrypt(b"reply-1 from bob").expect("r1");

    // Alice receives Bob's reply-1 first, then reply-0 out of order.
    assert_eq!(
        alice_sess.decrypt(&r1).expect("decrypt r1").as_slice(),
        b"reply-1 from bob"
    );
    assert_eq!(
        alice_sess.decrypt(&r0).expect("decrypt r0").as_slice(),
        b"reply-0 from bob"
    );

    // Alice sends on the next DH ratchet chain while Bob still decrypts skipped m0, m2, m1!
    let m4 = alice_sess
        .encrypt(b"msg-4: post-ratchet forward secrecy")
        .expect("m4");
    assert_eq!(
        bob_sess.decrypt(&m4).expect("decrypt m4").as_slice(),
        b"msg-4: post-ratchet forward secrecy"
    );
    assert_eq!(
        bob_sess
            .decrypt(&m1)
            .expect("decrypt skipped m1")
            .as_slice(),
        b"msg-1: delayed packet"
    );
    assert_eq!(
        bob_sess
            .decrypt(&m0)
            .expect("decrypt skipped m0")
            .as_slice(),
        b"msg-0: initial greeting"
    );
    assert_eq!(
        bob_sess
            .decrypt(&m2)
            .expect("decrypt skipped m2")
            .as_slice(),
        b"msg-2: out of order"
    );
    assert_eq!(bob_sess.skipped_key_count(), 0);
}

#[test]
fn tuta_refuses_without_partner_authorization_and_seals_when_authorized() {
    // Default config MUST be disabled with typed PartnerAuthorizationRequired status.
    let default_adapter = TutaAdapter::new(TutaTransportConfig::default());
    assert!(matches!(
        default_adapter.status(),
        TutaTransportStatus::PartnerAuthorizationRequired { .. }
    ));
    assert!(matches!(
        default_adapter.build_entity_request("tutanota/Mail", "1234"),
        Err(TutaError::PartnerAuthorizationRequired { .. })
    ));

    let recipient = TutaCryptKeypair::generate().expect("tutacrypt keypair");
    assert!(matches!(
        default_adapter.seal_entity_payload(&recipient.public_key(), b"secret", b"aad"),
        Err(TutaError::PartnerAuthorizationRequired { .. })
    ));

    // IPC handler returns ERR_PARTNER_AUTH_REQUIRED by default.
    let mut ipc = TutaIpcHandler::new(TutaTransportConfig::default());
    let rpc_err = ipc
        .handle_request(&IpcRequest::new(
            1,
            "tuta.build_entity_request",
            json!({ "entity_type": "tutanota/Mail", "entity_id": "abc" }),
        ))
        .expect_err("unauthorized tuta call must error");
    assert_eq!(rpc_err.code, ERR_PARTNER_AUTH_REQUIRED);

    // Verify Argon2id passphrase derivation + authorized X25519 + ML-KEM-1024 + AES-256 + HMAC roundtrip.
    let derived =
        tuta_derive_passphrase_key(b"correct-horse-battery", b"0123456789abcdef", 1024, 1, 1)
            .expect("argon2id key");
    assert_ne!(derived.as_slice(), &[0u8; 32]);

    let authorized_adapter = TutaAdapter::new(TutaTransportConfig {
        authorization: Some(TutaPartnerAuthorization {
            partner_id: "ecclesoft-partner-test".to_owned(),
            authorization_token: "partner-signed-token".to_owned(),
            entity_api_base: "https://mail.tuta.com".to_owned(),
            accepted_terms_version: "2026-01".to_owned(),
        }),
    });
    assert!(matches!(
        authorized_adapter.status(),
        TutaTransportStatus::Authorized { .. }
    ));
    let req = authorized_adapter
        .build_entity_request("tutanota/Mail", "42")
        .expect("authorized entity request");
    assert_eq!(req.url, "https://mail.tuta.com/rest/tutanota/Mail/42");

    let mut frame = authorized_adapter
        .seal_entity_payload(
            &recipient.public_key(),
            b"Confidential TutaCrypt payload",
            b"entity:42",
        )
        .expect("seal tutacrypt frame");
    let opened = authorized_adapter
        .open_entity_payload(&recipient, &frame, b"entity:42")
        .expect("open tutacrypt frame");
    assert_eq!(opened.as_slice(), b"Confidential TutaCrypt payload");

    // Tampered ciphertext rejected by constant-time HMAC-SHA256.
    frame.ciphertext[0] ^= 0x40;
    assert!(matches!(
        authorized_adapter.open_entity_payload(&recipient, &frame, b"entity:42"),
        Err(TutaError::Crypto(_))
    ));

    // P1-06: Strict REST entity path/ID validation blocks path/query/fragment/encoding injection.
    for (bad_type, bad_id) in [
        ("tutanota/Mail", "42/../../admin"),
        ("tutanota/Mail", "42/subpath"),
        ("tutanota/Mail", "42?admin=1"),
        ("tutanota/Mail", "42#frag"),
        ("tutanota/Mail", "42%2f.."),
        ("tutanota/Mail", "42 extra"),
        ("tutanota/Mail", "42\r\nX-Inject: 1"),
        ("tutanota/Mail", ""),
        ("tutanota/Mail/extra", "42"),
        ("/tutanota/Mail", "42"),
        ("tutanota/Mail/", "42"),
        ("tutanota//Mail", "42"),
        ("tutanota/Mail?x=1", "42"),
        ("tutanota/Mail#frag", "42"),
        ("tutanota/Mail%20", "42"),
        ("..%2fadmin", "42"),
        ("sys/../admin", "42"),
        ("tutanota\\Mail", "42"),
    ] {
        assert!(
            matches!(
                authorized_adapter.build_entity_request(bad_type, bad_id),
                Err(TutaError::InvalidFrame(_))
            ),
            "expected injection ({bad_type:?}, {bad_id:?}) to be rejected"
        );
    }

    // Valid alphanumeric + '-' + '_' single-segment and app/Type forms still succeed.
    let single = authorized_adapter
        .build_entity_request("Mail_V2", "msg-123_abc")
        .expect("valid single-segment entity_type");
    assert_eq!(single.url, "https://mail.tuta.com/rest/Mail_V2/msg-123_abc");
}

struct StubTorTransport {
    status: u16,
    body: Vec<u8>,
    tor_calls: AtomicUsize,
}

impl TorCircuitTransport for StubTorTransport {
    fn fetch_over_tor(
        &self,
        _url: &str,
        _max_bytes: usize,
        _timeout: Duration,
    ) -> Result<TorCircuitResponse, ArtiProxyError> {
        self.tor_calls.fetch_add(1, Ordering::SeqCst);
        Ok(TorCircuitResponse {
            status: self.status,
            content_type: Some("image/png".to_owned()),
            location: None,
            body: self.body.clone(),
            circuit_id: "tor-circuit-test-01".to_owned(),
        })
    }
}

#[test]
fn arti_image_proxy_refuses_cdn_403_and_429_without_clearnet_ip_leak() {
    for blocked_status in [403u16, 429u16] {
        let transport = StubTorTransport {
            status: blocked_status,
            body: b"Access Denied by CDN".to_vec(),
            tor_calls: AtomicUsize::new(0),
        };
        let worker = ArtiImageProxyWorker::new(transport, CircuitFetchPolicy::default());
        assert_eq!(worker.policy().fallback, FallbackPolicy::RefuseOnBlock);

        let err = worker
            .fetch_image(&ImageFetchRequest {
                url: "https://cdn.example.org/banner.png".to_owned(),
                max_bytes: None,
                allow_clearnet_fallback: false,
            })
            .expect_err("CDN block over Tor must refuse");
        assert_eq!(
            err,
            ArtiProxyError::CdnBlockedOverTor {
                status: blocked_status,
                url: "https://cdn.example.org/banner.png".to_owned(),
                clearnet_fallback_allowed: false,
            }
        );

        // IPC surfaces ERR_CLEARNET_BLOCKED with clearnet_fallback_allowed=false.
        let mut handler = ArtiIpcHandler::new(worker);
        let rpc_err = handler
            .handle_request(&IpcRequest::new(
                10,
                "arti.fetch_image",
                json!({ "url": "https://cdn.example.org/banner.png" }),
            ))
            .expect_err("IPC must report clearnet block");
        assert_eq!(rpc_err.code, ERR_CLEARNET_BLOCKED);
        assert_eq!(
            rpc_err
                .data
                .as_ref()
                .and_then(|d| d.get("clearnet_fallback_allowed"))
                .and_then(|v| v.as_bool()),
            Some(false)
        );
    }

    // Requesting clearnet fallback or clearnet HTTP / loopback SSRF is refused immediately.
    let ok_worker = ArtiImageProxyWorker::new(
        StubTorTransport {
            status: 200,
            body: b"\x89PNG\r\n\x1a\nfake-png".to_vec(),
            tor_calls: AtomicUsize::new(0),
        },
        CircuitFetchPolicy::default(),
    );
    assert!(matches!(
        ok_worker.fetch_image(&ImageFetchRequest {
            url: "https://cdn.example.org/ok.png".to_owned(),
            max_bytes: None,
            allow_clearnet_fallback: true,
        }),
        Err(ArtiProxyError::ClearnetDowngradeForbidden { .. })
    ));
    assert!(matches!(
        ok_worker.fetch_image(&ImageFetchRequest {
            url: "http://cdn.example.org/plain.png".to_owned(),
            max_bytes: None,
            allow_clearnet_fallback: false,
        }),
        Err(ArtiProxyError::ClearnetDowngradeForbidden { .. })
    ));
    assert!(matches!(
        ok_worker.fetch_image(&ImageFetchRequest {
            url: "https://127.0.0.1/secret.png".to_owned(),
            max_bytes: None,
            allow_clearnet_fallback: false,
        }),
        Err(ArtiProxyError::InvalidUrl(_))
    ));

    // P0-16: IPv4-mapped IPv6, IPv4-compatible, NAT64 private, 6to4 private, and obfuscated IPs blocked.
    for ssrf_url in [
        "https://[::ffff:127.0.0.1]/secret.png",
        "https://[::ffff:10.0.0.1]/secret.png",
        "https://[::ffff:172.16.0.1]/secret.png",
        "https://[::ffff:192.168.1.1]/secret.png",
        "https://[::ffff:169.254.169.254]/latest/meta-data",
        "https://[::ffff:100.64.0.1]/secret.png",
        "https://[::ffff:7f00:1]/secret.png",
        "https://[::127.0.0.1]/secret.png",
        "https://[::10.0.0.1]/secret.png",
        "https://[64:ff9b::127.0.0.1]/secret.png",
        "https://[64:ff9b::169.254.169.254]/secret.png",
        "https://[64:ff9b:1::1]/secret.png",
        "https://[2002:7f00:0001::1]/secret.png",
        "https://[fe80::1%25eth0]/secret.png",
        "https://2130706433/secret.png",
        "https://0x7f000001/secret.png",
    ] {
        assert!(
            matches!(
                ok_worker.fetch_image(&ImageFetchRequest {
                    url: ssrf_url.to_owned(),
                    max_bytes: None,
                    allow_clearnet_fallback: false,
                }),
                Err(ArtiProxyError::InvalidUrl(_))
            ),
            "expected SSRF URL `{ssrf_url}` to be rejected"
        );
    }

    let ok_resp = ok_worker
        .fetch_image(&ImageFetchRequest {
            url: "https://cdn.example.org/ok.png".to_owned(),
            max_bytes: None,
            allow_clearnet_fallback: false,
        })
        .expect("valid HTTPS Tor fetch");
    assert_eq!(ok_resp.status, 200);
    assert!(!ok_resp.clearnet_touched);
    assert_eq!(
        BASE64.decode(&ok_resp.body_b64).expect("decode body"),
        b"\x89PNG\r\n\x1a\nfake-png"
    );
}

#[test]
fn framed_ipc_serialization_and_local_transport_guards() {
    let mut wire = Vec::new();
    let req = IpcRequest::new(7, "aster.encrypt", json!({ "session_id": "sess-1" }));
    write_json_frame(&mut wire, &req).expect("write frame");

    // Verify 4-byte big-endian length prefix matches JSON payload exactly.
    let declared_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    assert_eq!(declared_len, wire.len() - 4);

    let mut cursor = Cursor::new(wire);
    let decoded: IpcRequest = read_json_frame(&mut cursor, 4096).expect("read frame");
    assert_eq!(decoded, req);

    // Oversize frame rejected before allocating payload buffer.
    let mut big_header = Vec::new();
    big_header.extend_from_slice(&(1024u32).to_be_bytes());
    let mut big_cursor = Cursor::new(big_header);
    assert!(matches!(
        read_frame(&mut big_cursor, 64),
        Err(IpcError::InvalidFrameLength { len: 1024, max: 64 })
    ));

    // Empty payload refused on write.
    let mut out = Vec::new();
    assert!(matches!(
        write_frame(&mut out, &[]),
        Err(IpcError::InvalidFrameLength { len: 0, .. })
    ));

    // Local OS pipe validation accepts Windows local named pipes and rejects localhost TCP.
    assert!(
        IpcTransportKind::WindowsNamedPipe(r"\\.\pipe\ecclesiamail-pack-42".to_owned())
            .validate()
            .is_ok()
    );
    assert!(
        IpcTransportKind::WindowsNamedPipe("tcp://127.0.0.1:18443".to_owned())
            .validate()
            .is_err()
    );
    let resp = IpcResponse::ok(7, json!({ "ok": true }));
    let mut resp_wire = Vec::new();
    write_json_frame(&mut resp_wire, &resp).expect("write response");
    let decoded_resp: IpcResponse =
        read_json_frame(&mut Cursor::new(resp_wire), 4096).expect("read response");
    assert_eq!(decoded_resp, resp);
}

#[cfg(target_os = "windows")]
#[test]
fn end_to_end_sandboxed_aster_and_tuta_pack_workers_over_os_pipes() {
    use std::path::Path;

    use ecclesiamail_packs::ipc::SandboxedPackClient;
    use ecclesiamail_platform::sandbox::SandboxPolicy;

    let scratch = tempfile::tempdir().expect("scratch dir");

    // 1. Spawn real standalone `ecclesiamail-pack-aster` binary inside Windows Job Object sandbox.
    let aster_bin = Path::new(env!("CARGO_BIN_EXE_ecclesiamail-pack-aster"));
    let policy = SandboxPolicy::new(scratch.path())
        .expect("sandbox policy")
        .with_max_active_processes(1);
    let mut aster = SandboxedPackClient::spawn(aster_bin, &[], policy)
        .expect("spawn sandboxed aster pack worker");

    assert!(aster.sandbox_status().in_job);
    assert!(aster.sandbox_status().kill_on_job_close);
    assert!(aster.sandbox_status().restricted_token);
    assert_eq!(aster.sandbox_status().env_var_count, 0);

    let pong = aster.call("system.ping", json!(null)).expect("ping");
    assert_eq!(pong, json!({ "pong": true }));

    let alice_id = aster
        .call(
            "aster.create_identity",
            json!({ "one_time_prekey_count": 2 }),
        )
        .expect("create alice");
    let bob_id = aster
        .call(
            "aster.create_identity",
            json!({ "one_time_prekey_count": 2 }),
        )
        .expect("create bob");

    let init = aster
        .call(
            "aster.initiate_session",
            json!({
                "identity_id": alice_id["identity_id"],
                "peer_bundle": bob_id["bundle"],
            }),
        )
        .expect("initiate");
    let accept = aster
        .call(
            "aster.accept_session",
            json!({
                "identity_id": bob_id["identity_id"],
                "init": init["init"],
            }),
        )
        .expect("accept");

    let enc1 = aster
        .call(
            "aster.encrypt",
            json!({
                "session_id": init["session_id"],
                "plaintext_b64": BASE64.encode(b"first sandboxed message"),
            }),
        )
        .expect("encrypt 1");
    let enc2 = aster
        .call(
            "aster.encrypt",
            json!({
                "session_id": init["session_id"],
                "plaintext_b64": BASE64.encode(b"second sandboxed message"),
            }),
        )
        .expect("encrypt 2");

    // Decrypt out-of-order across real OS pipes!
    let dec2 = aster
        .call(
            "aster.decrypt",
            json!({
                "session_id": accept["session_id"],
                "message": enc2["message"],
            }),
        )
        .expect("decrypt 2");
    let dec1 = aster
        .call(
            "aster.decrypt",
            json!({
                "session_id": accept["session_id"],
                "message": enc1["message"],
            }),
        )
        .expect("decrypt 1");
    assert_eq!(
        BASE64
            .decode(dec2["plaintext_b64"].as_str().expect("b64"))
            .expect("decode 2"),
        b"second sandboxed message"
    );
    assert_eq!(
        BASE64
            .decode(dec1["plaintext_b64"].as_str().expect("b64"))
            .expect("decode 1"),
        b"first sandboxed message"
    );
    let aster_code = aster.shutdown().expect("shutdown aster");
    assert_eq!(aster_code, 0);

    // 2. Spawn real standalone `ecclesiamail-pack-tuta` binary inside sandbox and confirm refusal.
    let tuta_bin = Path::new(env!("CARGO_BIN_EXE_ecclesiamail-pack-tuta"));
    let tuta_policy = SandboxPolicy::new(scratch.path()).expect("tuta policy");
    let mut tuta = SandboxedPackClient::spawn(tuta_bin, &[], tuta_policy)
        .expect("spawn sandboxed tuta pack worker");
    let status = tuta.call("tuta.status", json!(null)).expect("tuta status");
    assert_eq!(status["status"], json!("partner_authorization_required"));

    let err = tuta
        .call(
            "tuta.build_entity_request",
            json!({ "entity_type": "tutanota/Mail", "entity_id": "1" }),
        )
        .expect_err("tuta must refuse without partner auth");
    assert!(matches!(
        err,
        IpcError::Rpc {
            code: ERR_PARTNER_AUTH_REQUIRED,
            ..
        }
    ));
    let tuta_code = tuta.shutdown().expect("shutdown tuta");
    assert_eq!(tuta_code, 0);
}

#[cfg(target_os = "windows")]
#[test]
fn sandboxed_ipc_client_enforces_call_timeout_and_kills_hung_child() {
    use std::path::PathBuf;
    use std::time::Instant;

    use ecclesiamail_packs::ipc::{DEFAULT_IPC_TIMEOUT, SandboxedPackClient};
    use ecclesiamail_platform::sandbox::SandboxPolicy;

    assert!(DEFAULT_IPC_TIMEOUT >= Duration::from_secs(1));

    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot env var on Windows");
    let cmd_exe = PathBuf::from(system_root).join("System32").join("cmd.exe");
    let scratch = tempfile::tempdir().expect("scratch dir");
    let policy = SandboxPolicy::new(scratch.path())
        .expect("sandbox policy")
        .with_max_active_processes(1);

    // `cmd.exe /C "for /L %i in (1,0,2) do @rem"` stays in a silent built-in infinite loop
    // (1 process, zero stdout bytes) simulating a hung or hostile pack helper.
    let mut client =
        SandboxedPackClient::spawn(&cmd_exe, &["/C", "for /L %i in (1,0,2) do @rem"], policy)
            .expect("spawn hung child")
            .with_timeout(Duration::from_millis(250));
    assert_eq!(client.timeout(), Duration::from_millis(250));

    let start = Instant::now();
    let err = client
        .call("system.ping", json!(null))
        .expect_err("hung worker must time out");
    let elapsed = start.elapsed();

    assert!(
        matches!(err, IpcError::Timeout { ref method, .. } if method == "system.ping"),
        "expected IpcError::Timeout, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "IPC timeout took too long: {elapsed:?}"
    );
    assert!(
        !client.is_alive(),
        "hung sandboxed helper must be terminated cleanly after IPC timeout"
    );
}
