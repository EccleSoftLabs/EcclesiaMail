//! Trust-anchor and archive-integrity verification tests for `ecclesiamail-packs`.
//!
//! Covers:
//! - Default compiled key (`PACKS_VERIFYING_KEY == None`) cleanly refuses verify/install.
//! - RFC 8032 section 7.1 test public key is unconditionally rejected even when passed explicitly.
//! - Tampered signature, non-canonical JSON, digest mismatch, ABI/semver mismatch, zip-slip,
//!   absolute paths, Windows drive prefixes, and uncompressed size bombs are rejected.
//! - Ephemeral test keypair roundtrip succeeds and installs atomically.

use std::io::{Cursor, Write};

use ecclesiamail_packs::verify::{
    CURRENT_PACK_ABI_VERSION, PACKS_VERIFYING_KEY, PackError, PackManifest, PackVerifier, SemVer,
    build_signed_expack,
};
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use rand::rngs::OsRng;

fn ephemeral_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in entries {
        writer.start_file(*name, opts).expect("start zip entry");
        writer.write_all(data).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn sample_manifest(id: &str) -> PackManifest {
    PackManifest {
        abi_version: CURRENT_PACK_ABI_VERSION,
        entrypoint: Some("bin/helper.txt".to_owned()),
        id: id.to_owned(),
        license: "AGPL-3.0-only".to_owned(),
        max_host_version: Some("1.0.0".to_owned()),
        min_host_version: "0.1.0".to_owned(),
        payload_sha256: "0".repeat(64),
        payload_size: 0,
        title: "Sample Transport Pack".to_owned(),
        version: "0.1.0".to_owned(),
    }
}

#[test]
fn compiled_none_key_refuses_installs_cleanly() {
    assert!(
        PACKS_VERIFYING_KEY.is_none(),
        "default compiled trust anchor must remain None until release signing"
    );

    let key = ephemeral_signing_key();
    let zip = make_zip(&[("bin/helper.txt", b"payload")]);
    let mut manifest = sample_manifest("aster-transport");
    let expack = build_signed_expack(&mut manifest, &zip, &key).expect("sign expack");

    let verifier = PackVerifier::with_compiled_key();
    assert!(matches!(
        verifier.verify_expack(&expack),
        Err(PackError::SigningKeyUnavailable)
    ));

    let root = tempfile::tempdir().expect("tempdir");
    assert!(matches!(
        verifier.install_expack(&expack, root.path()),
        Err(PackError::SigningKeyUnavailable)
    ));
    assert!(!root.path().join("aster-transport").exists());
}

#[test]
fn rfc8032_test_public_key_is_unconditionally_rejected() {
    // RFC 8032 section 7.1 TEST 1 secret key -> public key d75a9801...
    let rfc8032_seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .expect("hex")
            .try_into()
            .expect("32 bytes");
    let rfc8032_signing = SigningKey::from_bytes(&rfc8032_seed);
    let rfc8032_verifying_bytes = rfc8032_signing.verifying_key().to_bytes();
    assert_eq!(
        hex::encode(rfc8032_verifying_bytes),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );

    let zip = make_zip(&[("bin/helper.txt", b"signed-with-forbidden-key")]);
    let mut manifest = sample_manifest("forbidden-key-pack");
    let expack = build_signed_expack(&mut manifest, &zip, &rfc8032_signing).expect("sign");

    // Even when explicitly passed to low-level PackVerifier::new, the RFC 8032 test key is refused.
    let verifier = PackVerifier::new(Some(rfc8032_verifying_bytes));
    assert!(matches!(
        verifier.verify_expack(&expack),
        Err(PackError::ForbiddenTestKey)
    ));

    // All-zero seed keypair is also unconditionally rejected.
    let zero_seed_signing = SigningKey::from_bytes(&[0u8; 32]);
    let zero_seed_expack =
        build_signed_expack(&mut manifest, &zip, &zero_seed_signing).expect("sign");
    let zero_seed_verifier = PackVerifier::new(Some(zero_seed_signing.verifying_key().to_bytes()));
    assert!(matches!(
        zero_seed_verifier.verify_expack(&zero_seed_expack),
        Err(PackError::ForbiddenTestKey)
    ));

    // All-zero public key is also rejected.
    let zero_verifier = PackVerifier::new(Some([0u8; 32]));
    assert!(matches!(
        zero_verifier.verify_expack(&expack),
        Err(PackError::InvalidVerifyingKey)
    ));
}

#[test]
fn rejects_tampered_signature_digest_noncanonical_manifest_and_incompatible_abi() {
    let key = ephemeral_signing_key();
    let vk = key.verifying_key().to_bytes();
    let verifier = PackVerifier::new(Some(vk)).with_host_version(SemVer::new(0, 1, 0));

    let zip = make_zip(&[("bin/helper.txt", b"authentic-bytes")]);
    let mut manifest = sample_manifest("aster-transport");
    let expack = build_signed_expack(&mut manifest, &zip, &key).expect("sign");

    // 1. Tampered signature byte.
    let mut bad_sig = expack.clone();
    bad_sig[10] ^= 0x80;
    assert!(matches!(
        verifier.verify_expack(&bad_sig),
        Err(PackError::InvalidSignature)
    ));

    // 2. Tampered ZIP payload byte (same length -> triggers SHA-256 digest mismatch).
    let mut bad_digest = expack.clone();
    let last = bad_digest.len() - 1;
    bad_digest[last] ^= 0x01;
    assert!(matches!(
        verifier.verify_expack(&bad_digest),
        Err(PackError::DigestMismatch)
    ));

    // 3. Extra trailing payload byte (triggers size mismatch).
    let mut bad_size = expack.clone();
    bad_size.push(0x00);
    assert!(matches!(
        verifier.verify_expack(&bad_size),
        Err(PackError::SizeMismatch { .. })
    ));

    // 4. Non-canonical JSON (pretty-printed whitespace signed validly) is rejected.
    let pretty_manifest = serde_json::to_vec_pretty(&manifest).expect("pretty json");
    let sig = key.sign(&pretty_manifest).to_bytes();
    let mut non_canonical = Vec::new();
    non_canonical.extend_from_slice(b"EXPK");
    non_canonical.extend_from_slice(&1u16.to_le_bytes());
    non_canonical.extend_from_slice(&sig);
    non_canonical.extend_from_slice(&(pretty_manifest.len() as u32).to_le_bytes());
    non_canonical.extend_from_slice(&pretty_manifest);
    non_canonical.extend_from_slice(&zip);
    assert!(matches!(
        verifier.verify_expack(&non_canonical),
        Err(PackError::NonCanonicalManifest)
    ));

    // 5. Incompatible ABI version.
    let mut bad_abi_manifest = sample_manifest("abi-mismatch");
    bad_abi_manifest.abi_version = CURRENT_PACK_ABI_VERSION + 99;
    let bad_abi_pack = build_signed_expack(&mut bad_abi_manifest, &zip, &key).expect("sign");
    assert!(matches!(
        verifier.verify_expack(&bad_abi_pack),
        Err(PackError::IncompatibleAbi { .. })
    ));

    // 6. Incompatible host version.
    let mut future_manifest = sample_manifest("future-pack");
    future_manifest.min_host_version = "2.0.0".to_owned();
    future_manifest.max_host_version = None;
    let future_pack = build_signed_expack(&mut future_manifest, &zip, &key).expect("sign");
    assert!(matches!(
        verifier.verify_expack(&future_pack),
        Err(PackError::IncompatibleHostVersion { .. })
    ));
}

#[test]
fn rejects_zip_slip_traversal_absolute_paths_drive_prefixes_and_size_bombs() {
    let key = ephemeral_signing_key();
    let vk = key.verifying_key().to_bytes();
    let verifier = PackVerifier::new(Some(vk));
    let root = tempfile::tempdir().expect("tempdir");

    for evil_name in [
        "../outside.txt",
        "nested/../../outside.txt",
        "/etc/passwd",
        "C:/Windows/evil.dll",
        "C:relative_drive.txt",
    ] {
        let evil_zip = make_zip(&[("bin/helper.txt", b"ok"), (evil_name, b"evil")]);
        let mut manifest = sample_manifest("evil-pack");
        let expack = build_signed_expack(&mut manifest, &evil_zip, &key).expect("sign");

        assert!(
            matches!(
                verifier.install_expack(&expack, root.path()),
                Err(PackError::UnsafeArchivePath(_))
            ),
            "expected unsafe archive path `{evil_name}` to be rejected"
        );
        assert!(!root.path().join("outside.txt").exists());
        assert!(!root.path().join("evil-pack").exists());
    }

    // Uncompressed size limit enforcement against zip bombs.
    let large_payload = vec![b'A'; 64 * 1024];
    let bomb_zip = make_zip(&[("bin/helper.txt", &large_payload)]);
    let mut manifest = sample_manifest("oversize-pack");
    let expack = build_signed_expack(&mut manifest, &bomb_zip, &key).expect("sign");
    let strict_verifier = PackVerifier::new(Some(vk)).with_max_uncompressed_bytes(1024);
    assert!(matches!(
        strict_verifier.install_expack(&expack, root.path()),
        Err(PackError::UncompressedSizeLimitExceeded { limit: 1024 })
    ));
    assert!(!root.path().join("oversize-pack").exists());
}

#[test]
fn valid_ephemeral_keypair_roundtrip_verifies_and_installs_atomically() {
    let key = ephemeral_signing_key();
    let vk = key.verifying_key().to_bytes();
    let verifier = PackVerifier::new(Some(vk)).with_host_version(SemVer::new(0, 1, 0));

    let zip = make_zip(&[
        ("bin/helper.txt", b"verified-helper-payload"),
        ("assets/readme.txt", b"hello signed pack"),
    ]);
    let mut manifest = sample_manifest("aster-transport");
    let expack = build_signed_expack(&mut manifest, &zip, &key).expect("sign");

    let verified = verifier.verify_expack(&expack).expect("verify");
    assert_eq!(verified.manifest.id, "aster-transport");
    assert_eq!(verified.manifest.payload_size, zip.len() as u64);

    let root = tempfile::tempdir().expect("tempdir");
    let installed = verifier
        .install_expack(&expack, root.path())
        .expect("atomic install");
    assert_eq!(installed.install_dir, root.path().join("aster-transport"));
    assert_eq!(
        std::fs::read(installed.install_dir.join("bin/helper.txt")).expect("read helper"),
        b"verified-helper-payload"
    );
    assert!(installed.install_dir.join("manifest.json").is_file());
}

#[test]
fn semver_ord_and_partial_ord_match_semver_2_0_0_prerelease_precedence() {
    use std::collections::BTreeSet;
    use std::str::FromStr;

    let alpha = SemVer::from_str("1.0.0-alpha").expect("parse 1.0.0-alpha");
    let beta = SemVer::from_str("1.0.0-beta").expect("parse 1.0.0-beta");
    let release = SemVer::new(1, 0, 0);
    let next_patch = SemVer::new(1, 0, 1);

    assert!(release > alpha, "1.0.0 must sort higher than 1.0.0-alpha");
    assert!(alpha < release, "1.0.0-alpha must sort lower than 1.0.0");
    assert!(alpha < beta);
    assert!(beta < release);
    assert!(release < next_patch);
    assert_eq!(release.cmp(&alpha), release.cmp_semver(&alpha));

    let ordered: Vec<SemVer> = [
        next_patch.clone(),
        release.clone(),
        beta.clone(),
        alpha.clone(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    assert_eq!(ordered, vec![alpha, beta, release, next_patch]);
}
