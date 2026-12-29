//! Lossless `.mbox` / `.eml` streaming roundtrip and read-only MS-PST NDB B-Tree & cipher tests.

use ecclesiamail_cli::pst_import::{
    PST_BTREE_PAGE_SIZE, PST_CLIENT_MAGIC, PST_MAGIC, PST_MIN_HEADER_LEN, cyclic_decode,
    cyclic_encode, permute_encode,
};
use ecclesiamail_cli::{
    MboxMessage, PstCryptMethod, PstError, PstFormat, export_eml, export_mbox, import_eml,
    import_mbox, inspect_pst_bytes, parse_pst_messages,
};
use tempfile::tempdir;

#[test]
fn mbox_and_eml_roundtrip_preserves_tricky_from_lines_losslessly() {
    let dir = tempdir().expect("temp dir");
    let mbox_path = dir.path().join("archive.mbox");
    let eml_path = dir.path().join("single.eml");

    let msg1_raw = concat!(
        "From: Alice <alice@example.com>\r\n",
        "To: Bob <bob@example.com>\r\n",
        "Subject: Reversible mboxrd test\r\n",
        "\r\n",
        "Hello Bob,\r\n",
        "From time to time a line begins with From .\r\n",
        ">From quoted text must also survive.\r\n",
        ">>From doubly quoted text survives too.\r\n"
    )
    .as_bytes()
    .to_vec();

    let msg2_raw = concat!(
        "From: Carol <carol@example.com>\n",
        "To: Bob <bob@example.com>\n",
        "Subject: UTF-8 Arabic & Euro\n",
        "\n",
        "مرحبا بالعالم €42.50\n"
    )
    .as_bytes()
    .to_vec();

    let originals = vec![
        MboxMessage {
            envelope_sender: "alice@example.com".to_owned(),
            envelope_date: "Wed Dec 23 01:00:00 2026".to_owned(),
            raw_rfc5322: msg1_raw.clone(),
        },
        MboxMessage {
            envelope_sender: "carol@example.com".to_owned(),
            envelope_date: "Wed Dec 23 02:00:00 2026".to_owned(),
            raw_rfc5322: msg2_raw,
        },
    ];

    let exported = export_mbox(&mbox_path, &originals).expect("export mbox");
    assert_eq!(exported, 2);

    let reimported = import_mbox(&mbox_path).expect("import mbox");
    assert_eq!(reimported, originals);

    export_eml(&eml_path, &msg1_raw).expect("export eml");
    assert_eq!(import_eml(&eml_path).expect("import eml"), msg1_raw);
}

#[test]
fn pst_reader_validates_headers_walks_bbt_leaf_and_decodes_permute_and_cyclic() {
    // Reject truncated and bad-magic inputs cleanly without panicking.
    assert!(matches!(
        inspect_pst_bytes(&[0u8; 32]),
        Err(PstError::Truncated(32))
    ));
    let bad = vec![0u8; PST_MIN_HEADER_LEN];
    assert!(matches!(
        inspect_pst_bytes(&bad),
        Err(PstError::InvalidMagic)
    ));

    // Verify NDB_CRYPT_CYCLIC exact roundtrip involution.
    let plain = b"X-PST-Folder: Sent\nFrom: ops@corp.example\nSubject: Cyclic BBT\n\nDecoded via cyclic key.";
    let dw_key = 0x1234_5678u32;
    let cyclic_ct = cyclic_encode(plain, dw_key);
    assert_ne!(cyclic_ct.as_slice(), plain.as_slice());
    assert_eq!(cyclic_decode(&cyclic_ct, dw_key), plain);

    // Construct a Unicode64 MS-PST with a real 512-byte BBT leaf page pointing to a cyclic block.
    let bbt_offset = PST_MIN_HEADER_LEN as u64;
    let block_offset = (PST_MIN_HEADER_LEN + PST_BTREE_PAGE_SIZE) as u64;
    let mut pst = vec![0u8; PST_MIN_HEADER_LEN + PST_BTREE_PAGE_SIZE];
    pst[0..4].copy_from_slice(&PST_MAGIC);
    pst[8..10].copy_from_slice(&PST_CLIENT_MAGIC);
    pst[10..12].copy_from_slice(&23u16.to_le_bytes()); // Unicode 64-bit
    pst[240..248].copy_from_slice(&bbt_offset.to_le_bytes()); // brefBBT.ib
    pst[513] = 0x02; // NDB_CRYPT_CYCLIC

    // Write 1 BBT leaf entry (24 bytes) at `bbt_offset`.
    let page = &mut pst[PST_MIN_HEADER_LEN..PST_MIN_HEADER_LEN + PST_BTREE_PAGE_SIZE];
    page[0..8].copy_from_slice(&u64::from(dw_key).to_le_bytes()); // bid
    page[8..16].copy_from_slice(&block_offset.to_le_bytes()); // ib
    page[16..18].copy_from_slice(&(cyclic_ct.len() as u16).to_le_bytes()); // cb
    page[488] = 1; // cEnt
    page[490] = 24; // cbEnt
    page[491] = 0; // cLevel (leaf)
    page[496] = 0x80; // ptypeBBT

    pst.extend_from_slice(&cyclic_ct);
    let total_size = pst.len() as u64;
    pst[184..192].copy_from_slice(&total_size.to_le_bytes());

    let summary = parse_pst_messages(&pst).expect("valid cyclic BBT PST parses");
    assert_eq!(summary.header.format, PstFormat::Unicode64);
    assert_eq!(summary.header.crypt_method, PstCryptMethod::Cyclic);
    assert_eq!(summary.btree_entries_scanned, 1);
    assert_eq!(summary.messages.len(), 1);
    assert_eq!(summary.messages[0].folder, "Sent");
    assert_eq!(summary.messages[0].subject, "Cyclic BBT");
    assert_eq!(summary.messages[0].body, "Decoded via cyclic key.");

    // Also verify NDB_CRYPT_PERMUTE fallback decoding cleanly.
    let mut perm_pst = vec![0u8; PST_MIN_HEADER_LEN];
    perm_pst[0..4].copy_from_slice(&PST_MAGIC);
    perm_pst[8..10].copy_from_slice(&PST_CLIENT_MAGIC);
    perm_pst[10..12].copy_from_slice(&23u16.to_le_bytes());
    perm_pst[513] = 0x01;
    let sample_msg = b"X-PST-Folder: Archive\nFrom: lead@corp.example\nSubject: Legacy Import\n\nRestored from PST.\0";
    perm_pst.extend_from_slice(&permute_encode(sample_msg));
    let perm_summary = parse_pst_messages(&perm_pst).expect("permutative PST parses");
    assert_eq!(perm_summary.messages.len(), 1);
    assert_eq!(perm_summary.messages[0].subject, "Legacy Import");
}
