use dcq::{
    append_manifest_entry, crc32c_of, read_manifest_entries, validate_partition_metadata_namespace,
    ManifestEntry,
};

#[test]
fn manifest_v1_schema() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("segments.manifest");
    let entry = ManifestEntry {
        file_id: 7,
        segment_gen: 2,
        segment_id: (7 << 16) | 2,
        created_ns: 123_456,
        closed_end_bytes: 8_192,
    };
    append_manifest_entry(&path, entry).expect("append entry");

    let bytes = std::fs::read(&path).expect("read manifest bytes");
    assert!(
        bytes.len() >= 64 + 40 + 4,
        "manifest must contain header + one entry"
    );
    assert_eq!(&bytes[0..4], b"DMF1");
    assert_eq!(u16::from_le_bytes(bytes[4..6].try_into().expect("u16")), 1);
    assert_eq!(u16::from_le_bytes(bytes[6..8].try_into().expect("u16")), 64);
    assert_eq!(
        u32::from_le_bytes(bytes[8..12].try_into().expect("u32")),
        40
    );
    assert!(
        bytes[12..64].iter().all(|byte| *byte == 0),
        "manifest reserved header bytes must be zeroed"
    );

    let payload = &bytes[64..104];
    let crc = u32::from_le_bytes(bytes[104..108].try_into().expect("u32"));
    assert_eq!(crc32c_of(payload), crc);
    assert_eq!(
        u64::from_le_bytes(payload[0..8].try_into().expect("u64")),
        7
    );
    assert_eq!(
        u64::from_le_bytes(payload[8..16].try_into().expect("u64")),
        2
    );
    assert_eq!(
        u64::from_le_bytes(payload[16..24].try_into().expect("u64")),
        (7 << 16) | 2
    );
    assert_eq!(
        u64::from_le_bytes(payload[24..32].try_into().expect("u64")),
        123_456
    );
    assert_eq!(
        u64::from_le_bytes(payload[32..40].try_into().expect("u64")),
        8_192
    );

    let read_back = read_manifest_entries(&path).expect("read entries");
    assert_eq!(read_back, vec![entry]);
}

#[test]
fn manifest_only_no_aux() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("partition");
    std::fs::create_dir_all(&partition_dir).expect("mkdir");
    std::fs::write(partition_dir.join("seg.000000000001"), b"").expect("segment");
    std::fs::write(partition_dir.join("segments.manifest"), b"").expect("manifest");
    std::fs::write(partition_dir.join("ledger.log"), b"").expect("ledger");
    std::fs::write(partition_dir.join("replay_candidate_index.v1.log"), b"").expect("index");
    std::fs::write(partition_dir.join(".writer.lock"), b"").expect("lock");
    std::fs::create_dir_all(partition_dir.join("cert")).expect("cert dir");
    validate_partition_metadata_namespace(&partition_dir, true, true, true, true)
        .expect("allowlisted namespace");

    std::fs::write(partition_dir.join("unexpected.meta"), b"oops").expect("extra");
    assert!(validate_partition_metadata_namespace(&partition_dir, true, true, true, true).is_err());
}
