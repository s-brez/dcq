use dcq::CommitMarker;

#[test]
fn dcs_layout_crc_roundtrip() {
    let marker = CommitMarker::empty();
    let bytes = marker.to_bytes().expect("serialize");
    let parsed = CommitMarker::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, marker);
}

#[test]
fn marker_crc_mismatch_detected() {
    let marker = CommitMarker::empty();
    let mut bytes = marker.to_bytes().expect("serialize");
    bytes[80] ^= 0x1;
    let err = CommitMarker::from_bytes(&bytes).expect_err("crc must fail");
    assert!(err.to_string().contains("crc mismatch"));
}

#[test]
fn slot_alternation_uses_group_id_low_bit() {
    let mut marker = CommitMarker::empty();
    marker.committed_group_id = 4;
    assert_eq!(marker.slot_index(), 0);
    marker.committed_group_id = 5;
    assert_eq!(marker.slot_index(), 1);
}

#[test]
fn checkpoint_snapshot_starts_at_header_len_expected() {
    let mut marker = CommitMarker::empty();
    marker.checkpoint_entry_count = 1;
    marker.checkpoint_snapshot = vec![0xAA; 320];
    let bytes = marker.to_bytes().expect("serialize");
    assert_eq!(u16::from_le_bytes(bytes[6..8].try_into().expect("u16")), 64);
    assert_eq!(bytes[64], 0xAA);
}

#[test]
fn marker_crc_field_zero_before_final_store_expected() {
    let marker = CommitMarker::empty();
    let bytes = marker
        .to_bytes_without_marker_crc()
        .expect("serialize without crc");
    assert_eq!(
        u32::from_le_bytes(bytes[44..48].try_into().expect("u32")),
        0
    );
    let crc = CommitMarker::marker_crc32c(&bytes).expect("marker crc");
    assert_ne!(crc, 0);
}
