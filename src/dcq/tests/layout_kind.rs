use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, DcqIdentity, DcqKind, SegmentHeader,
    SegmentHeaderInput, SegmentState,
};

fn sample_identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[test]
fn reject_non_dcs_layout_kind() {
    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 1,
        segment_gen: 0,
        segment_state: SegmentState::Prepared,
        created_ns: 1,
        capacity_bytes: 1_048_576,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: sample_identity(),
    })
    .expect("header");
    let mut bytes = header.to_bytes();
    bytes[8..12].copy_from_slice(b"BAD!");
    // Recompute crc so layout check is what fails.
    let crc = dcq::crc32c_of_excluding(
        &bytes,
        (dcq::SEGMENT_HEADER_BYTES - 4)..dcq::SEGMENT_HEADER_BYTES,
    )
    .expect("crc range");
    let tail = dcq::SEGMENT_HEADER_BYTES - 4;
    bytes[tail..tail + 4].copy_from_slice(&crc.to_le_bytes());

    let err = SegmentHeader::from_bytes(&bytes).expect_err("layout kind must fail");
    assert!(err.to_string().contains("layout_kind"));
}
