use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, DcqIdentity, DcqKind, SegmentHeader,
    SegmentHeaderInput, SegmentState, DATA_START, SEGMENT_HEADER_BYTES,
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
fn header_roundtrip_crc() {
    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 0xabc,
        segment_gen: 3,
        segment_state: SegmentState::Prepared,
        created_ns: 42,
        capacity_bytes: 4 * 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity: sample_identity(),
    })
    .expect("header");

    let bytes = header.to_bytes();
    let parsed = SegmentHeader::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed, header);
}

#[test]
fn header_crc_mismatch_detected() {
    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 1,
        segment_gen: 0,
        segment_state: SegmentState::Prepared,
        created_ns: 1,
        capacity_bytes: 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity: sample_identity(),
    })
    .expect("header");
    let mut bytes = header.to_bytes();
    bytes[100] ^= 0x55;
    let err = SegmentHeader::from_bytes(&bytes).expect_err("crc must fail");
    assert!(err.to_string().contains("crc mismatch"));
}

#[test]
fn header_padding_non_zero_rejected() {
    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 2,
        segment_gen: 0,
        segment_state: SegmentState::Prepared,
        created_ns: 1,
        capacity_bytes: 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity: sample_identity(),
    })
    .expect("header");
    let mut bytes = header.to_bytes();
    bytes[900] = 1;
    // Recompute crc so padding validation trips.
    let crc = dcq::crc32c_of_excluding(&bytes, (SEGMENT_HEADER_BYTES - 4)..SEGMENT_HEADER_BYTES)
        .expect("crc");
    let tail = SEGMENT_HEADER_BYTES - 4;
    bytes[tail..tail + 4].copy_from_slice(&crc.to_le_bytes());

    let err = SegmentHeader::from_bytes(&bytes).expect_err("padding must fail");
    assert!(err.to_string().contains("padding"));
}

#[test]
fn free_and_prepared_require_data_start_committed_end() {
    let identity = sample_identity();
    for state in [SegmentState::Free, SegmentState::Prepared] {
        let err = SegmentHeader::new(SegmentHeaderInput {
            dcq_kind: DcqKind::Candidate,
            file_id: 3,
            segment_gen: 0,
            segment_state: state,
            created_ns: 1,
            capacity_bytes: 1024 * 1024,
            committed_end_bytes: (DATA_START + 8) as u64,
            identity: identity.clone(),
        })
        .expect_err("FREE/PREPARED must use DATA_START committed_end");
        assert!(err.to_string().contains("FREE/PREPARED"));
    }

    SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 4,
        segment_gen: 0,
        segment_state: SegmentState::Active,
        created_ns: 1,
        capacity_bytes: 1024 * 1024,
        committed_end_bytes: (DATA_START + 8) as u64,
        identity,
    })
    .expect("ACTIVE may advance committed_end beyond DATA_START");
}
