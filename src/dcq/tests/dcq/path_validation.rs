use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    scan_partition_segments, validate_header_partition_path, DcqIdentity, DcqKind, PartitionKey,
    SegmentHeader, SegmentHeaderInput, SegmentState, DATA_START,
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
fn mismatch_fails_closed() {
    let identity = sample_identity();
    let header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 0x2a,
        segment_gen: 0,
        segment_state: SegmentState::Prepared,
        created_ns: 1,
        capacity_bytes: 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity: identity.clone(),
    })
    .expect("header");
    let key = PartitionKey::new(identity.clone(), DcqKind::Candidate);
    let mismatched = std::path::PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}/{}/seg.00000000002a",
        "node-2",
        DcqKind::Candidate.as_str(),
        identity.subject,
        identity.payload_lineage_id,
        identity.normalization_profile_id
    ));
    assert!(validate_header_partition_path(&header, &key, &mismatched).is_err());
}

#[test]
fn scan_partition_segments_requires_matching_header_path() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp
        .path()
        .join("node-2")
        .join("candidate")
        .join("md.EXAMPLE.market")
        .join(alias_payload_lineage_id(b"map-v1"))
        .join(alias_normalization_profile_id(b"norm-v1"));
    prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        0x2a,
        0,
        1,
        2 * 1024 * 1024,
        sample_identity(),
    )
    .expect("prepare");

    let err = scan_partition_segments(&partition_dir).expect_err("must fail");
    assert!(err.to_string().contains("header/path mismatch"));
}
