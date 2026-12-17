use std::path::PathBuf;

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, partition_key_from_partition_dir,
    validate_header_partition_path, DcqIdentity, DcqKind, PartitionKey, SegmentHeader,
    SegmentHeaderInput, SegmentState, DATA_START,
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
fn layout_order_enforced() {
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
    let p = PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}/{}/seg.00000000002a",
        identity.node_id,
        DcqKind::Candidate.as_str(),
        identity.subject,
        identity.payload_lineage_id,
        identity.normalization_profile_id
    ));
    validate_header_partition_path(&header, &key, &p).expect("path matches");
}

#[test]
fn path_mismatch_fails_closed() {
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
    let p = PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}/{}/seg.00000000002a",
        "node-2",
        DcqKind::Candidate.as_str(),
        identity.subject,
        identity.payload_lineage_id,
        identity.normalization_profile_id
    ));
    assert!(validate_header_partition_path(&header, &key, &p).is_err());
}

#[test]
fn partition_path_parse_roundtrip_expected() {
    let identity = sample_identity();
    let dir = PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}/{}",
        identity.node_id,
        DcqKind::Candidate.as_str(),
        identity.subject,
        identity.payload_lineage_id,
        identity.normalization_profile_id
    ));
    let parsed = partition_key_from_partition_dir(&dir).expect("parse partition path");
    assert_eq!(parsed, PartitionKey::new(identity, DcqKind::Candidate));
}

#[test]
fn no_implicit_rules() {
    let identity = sample_identity();
    let missing_norm = PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}",
        identity.node_id,
        DcqKind::Candidate.as_str(),
        identity.subject,
        identity.payload_lineage_id
    ));
    assert!(partition_key_from_partition_dir(&missing_norm).is_err());

    let invalid_kind = PathBuf::from(format!(
        "/tmp/{}/{}/{}/{}/{}",
        identity.node_id,
        "BASE",
        identity.subject,
        identity.payload_lineage_id,
        identity.normalization_profile_id
    ));
    assert!(partition_key_from_partition_dir(&invalid_kind).is_err());
}
