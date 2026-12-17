use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment, CommitMarker,
    DcqIdentity, DcqKind, SegmentHeader, COMMIT_MARKER_SLOT_BYTES, DATA_START,
    SEGMENT_HEADER_BYTES,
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
fn prepare_sequence_enforced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let identity = sample_identity();
    let partition_dir = tmp
        .path()
        .join(identity.node_id.clone())
        .join(DcqKind::Candidate.as_str())
        .join(identity.subject.clone())
        .join(identity.payload_lineage_id.clone())
        .join(identity.normalization_profile_id.clone());

    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        0x2a,
        0,
        42,
        2 * 1024 * 1024,
        identity,
    )
    .expect("prepare");

    let mut f = File::open(&prepared.path).expect("open");
    let mut header_bytes = [0u8; SEGMENT_HEADER_BYTES];
    f.read_exact(&mut header_bytes).expect("header read");
    let parsed = SegmentHeader::from_bytes(&header_bytes).expect("header parse");
    assert_eq!(parsed.committed_end_bytes, DATA_START as u64);

    let mut marker0 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    f.seek(SeekFrom::Start(SEGMENT_HEADER_BYTES as u64))
        .expect("seek marker0");
    f.read_exact(&mut marker0).expect("marker0 read");
    let parsed_marker = CommitMarker::from_bytes(&marker0).expect("marker0 parse");
    assert_eq!(parsed_marker, CommitMarker::empty());

    let mut marker1 = [0u8; COMMIT_MARKER_SLOT_BYTES];
    f.seek(SeekFrom::Start(
        (SEGMENT_HEADER_BYTES + COMMIT_MARKER_SLOT_BYTES) as u64,
    ))
    .expect("seek marker1");
    f.read_exact(&mut marker1).expect("marker1 read");
    assert!(marker1.iter().all(|b| *b == 0));
}
