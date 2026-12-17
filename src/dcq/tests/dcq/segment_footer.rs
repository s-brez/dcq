use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    validate_sealed_segment_footer, DcqIdentity, DcqKind, SegmentFooter, SegmentHeader,
    SegmentHeaderInput, SegmentState, DATA_START, DCQ_U64_UNDEF,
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
fn sealed_requires_footer() {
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
        identity.clone(),
    )
    .expect("prepare");

    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 0x2a,
        segment_gen: 0,
        segment_state: SegmentState::Sealed,
        created_ns: 42,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: DATA_START as u64,
        identity,
    })
    .expect("header");
    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(0)).expect("seek");
    f.write_all(&sealed_header.to_bytes())
        .expect("write header");
    f.sync_all().expect("sync");

    assert!(validate_sealed_segment_footer(&prepared.path, &sealed_header).is_err());

    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: 0,
        data_record_count: 0,
        bytes_committed: DATA_START as u64,
        candidate_seq_max: DCQ_U64_UNDEF,
    }
    .to_bytes()
    .expect("footer");
    f.seek(SeekFrom::Start(sealed_header.committed_end_bytes))
        .expect("seek footer");
    f.write_all(&footer).expect("write footer");
    f.sync_all().expect("sync footer");

    validate_sealed_segment_footer(&prepared.path, &sealed_header).expect("footer validates");
}
