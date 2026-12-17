use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    validate_sealed_segment_footer, DcqIdentity, DcqKind, SegmentFooter, SegmentHeader,
    SegmentHeaderInput, SegmentState,
};

fn identity() -> DcqIdentity {
    DcqIdentity::new(
        "node-1",
        "md.EXAMPLE.market",
        alias_payload_lineage_id(b"map-v1"),
        alias_normalization_profile_id(b"norm-v1"),
    )
    .expect("identity")
}

#[test]
fn sealed_footer_authority() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("p");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        3,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let sealed_header = SegmentHeader::new(SegmentHeaderInput {
        dcq_kind: DcqKind::Candidate,
        file_id: 3,
        segment_gen: 0,
        segment_state: SegmentState::Sealed,
        created_ns: 100,
        capacity_bytes: 2 * 1024 * 1024,
        committed_end_bytes: dcq::DATA_START as u64,
        identity: identity(),
    })
    .expect("sealed header");
    let footer = SegmentFooter {
        segment_id: sealed_header.segment_id,
        record_count: 0,
        data_record_count: 0,
        bytes_committed: sealed_header.committed_end_bytes,
        candidate_seq_max: dcq::DCQ_U64_UNDEF,
    }
    .to_bytes()
    .expect("footer bytes");

    let mut f = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    f.seek(SeekFrom::Start(0)).expect("seek header");
    f.write_all(&sealed_header.to_bytes())
        .expect("write header");
    f.seek(SeekFrom::Start(sealed_header.committed_end_bytes))
        .expect("seek footer");
    f.write_all(&footer).expect("write footer");
    f.sync_all().expect("sync");

    validate_sealed_segment_footer(&prepared.path, &sealed_header).expect("valid footer");
}
