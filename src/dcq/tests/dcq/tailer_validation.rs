use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    seal_homogeneous_block, AppendLimits, AppendRecord, DcqError, DcqIdentity, DcqKind, RecordKind,
    TailerCommitted, BLOCK_HEADER_BYTES, DATA_START,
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
fn tailer_crc_validation_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"abcd".to_vec(),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write");

    let payload_offset = DATA_START as u64 + BLOCK_HEADER_BYTES as u64 + 8;
    file.seek(SeekFrom::Start(payload_offset))
        .expect("seek payload");
    file.write_all(&[0xff]).expect("corrupt payload");
    file.sync_all().expect("sync");

    let mut tailer = TailerCommitted::new(&prepared.path);
    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    let err = tailer
        .next_committed_block(committed_end)
        .expect_err("corrupt committed bytes must fail");
    assert!(matches!(err, DcqError::HardStop(_)));
}

#[test]
fn tailer_committed_read_fault_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prepared = prepare_new_segment(
        tmp.path(),
        DcqKind::Candidate,
        1,
        0,
        1,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");
    let sealed = seal_homogeneous_block(
        1,
        1,
        &[AppendRecord {
            kind: RecordKind::NormalizedDbn,
            payload: b"abcd".to_vec(),
            metadata: Some(Default::default()),
        }],
        AppendLimits {
            max_record_bytes: 1024,
            max_raw_record_bytes: 1024,
            records_bytes_max: 8192,
            block_bytes_total_max: 65536,
            require_single_pass_crc32c: true,
            page_size: 0,
        },
    )
    .expect("block");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    file.seek(SeekFrom::Start(DATA_START as u64)).expect("seek");
    file.write_all(&sealed.bytes).expect("write");
    file.sync_all().expect("sync");

    let committed_end = DATA_START as u64 + sealed.bytes.len() as u64;
    file.set_len(committed_end.saturating_sub(1))
        .expect("truncate committed byte");
    file.sync_all().expect("sync truncate");

    let mut tailer = TailerCommitted::new(&prepared.path);
    let err = tailer
        .next_committed_block(committed_end)
        .expect_err("truncated committed bytes must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
