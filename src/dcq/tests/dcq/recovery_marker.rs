use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};

use dcq::{
    alias_normalization_profile_id, alias_payload_lineage_id, prepare_new_segment,
    recover_segment_with_config, DcqIdentity, DcqKind, RecoveryScanConfig, RecoveryScanIoBackend,
    COMMIT_MARKER_SLOT_BYTES, DATA_START, SEGMENT_HEADER_BYTES,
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
fn invalid_marker_fallback_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let partition_dir = tmp.path().join("p");
    let prepared = prepare_new_segment(
        &partition_dir,
        DcqKind::Candidate,
        1,
        0,
        100,
        2 * 1024 * 1024,
        identity(),
    )
    .expect("prepare");

    let mut file = OpenOptions::new()
        .write(true)
        .open(&prepared.path)
        .expect("open");
    let slot0 = SEGMENT_HEADER_BYTES as u64;
    let slot1 = SEGMENT_HEADER_BYTES as u64 + COMMIT_MARKER_SLOT_BYTES as u64;
    file.seek(SeekFrom::Start(slot0)).expect("seek slot0");
    file.write_all(&[0xFF; COMMIT_MARKER_SLOT_BYTES])
        .expect("corrupt slot0");
    file.seek(SeekFrom::Start(slot1)).expect("seek slot1");
    file.write_all(&[0xEE; COMMIT_MARKER_SLOT_BYTES])
        .expect("corrupt slot1");
    file.sync_all().expect("sync");

    let recovered = recover_segment_with_config(
        &prepared.path,
        RecoveryScanConfig {
            replay_index_checkpoint_required: false,
            scan_io_backend: RecoveryScanIoBackend::MmapPrefault,
            ..RecoveryScanConfig::default()
        },
    )
    .expect("recover");
    assert_eq!(recovered.committed_group_id, 0);
    assert_eq!(recovered.durable_committed_end_bytes, DATA_START as u64);
    assert_eq!(recovered.committed_end_bytes, DATA_START as u64);
}
