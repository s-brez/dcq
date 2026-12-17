use super::*;

#[test]
fn apply_barrier_missing_segment_hard_stop_expected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("missing-segment");
    let marker = CommitMarker {
        committed_group_id: 1,
        committed_end_bytes: dcq::DATA_START as u64,
        committed_candidate_seq: 0,
        committed_replay_seq_next: 0,
        last_unit_crc32c: 0,
        checkpoint_entry_bytes: 320,
        checkpoint_entry_count: 0,
        checkpoint_snapshot: Vec::new(),
    };
    let progress = CommitProgress::new(0, dcq::DATA_START as u64);
    let err = apply_barrier(
        &missing,
        &BarrierOperation {
            marker,
            backend: BarrierBackend::Syscall,
        },
        &progress,
    )
    .expect_err("missing segment must hard-stop");
    assert!(matches!(err, DcqError::HardStop(_)));
}
